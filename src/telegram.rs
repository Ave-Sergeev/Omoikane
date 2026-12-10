use aes::cipher::{KeyIvInit, StreamCipher};
use anyhow::{Result, anyhow, bail};
use futures_util::{SinkExt, StreamExt};
use log::debug;
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};
use thiserror::Error;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::RwLock,
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::{
    client_async,
    tungstenite::{Message, client::IntoClientRequest, http::HeaderValue},
};
use webpki_roots::TLS_SERVER_ROOTS;

use crate::{
    AppState,
    dns::DnsResolver,
    models::{Aes256Ctr, CryptoBridge, DcKey, SessionCtx, TgDcCache, TgRouteTarget},
};

// TODO: убрать в конфиг
const CACHE_TTL: Duration = Duration::from_secs(300); // время жизни Cache
const SECRET: &str = "0123456789abcdef0123456789abcdef";

#[derive(Error, Debug)]
pub enum TgProxyError {
    #[error("Invalid secret: {0}")]
    InvalidSecret(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("WebSocket error: {0}")]
    WebSocket(#[from] tokio_tungstenite::tungstenite::Error),

    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

pub struct TgMangler {
    pub tls_config: Arc<ClientConfig>,
    pub dc_cache: TgDcCache,
}

impl TgMangler {
    /// Подготавливаем TLS-конфиг и запускаем прогрев cache всех ДЦ Telegram
    pub fn new(dns_resolver: DnsResolver) -> Self {
        // TODO: вынести в конфиг
        // Максимальное время прогрева кэша
        let cache_warmup_timeout_ms = 1200_u64;

        // Создаем пустой кэш
        // Храним самый быстрый рабочий маршрут («IP-адрес + SNI-домен») для WS-подключения к конкретному ДЦ Telegram
        let dc_cache: TgDcCache = Arc::new(RwLock::new(HashMap::new()));

        // Подготавливаем TLS-конфиг для безопасных запросов к Telegram
        let tls_config = TgMangler::build_tls_config();

        // Запускаем прогрев кэша в фоне
        tokio::spawn(TgMangler::warmup_all_dcs(
            dns_resolver,
            tls_config.clone(),
            dc_cache.clone(),
            cache_warmup_timeout_ms,
        ));

        Self { tls_config, dc_cache }
    }

    /// Принимаем MTProto-соединение, определяем целевой ДЦ из 64-байтного хендшейка и запускаем двусторонний перешифрованный WebSocket-мост
    pub async fn handle_mtproto_client(
        mut stream: TcpStream,
        app_state: Arc<AppState>,
        session_ctx: SessionCtx,
    ) -> Result<(), TgProxyError> {
        stream.set_nodelay(true)?;

        let secret: [u8; 16] = Self::parse_tg_secret(SECRET)?;

        let mut init_buf = [0u8; 64];
        stream.read_exact(&mut init_buf).await?;

        let (dc_id, is_media, upstream_init, mut crypto) = Self::init_crypto_bridge(&init_buf, &secret)?;

        let resolver = app_state.dns_resolver.clone();
        let dc_cache = app_state.tg_mangler.dc_cache.clone();
        let tls_config = app_state.tg_mangler.tls_config.clone();

        // Прямое подключение
        let connected_ws = Self::connect_direct_dc(dc_id, is_media, resolver, &tls_config, &dc_cache).await;

        let Some(mut ws_stream) = connected_ws else {
            debug!("[{session_ctx}] DC{dc_id} недоступен, closing connection");
            return Err(TgProxyError::Other(anyhow!("DC{dc_id} недоступен, closing connection")));
        };

        // Отправляем корректный 64-байтный init-пакет на сервер Telegram
        ws_stream.send(Message::Binary(upstream_init.into())).await?;
        let (mut ws_sink, mut ws_source) = ws_stream.split();
        let (mut tcp_read, mut tcp_write) = stream.split();

        // Клиент -> Сервер: расшифровываем ключом клиента, шифруем ключом сервера
        let client_to_ws = async {
            let mut buf = vec![0u8; 16384];
            loop {
                let n = tcp_read.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                let chunk = &mut buf[..n];
                crypto.client_dec.apply_keystream(chunk);
                crypto.upstream_enc.apply_keystream(chunk);
                ws_sink.send(Message::Binary(chunk.to_vec().into())).await?;
            }
            let _ = ws_sink.close().await;
            Ok::<(), anyhow::Error>(())
        };

        // Сервер -> Клиент: расшифровываем ключом сервера, шифруем ключом клиента
        let ws_to_client = async {
            while let Some(msg) = ws_source.next().await {
                match msg? {
                    Message::Binary(data) => {
                        let mut payload = data.to_vec();
                        crypto.upstream_dec.apply_keystream(&mut payload);
                        crypto.client_enc.apply_keystream(&mut payload);
                        tcp_write.write_all(&payload).await?;
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
            let _ = tcp_write.shutdown().await;
            Ok::<(), anyhow::Error>(())
        };

        tokio::select! {
          res = client_to_ws => res?,
          res = ws_to_client => res?,
        }

        Ok(())
    }

    /// Формируем deep link для MTProto-прокси
    pub fn apply_proxy_uri(host: &str, port: u16, secret: &str) -> String {
        let uri = format!("tg://proxy?server={host}&port={port}&secret={secret}");

        uri
    }

    /// Прогреваем кеш, параллельно опрашивая все ДЦ Telegram (обычный + медиа трафик)
    async fn warmup_all_dcs(
        dns_resolver: DnsResolver,
        tls_config: Arc<ClientConfig>,
        dc_cache: TgDcCache,
        cache_timeout_ms: u64,
    ) {
        debug!("[Warmup] Проверка доступности ДЦ Telegram и наполнение кэша");
        let mut set = JoinSet::new();

        // Перебираем все ДЦ, спавним на каждый отдельный поток
        // 5 основных дата-центров Telegram * два типа трафика (is_media) = 10 комбинаций
        for dc_id in 1..=5 {
            for is_media in [false, true] {
                let tls = tls_config.clone();
                let cache = dc_cache.clone();
                let resolver = dns_resolver.clone();

                set.spawn(async move {
                    if let Some(ws) = Self::connect_direct_dc(dc_id, is_media, resolver, &tls, &cache).await {
                        drop(ws);
                    }
                });
            }
        }

        // Ждем выполнения всех тасок, но не более таймаута (дальше abort)
        let _ = timeout(Duration::from_millis(cache_timeout_ms), async {
            while set.join_next().await.is_some() {}
        })
        .await;
        set.abort_all();

        let cache_guard = dc_cache.read().await;
        for key in (1..=5_i16).flat_map(|dc_id| [DcKey { dc_id, is_media: false }, DcKey { dc_id, is_media: true }]) {
            let label = format!("DC{} ({})", key.dc_id, if key.is_media { "медиа" } else { "основной" });

            if let Some(route) = cache_guard.get(&key) {
                debug!("  • {label:<15} -> работает напрямую: {} ({})", route.sni_host, route.ip);
            } else {
                debug!("  • {label:<15} -> недоступен");
            }
        }

        let available_dcs = (1..=5_i16)
            .filter(|&dc_id| {
                cache_guard.contains_key(&DcKey { dc_id, is_media: false })
                    || cache_guard.contains_key(&DcKey { dc_id, is_media: true })
            })
            .count();

        debug!("[Warmup] Кэш прогрет: доступно {available_dcs}/5 ДЦ");
    }

    /// Устанавливаем WSS-соединение по указанному IP и SNI.
    async fn try_connect_ws(
        ip: IpAddr,
        ws_url: &str,
        sni_host: &str,
        tls_config: &Arc<ClientConfig>,
    ) -> Option<tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>> {
        // TODO: Вынести в конфиг
        let tcp_stream_timeout_ms = 2000;
        let tls_stream_timeout_ms = 2000;
        let ws_stream_timeout_ms = 2000;

        let remote_addr = SocketAddr::new(ip, 443);
        let tcp_stream =
            match timeout(Duration::from_millis(tcp_stream_timeout_ms), TcpStream::connect(remote_addr)).await {
                Ok(Ok(stream)) => stream,
                _ => return None,
            };
        let _ = tcp_stream.set_nodelay(true);

        let connector = TlsConnector::from(tls_config.clone());
        let domain = ServerName::try_from(sni_host.to_string()).ok()?;
        let tls_stream =
            match timeout(Duration::from_millis(tls_stream_timeout_ms), connector.connect(domain, tcp_stream)).await {
                Ok(Ok(stream)) => stream,
                Err(_) | Ok(Err(_)) => {
                    debug!("TLS-Handshake failed for {sni_host} ({ip})");
                    return None;
                }
            };

        let mut request = ws_url.into_client_request().ok()?;
        let headers = request.headers_mut();
        headers.insert("Sec-WebSocket-Protocol", HeaderValue::from_static("binary"));
        headers.insert("Origin", HeaderValue::from_static("https://telegram.org"));
        headers.insert(
            "User-Agent",
            HeaderValue::from_static("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"),
        );

        let (ws_stream, _) =
            match timeout(Duration::from_millis(ws_stream_timeout_ms), client_async(request, tls_stream)).await {
                Ok(Ok(res)) => res,
                Ok(Err(e)) => {
                    debug!("WS upgrade rejected for {ws_url} ({ip}): {e}");
                    return None;
                }
                Err(_) => return None,
            };

        Some(ws_stream)
    }

    /// Используем Happy Eyeballs для подключения к ДЦ Telegram через WS, используя кэш и параллельный перебор IP-адресов
    async fn connect_direct_dc(
        dc_id: i16,
        is_media: bool,
        resolver: DnsResolver,
        tls_config: &Arc<ClientConfig>,
        dc_cache: &TgDcCache,
    ) -> Option<tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>> {
        let cache_key = DcKey { dc_id, is_media };

        // Проверяем кэш
        let cached_route = {
            let cache = dc_cache.read().await;
            cache
                .get(&cache_key)
                .filter(|route| route.updated_at.elapsed() < CACHE_TTL)
                .cloned()
        };

        if let Some(route) = cached_route {
            let url = format!("wss://{}/apiws", route.sni_host);

            if let Some(ws) = Self::try_connect_ws(route.ip, &url, &route.sni_host, tls_config).await {
                return Some(ws);
            }

            // Удаляем только если другой поток еще не обновил запись
            let mut cache = dc_cache.write().await;
            if cache
                .get(&cache_key)
                .is_some_and(|r| r.ip == route.ip && r.sni_host == route.sni_host)
            {
                cache.remove(&cache_key);
            }
        }

        // мгновенный старт зашитых IP + параллельный DNS без блокировки цикла
        let mut set = tokio::task::JoinSet::new();
        let static_ips = Arc::new(Self::get_all_candidate_ips(dc_id));

        for ws_host in Self::get_ws_domains(dc_id, is_media) {
            let host: Arc<str> = Arc::from(ws_host);
            let ws_url = Arc::new(format!("wss://{host}/apiws"));

            // Мгновенно запускаем попытки по зашитым IP
            for &ip in static_ips.iter() {
                let host = Arc::clone(&host);
                let url = Arc::clone(&ws_url);
                let tls = Arc::clone(tls_config);

                set.spawn(async move {
                    let ws = Self::try_connect_ws(ip, &url, &host, &tls).await?;
                    Some((ws, ip, host))
                });
            }

            // Параллельно резолвим DNS и запускаем гонку по новым IP (если они отличаются от зашитых)
            let resolver = resolver.clone();
            let static_ips = Arc::clone(&static_ips);
            let tls = Arc::clone(tls_config);

            set.spawn(async move {
                let ip_records = resolver.resolve_host_to_ip(&host, None).await.ok()?;
                let mut dns_race = tokio::task::JoinSet::new();

                for ip in ip_records {
                    if ip.is_ipv4() && !static_ips.contains(&ip) {
                        let host = Arc::clone(&host);
                        let url = Arc::clone(&ws_url);
                        let tls = Arc::clone(&tls);

                        dns_race.spawn(async move {
                            let ws = Self::try_connect_ws(ip, &url, &host, &tls).await?;
                            Some((ws, ip, host))
                        });
                    }
                }

                while let Some(res) = dns_race.join_next().await {
                    if let Ok(Some(winner)) = res {
                        dns_race.abort_all();
                        return Some(winner);
                    }
                }
                None
            });
        }

        // Атомарно фиксируем в кэше ровно одного победителя
        while let Some(res) = set.join_next().await {
            if let Ok(Some((ws, ip, sni_host))) = res {
                set.abort_all();

                dc_cache.write().await.insert(
                    cache_key,
                    TgRouteTarget {
                        ip,
                        sni_host: sni_host.to_string(),
                        updated_at: Instant::now(),
                    },
                );

                return Some(ws);
            }
        }

        None
    }

    /// Формируем приоритетный список IP-адресов для подключения к конкретному ДЦ Telegram
    fn get_all_candidate_ips(dc_id: i16) -> Vec<IpAddr> {
        // Универсальный WS-шлюз Telegram
        let mut ips = vec![IpAddr::V4(Ipv4Addr::new(149, 154, 167, 220))];

        // DC1 - Майами, США (Северная и Южная Америка)
        // DC2 - Амстердам, Нидерланды (Европа, Россия и СНГ)
        // DC3 - Майами, США (Северная и Южная Америка)
        // DC4 - Амстердам, Нидерланды (Европа, медиафайлы)
        // DC5 - Сингапур (Азия и Океания)
        // DC203 - Специальный узел в Нидерландах (для CDN / публичных медиа)
        let extra_ips = match dc_id {
            203 => vec![IpAddr::V4(Ipv4Addr::new(91, 105, 192, 100))],
            _ => vec![], // Тут DC1 - DC5 и все остальное
        };

        for ip in extra_ips {
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }

        ips
    }

    /// Формируем доменное имя WS-сервера Telegram на основе номера ДЦ и типа трафика
    fn get_ws_domains(dc_id: i16, is_media: bool) -> Vec<String> {
        let dc = if dc_id == 203 { 2 } else { dc_id };

        let planet = match dc {
            1 => "pluto",
            2 => "venus",
            3 => "aurora",
            4 => "vesta",
            5 => "flora",
            _ => "venus",
        };

        if !is_media {
            vec![
                format!("kws{dc}.web.telegram.org"),
                format!("{planet}.web.telegram.org"),
            ]
        } else {
            vec![
                format!("kws{dc}-1.web.telegram.org"),
                format!("kws{dc}.web.telegram.org"),
                format!("{planet}-1.web.telegram.org"),
            ]
        }
    }

    /// Инициализируем крипто-мост для перешифровки трафика на лету:
    /// Снимаем транспортный слой Obfuscated2 клиента (с secret), получаем сырой MTProto-поток
    /// Заново шифруем сырой поток в стандартный Obfuscated2 для серверов Telegram (без secret)
    /// Обратный трафик от серверов к клиенту проходит зеркальные преобразования
    fn init_crypto_bridge(init: &[u8; 64], secret: &[u8; 16]) -> Result<(i16, bool, Vec<u8>, CryptoBridge)> {
        // Ключ и IV для расшифровки данных от клиента (с secret)
        let mut h_client_dec = Sha256::new();
        h_client_dec.update(&init[8..40]);
        h_client_dec.update(secret);
        let client_dec_key: [u8; 32] = h_client_dec.finalize().into();
        let client_dec_iv: [u8; 16] = init[40..56].try_into().unwrap();

        let mut client_dec = Aes256Ctr::new(&client_dec_key.into(), &client_dec_iv.into());

        // Расшифровываем первые 64 байта от клиента
        let mut decrypted = *init;
        client_dec.apply_keystream(&mut decrypted);

        let proto_tag = &decrypted[56..60];
        let is_valid_proto = proto_tag == [0xef, 0xef, 0xef, 0xef]
            || proto_tag == [0xee, 0xee, 0xee, 0xee]
            || proto_tag == [0xdd, 0xdd, 0xdd, 0xdd];

        if !is_valid_proto {
            bail!("Неверный secret или неподдерживаемый заголовок MTProto");
        }

        let raw_dc = i16::from_le_bytes([decrypted[60], decrypted[61]]);
        let is_media = raw_dc < 0;
        let dc_id = raw_dc.abs();

        if !(1..=5).contains(&dc_id) {
            bail!("Неизвестный DC ID: {raw_dc}");
        }

        // Ключ и IV для шифрования ответов клиенту (обратный срез init[8..56] + secret)
        let mut rev_client: Vec<u8> = init[8..56].iter().copied().rev().collect();
        let mut h_client_enc = Sha256::new();
        h_client_enc.update(&rev_client[0..32]);
        h_client_enc.update(secret);
        let client_enc_key: [u8; 32] = h_client_enc.finalize().into();
        let client_enc_iv: [u8; 16] = rev_client[32..48].try_into().unwrap();
        let client_enc = Aes256Ctr::new(&client_enc_key.into(), &client_enc_iv.into());

        // Ключ и IV для апстрима Telegram WS (чистый Obfuscated2 БЕЗ secret)
        let up_enc_key: [u8; 32] = init[8..40].try_into().unwrap();
        let up_enc_iv: [u8; 16] = init[40..56].try_into().unwrap();
        let mut upstream_enc = Aes256Ctr::new(&up_enc_key.into(), &up_enc_iv.into());

        rev_client.clear();
        let rev_up: Vec<u8> = init[8..56].iter().copied().rev().collect();
        let up_dec_key: [u8; 32] = rev_up[0..32].try_into().unwrap();
        let up_dec_iv: [u8; 16] = rev_up[32..48].try_into().unwrap();
        let upstream_dec = Aes256Ctr::new(&up_dec_key.into(), &up_dec_iv.into());

        // Формируем первый 64-байтный пакет для сервера Telegram
        // Сдвигаем keystream upstream_enc на 64 байта и подставляем зашифрованные байты 56..64
        let mut upstream_init = *init;
        let mut dummy_block = decrypted;
        upstream_enc.apply_keystream(&mut dummy_block);
        upstream_init[56..64].copy_from_slice(&dummy_block[56..64]);

        let bridge = CryptoBridge {
            client_dec,
            client_enc,
            upstream_enc,
            upstream_dec,
        };

        Ok((dc_id, is_media, upstream_init.to_vec(), bridge))
    }

    /// Парсим и валидируем secret key MTProto-прокси из шестнадцатеричной строки в фиксированный массив из 16 байт
    fn parse_tg_secret(secret_hex: &str) -> Result<[u8; 16], TgProxyError> {
        let secret_bytes = hex::decode(secret_hex)
            .map_err(|_| TgProxyError::InvalidSecret("TG_SECRET должен быть 32-символьной hex-строкой".into()))?;

        secret_bytes
            .try_into()
            .map_err(|_| TgProxyError::InvalidSecret("TG_SECRET должен быть ровно 16 байт".into()))
    }

    /// Создаем TLS-конфиг для подключения к серверам Telegram (корневые сертификаты для проверки подлинности сервера)
    fn build_tls_config() -> Arc<ClientConfig> {
        let mut root_store = RootCertStore::empty();
        root_store.extend(TLS_SERVER_ROOTS.iter().cloned());

        Arc::new(
            ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth(),
        )
    }
}
