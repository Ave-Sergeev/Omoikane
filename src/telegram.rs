use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use aes::cipher::{KeyIvInit, StreamCipher};
use anyhow::{Result, bail};
use futures_util::{SinkExt, StreamExt};
use log::{debug, info, warn};
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::RwLock,
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::{TlsConnector, client::TlsStream};
use tokio_tungstenite::{WebSocketStream, tungstenite::Error as WsError};
use tokio_tungstenite::{
    client_async,
    tungstenite::{Message, client::IntoClientRequest, http::HeaderValue},
};
use webpki_roots::TLS_SERVER_ROOTS;

use crate::{
    AppState,
    models::{Aes256Ctr, CryptoBridge, DcInfo, DcKey, SessionCtx, TgDcCache},
    settings::TelegramProxyConfig,
};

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
    pub fn new(config: &TelegramProxyConfig) -> Self {
        // Создаем пустой кэш
        // Храним самый быстрый рабочий маршрут («IP-адрес + SNI-домен») для WS-подключения к конкретному ДЦ Telegram
        let dc_cache: TgDcCache = Arc::new(RwLock::new(HashMap::new()));

        // Подготавливаем TLS-конфиг для безопасных запросов к Telegram
        let tls_config = Self::build_tls_config();

        // Запускаем прогрев кэша в фоне
        tokio::spawn(Self::warmup_all_dcs(dc_cache.clone(), tls_config.clone(), config.clone()));

        Self { tls_config, dc_cache }
    }

    /// Принимаем MTProto-соединение, определяем целевой ДЦ из 64-байтного handshake и запускаем двусторонний перешифрованный WS-мост
    pub async fn handle_mtproto_client(
        mut stream: TcpStream,
        app_state: Arc<AppState>,
        session_ctx: SessionCtx,
    ) -> Result<(), TgProxyError> {
        stream.set_nodelay(true)?;

        let Some(tg_mangler) = app_state.tg_mangler.as_ref() else {
            warn!("[{session_ctx}] MTProto handler called while Telegram proxy is disabled");
            return Ok(());
        };

        let dc_cache = tg_mangler.dc_cache.clone();
        let tls_config = tg_mangler.tls_config.clone();

        let secret: [u8; 16] = Self::parse_tg_secret(&app_state.settings.proxy_engine.telegram.secret)?;

        let mut init_buf = [0u8; 64];
        stream.read_exact(&mut init_buf).await?;

        let (dc_id, is_media, upstream_init, mut crypto) = Self::init_crypto_bridge(&init_buf, &secret)?;

        // Прямое подключение
        let connected_ws = Self::connect_direct_dc(
            dc_id,
            is_media,
            &tls_config,
            &dc_cache,
            app_state.settings.proxy_engine.telegram.clone(),
        )
        .await;

        let Some(mut ws_stream) = connected_ws else {
            debug!("[{session_ctx}] DC{dc_id} недоступен, closing connection");
            return Ok(());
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
    async fn warmup_all_dcs(dc_cache: TgDcCache, tls_config: Arc<ClientConfig>, config: TelegramProxyConfig) {
        info!("[Warmup] Проверка доступности ДЦ Telegram и наполнение кэша");
        let mut set = JoinSet::new();

        let cache_timeout_ms = config.cache_warmup_timeout_ms;

        // Перебираем ДЦ, спавним на каждый отдельную таску
        // 5 основных дата-центров Telegram * 2 типа трафика на каждый = 10 вызовов connect_direct_dc
        for dc_id in 1..=5 {
            for is_media in [false, true] {
                let tls = tls_config.clone();
                let cache = dc_cache.clone();
                let proxy_config = config.clone();

                set.spawn(async move {
                    if let Some(ws) = Self::connect_direct_dc(dc_id, is_media, &tls, &cache, proxy_config).await {
                        drop(ws);
                    }
                });
            }
        }

        // Ждем выполнения всех тасок, но не более таймаута (иначе abort)
        let _ = timeout(Duration::from_millis(cache_timeout_ms), async {
            while set.join_next().await.is_some() {}
        })
        .await;
        set.abort_all();

        let cache_guard = dc_cache.read().await;
        for key in (1..=5_i16).flat_map(|dc_id| [DcKey { dc_id, is_media: false }, DcKey { dc_id, is_media: true }]) {
            let label = format!("DC{} ({})", key.dc_id, if key.is_media { "медиа" } else { "основной" });

            if let Some(dc_info) = cache_guard.get(&key) {
                debug!("  • {label:<15} -> работает напрямую: {} ({})", dc_info.host, dc_info.ip);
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

        info!("[Warmup] Кэш прогрет: доступно {available_dcs}/5 ДЦ");
    }

    /// Устанавливаем WSS-соединение по указанному IP и SNI
    async fn try_connect_ws(
        ip: IpAddr,
        ws_url: &str,
        sni_host: &str,
        tls_config: &Arc<ClientConfig>,
        proxy_config: TelegramProxyConfig,
    ) -> Option<tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>> {
        let tcp_timeout = Duration::from_millis(proxy_config.tcp_stream_timeout_ms);
        let tls_timeout = Duration::from_millis(proxy_config.tls_stream_timeout_ms);
        let ws_timeout = Duration::from_millis(proxy_config.ws_stream_timeout_ms);

        let remote_addr = SocketAddr::new(ip, 443);

        let Ok(Ok(tcp_stream)) = timeout(tcp_timeout, TcpStream::connect(remote_addr)).await else {
            return None;
        };

        let _ = tcp_stream.set_nodelay(true);

        let connector = TlsConnector::from(tls_config.clone());
        let domain = ServerName::try_from(sni_host.to_string()).ok()?;

        let tls_stream = match timeout(tls_timeout, connector.connect(domain, tcp_stream)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(err)) => {
                debug!(
                    "TLS error for {sni_host} ({remote_addr}): kind={:?}, msg={err}, inner={:?}",
                    err.kind(),
                    err.get_ref(),
                );
                return None;
            }
            Err(_) => {
                debug!("TLS timeout for {sni_host} ({remote_addr})");
                return None;
            }
        };

        let mut request = ws_url.into_client_request().ok()?;
        let uri = request.uri().clone();

        let default_port = match uri.scheme_str() {
            Some("wss") => 443,
            Some("ws") => 80,
            _ => {
                debug!("Unsupported WS scheme in {ws_url}");
                return None;
            }
        };

        let port = match uri.port_u16() {
            Some(port) => port,
            None => default_port,
        };
        let remote_addr = SocketAddr::new(ip, port);
        let host = uri.host().unwrap_or("-");

        debug!("Connecting WS: remote={remote_addr}, host={host}");

        let headers = request.headers_mut();
        headers.insert("Sec-WebSocket-Protocol", HeaderValue::from_static("binary"));
        headers.insert("Origin", HeaderValue::from_static("https://telegram.org"));
        headers.insert(
            "User-Agent",
            HeaderValue::from_static("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"),
        );

        let (ws_stream, resp) = match timeout(ws_timeout, client_async(request, tls_stream)).await {
            Ok(Ok(res)) => res,
            Ok(Err(WsError::Http(resp))) => {
                let location = resp.headers().get("location").and_then(|v| v.to_str().ok());
                debug!(
                    "WS HTTP status={} for {ws_url} ({remote_addr}), location={location:?}, headers={:?}",
                    resp.status(),
                    resp.headers(),
                );
                return None;
            }
            Ok(Err(err)) => {
                debug!("WS upgrade error for {ws_url} ({remote_addr}): {err}");
                return None;
            }
            Err(_) => {
                debug!("WS upgrade timeout for {ws_url} ({remote_addr})");
                return None;
            }
        };

        debug!("WS connected: remote={remote_addr}, host={host}, status={}", resp.status());

        Some(ws_stream)
    }

    /// Используем `Happy Eyeballs` для подключения к ДЦ Telegram через WS, используя кэш и параллельный перебор IP-адресов
    async fn connect_direct_dc(
        dc_id: i16,
        is_media: bool,
        tls_config: &Arc<ClientConfig>,
        dc_cache: &TgDcCache,
        proxy_config: TelegramProxyConfig,
    ) -> Option<WebSocketStream<TlsStream<TcpStream>>> {
        let dc_key = DcKey { dc_id, is_media };
        let cache_ttl = Duration::from_secs(proxy_config.cache_ttl_sec);

        // Проверяем есть ли непротухшие записи в кэше по связке (DC + is_media)
        let cached_route = {
            let cache_read_guard = dc_cache.read().await;
            cache_read_guard
                .get(&dc_key)
                .filter(|route| route.updated_at.elapsed() < cache_ttl)
                .cloned()
        };

        // Если cached_route не пустой, то пытаемся подключиться к серверу по WS
        if let Some(route) = cached_route {
            let url = format!("wss://{}/apiws", route.host);

            if let Some(ws) = Self::try_connect_ws(route.ip, &url, &route.host, tls_config, proxy_config.clone()).await
            {
                return Some(ws);
            }

            // Если не удалось подключиться, то чистим битую запись в кэше (Compare-And-Delete)
            let mut cache_write_guard = dc_cache.write().await;
            if cache_write_guard
                .get(&dc_key)
                .is_some_and(|dc_info| dc_info.ip == route.ip && dc_info.host == route.host)
            {
                cache_write_guard.remove(&dc_key);
            }
        }

        let mut set = JoinSet::new();
        let dc_ips = Self::get_default_dc_ips(dc_id);

        for ws_host in Self::get_ws_domains(dc_id, is_media) {
            let host: Arc<str> = Arc::from(ws_host);
            let ws_url = Arc::new(format!("wss://{host}/apiws"));

            // Мгновенно запускаем попытки достучаться до default_dc_ips
            for &ip in dc_ips {
                let host = host.clone();
                let url = ws_url.clone();
                let tls = tls_config.clone();
                let config = proxy_config.clone();

                set.spawn(async move {
                    let ws = Self::try_connect_ws(ip, &url, &host, &tls, config).await?;
                    Some((ws, ip, host))
                });
            }
        }

        // Атомарно фиксируем в кэше ровно одного победителя
        while let Some(res) = set.join_next().await {
            if let Ok(Some((ws, ip, host))) = res {
                set.abort_all();

                let proto = if ip.is_ipv6() { "IPv6" } else { "IPv4" };
                info!("Connected to DC{dc_id} (media={is_media}) via {proto}: [{ip}] Host: [{host}]");

                dc_cache.write().await.insert(
                    dc_key,
                    DcInfo {
                        ip,
                        host: host.to_string(),
                        updated_at: Instant::now(),
                    },
                );

                return Some(ws);
            }
        }

        debug!("All connection attempts failed for DC{dc_id} (media={is_media})");
        None
    }

    /// Формируем приоритетный список IP-адресов для подключения к конкретным ДЦ Telegram
    fn get_default_dc_ips(dc_id: i16) -> &'static [IpAddr] {
        // Живые (на данный момент) WS-шлюзы Telegram
        const EU_WS_IPS: &[IpAddr] = &[IpAddr::V4(Ipv4Addr::new(149, 154, 167, 220))];

        match dc_id {
            // Амстердам, Нидерланды (Европа, Россия и СНГ, медиафайлы)
            2 | 4 => EU_WS_IPS,
            // Майами, США (Северная и Южная Америка) + Сингапур (Азия и Океания)
            _ => &[], // сюда попадают ДЦ 1, 3, 5
        }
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
            _ => "mars",
        };

        if is_media {
            vec![
                format!("kws{dc}-1.web.telegram.org"),
                format!("kws{dc}.web.telegram.org"),
                format!("{planet}-1.web.telegram.org"),
            ]
        } else {
            vec![
                format!("kws{dc}.web.telegram.org"),
                format!("{planet}.web.telegram.org"),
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
