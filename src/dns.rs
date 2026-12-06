use crate::models::SessionCtx;
use crate::settings::{DnsMode, DnsProvider, DnsQType};
use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use hickory_resolver::config::{ResolveHosts, ResolverOpts, ServerOrderingStrategy};
use hickory_resolver::{
    Resolver, TokioResolver,
    config::{CLOUDFLARE, GOOGLE, LookupIpStrategy, QUAD9, ResolverConfig},
    net::{NetError, runtime::TokioRuntimeProvider},
};
use log::{debug, trace, warn};
use std::io;
use std::net::SocketAddr;
use thiserror::Error;
use tokio::net::TcpStream;
use tokio::pin;
use tokio::time::{Duration, Instant, sleep, timeout};

#[derive(Error, Debug)]
pub enum DnsError {
    #[error("DNS resolution error: {0}")]
    Resolve(#[from] NetError),

    #[error("No addresses found for host: {0}")]
    NoAddresses(String),

    #[error("Failed to connect to any address. Last error: {0}")]
    ConnectionFailed(String),

    #[error("IO error: {0}")]
    Io(#[from] io::Error),
}

#[derive(Clone)]
pub struct DnsResolver {
    resolver: TokioResolver,
}

impl DnsResolver {
    /// Создание нового экземпляра резолвера
    pub fn new(mode: &DnsMode, qtype: &DnsQType, provider: &DnsProvider) -> Result<Self, DnsError> {
        // Конфигурируем резолвер
        let mut opts = ResolverOpts::default();

        // TODO: Возможно лучше вынести в YAML конфиг
        opts.cache_size = 1_024; // Количество записей в DNS-кеше
        opts.positive_min_ttl = Some(Duration::from_secs(30)); // Минимальное время жизни успешной записи в кеше
        opts.positive_max_ttl = Some(Duration::from_secs(600)); // Максимальное время жизни успешной записи в кеше
        opts.negative_max_ttl = Some(Duration::from_secs(30)); // Максимальное время кеширования ошибок
        opts.preserve_intermediates = false; // Не сохранять промежуточные CNAME-записи в ответе
        opts.timeout = Duration::from_secs(2); // Время ожидания ответа от одного DNS-сервера
        opts.attempts = 1; // Количество попыток запроса к одному серверу перед переключением на следующий
        opts.server_ordering_strategy = ServerOrderingStrategy::QueryStatistics; // Автоматически сортировать DNS-серверы по скорости ответа (RTT) и надежности
        opts.num_concurrent_reqs = 2; // Отправлять запрос параллельно сразу на 2 DNS-сервера
        opts.try_tcp_on_error = true; // Повторять запрос по TCP, если по UDP пришла ошибка или обрезанный ответ (флаг TC)
        opts.use_hosts_file = ResolveHosts::Never; // Не доверять локальному системному файл hosts

        // Устанавливаем стратегию разрешения IP-адресов
        opts.ip_strategy = match qtype {
            DnsQType::Ipv4 => LookupIpStrategy::Ipv4Only,
            DnsQType::Ipv6 => LookupIpStrategy::Ipv6Only,
            DnsQType::All => LookupIpStrategy::Ipv4thenIpv6,
        };

        // Устанавливаем конфигурацию DNS (на основе режима и провайдера)
        let raw_config = match (mode, provider) {
            // Нешифрованный UDP/TCP DNS
            (DnsMode::Plain, DnsProvider::Quad9) => ResolverConfig::udp_and_tcp(&QUAD9),
            (DnsMode::Plain, DnsProvider::Google) => ResolverConfig::udp_and_tcp(&GOOGLE),
            (DnsMode::Plain, DnsProvider::Cloudflare) => ResolverConfig::udp_and_tcp(&CLOUDFLARE),
            // DoT (DNS over TLS)
            (DnsMode::DoT, DnsProvider::Quad9) => ResolverConfig::tls(&QUAD9),
            (DnsMode::DoT, DnsProvider::Google) => ResolverConfig::tls(&GOOGLE),
            (DnsMode::DoT, DnsProvider::Cloudflare) => ResolverConfig::tls(&CLOUDFLARE),
            // DoQ (DNS over QUIC)
            (DnsMode::DoQ, DnsProvider::Quad9) => ResolverConfig::quic(&QUAD9),
            (DnsMode::DoQ, DnsProvider::Google) => ResolverConfig::quic(&GOOGLE),
            (DnsMode::DoQ, DnsProvider::Cloudflare) => ResolverConfig::quic(&CLOUDFLARE),
            // DoH (DNS over HTTPS)
            (DnsMode::DoH, DnsProvider::Quad9) => ResolverConfig::https(&QUAD9),
            (DnsMode::DoH, DnsProvider::Google) => ResolverConfig::https(&GOOGLE),
            (DnsMode::DoH, DnsProvider::Cloudflare) => ResolverConfig::https(&CLOUDFLARE),
            // DoH3 (DNS over HTTP/3)
            (DnsMode::DoH3, DnsProvider::Quad9) => ResolverConfig::h3(&QUAD9),
            (DnsMode::DoH3, DnsProvider::Google) => ResolverConfig::h3(&GOOGLE),
            (DnsMode::DoH3, DnsProvider::Cloudflare) => ResolverConfig::h3(&CLOUDFLARE),
        };

        // Фильтруем IP-версию самих DNS-серверов в соответствии с qtype
        let name_servers = raw_config
            .name_servers()
            .iter()
            .filter(|ns| match qtype {
                DnsQType::Ipv4 => ns.ip.is_ipv4(),
                DnsQType::Ipv6 => ns.ip.is_ipv6(),
                DnsQType::All => true,
            })
            .cloned()
            .collect::<Vec<_>>();

        let config =
            ResolverConfig::from_parts(raw_config.domain().cloned(), raw_config.search().to_vec(), name_servers);

        let resolver = Resolver::builder_with_config(config, TokioRuntimeProvider::default())
            .with_options(opts)
            .build()?;

        Ok(Self { resolver })
    }

    /// Выполнение DNS-resolve доменного имени (host) в список сетевых адресов Socket-Addr
    pub async fn resolve_to_socket(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, DnsError> {
        let response = self.resolver.lookup_ip(host).await?;

        let addrs: Vec<SocketAddr> = response.iter().map(|ip| SocketAddr::new(ip, port)).collect();

        if addrs.is_empty() {
            return Err(DnsError::NoAddresses(host.to_string()));
        }

        Ok(addrs)
    }

    /// Параллельное открытие соединений (Happy Eyeballs) для выбора рабочего маршрута
    pub async fn race_connect_to_target(
        &self,
        host: &str,
        port: u16,
        session_ctx: &SessionCtx,
    ) -> Result<TcpStream, DnsError> {
        let raw_addrs = self.resolve_to_socket(host, port).await.map_err(|err| {
            warn!("[{session_ctx}] DNS resolution failed for {host}:{port}: {err}");
            err
        })?;

        // Чередуем IPv6 и IPv4, чтобы сломанный IPv6 не задерживал подключение
        let socket_addrs = Self::interleave_addrs(raw_addrs);

        debug!(
            "[{session_ctx}] Resolved {host}:{port} to {} candidate(s): {:?}",
            socket_addrs.len(),
            socket_addrs
        );

        // TODO: Возможно стоит вынести в YAML конфиг
        // Задержка (в мс) перед попыткой подключения к следующему IP-адресу
        let delay_duration = Duration::from_millis(250);
        // Таймаут установки TCP-соединения с целевым сервером (защита от «черных дыр» и DROP на DPI)
        let target_connect_timeout = Duration::from_secs(5);

        let mut attempts = FuturesUnordered::new();
        let mut addrs_iter = socket_addrs.into_iter().peekable();
        let mut last_err = String::from("No addresses available");

        let sleep_fut = sleep(Duration::ZERO);
        pin!(sleep_fut);

        loop {
            if (attempts.is_empty() || sleep_fut.is_elapsed()) && addrs_iter.peek().is_some() {
                if let Some(addr) = addrs_iter.next() {
                    attempts.push(async move {
                        let res = match timeout(target_connect_timeout, TcpStream::connect(addr)).await {
                            Ok(inner) => inner,
                            Err(_) => Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "target connect timeout")),
                        };
                        (res, addr)
                    });
                }
                sleep_fut.as_mut().reset(Instant::now() + delay_duration);
            }

            tokio::select! {
                () = &mut sleep_fut, if addrs_iter.peek().is_some() => {}

                result = attempts.next() => {
                    match result {
                        Some((Ok(stream), addr)) => {
                            let _ = stream.set_nodelay(true);
                            debug!("[{session_ctx}] Connected to {host}:{port} via {addr}");
                            return Ok(stream);
                        }
                        Some((Err(err), addr)) => {
                            trace!("[{session_ctx}] Connect attempt to {addr} failed: {err}");
                            last_err = format!("Failed to connect to {addr}: {err}");
                            if addrs_iter.peek().is_none() && attempts.is_empty() {
                                break;
                            }
                            // Мгновенно запускаем следующую не дожидаясь истечения 250 мс после падения предыдущей попытки
                            if addrs_iter.peek().is_some() {
                                sleep_fut.as_mut().reset(Instant::now());
                            }
                        }
                        None => break,
                    }
                }
            }
        }

        warn!("[{session_ctx}] All connection attempts failed for {host}:{port}: {last_err}");
        Err(DnsError::ConnectionFailed(last_err))
    }

    /// Чередует IPv6 и IPv4 адреса согласно RFC 8305 (Happy Eyeballs)
    fn interleave_addrs(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
        let (v6, v4): (Vec<_>, Vec<_>) = addrs.into_iter().partition(SocketAddr::is_ipv6);
        let mut result = Vec::with_capacity(v6.len() + v4.len());
        let (mut i6, mut i4) = (v6.into_iter(), v4.into_iter());

        loop {
            match (i6.next(), i4.next()) {
                (Some(a6), Some(a4)) => {
                    result.push(a6);
                    result.push(a4);
                }
                (Some(a6), None) => result.push(a6),
                (None, Some(a4)) => result.push(a4),
                (None, None) => break,
            }
        }

        result
    }
}
