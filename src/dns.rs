use std::io;
use std::net::IpAddr;
use std::net::SocketAddr;

use hickory_resolver::config::{ResolveHosts, ResolverOpts, ServerOrderingStrategy};
use hickory_resolver::lookup_ip::LookupIp;
use hickory_resolver::{
    Resolver, TokioResolver,
    config::{CLOUDFLARE, GOOGLE, LookupIpStrategy, QUAD9, ResolverConfig},
    net::{NetError, runtime::TokioRuntimeProvider},
};
use log::{debug, trace, warn};
use thiserror::Error;
use tokio::time::Duration;

use crate::models::SessionCtx;
use crate::settings::{
    CliArgs, DnsMode, DnsProvider, DnsQType, DnsResolverConfig, ServerOrdStrategyConfig, UseHostsFileConfig,
};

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
    pub fn new(cli_args: &CliArgs, resolver_cfg: &DnsResolverConfig) -> Result<Self, DnsError> {
        // Конфигурируем резолвер
        let mut opts = ResolverOpts::default();
        opts.cache_size = resolver_cfg.cache_size;
        opts.positive_min_ttl = Some(Duration::from_secs(resolver_cfg.positive_min_ttl));
        opts.positive_max_ttl = Some(Duration::from_secs(resolver_cfg.positive_max_ttl));
        opts.negative_max_ttl = Some(Duration::from_secs(resolver_cfg.negative_max_ttl));
        opts.preserve_intermediates = resolver_cfg.preserve_intermediates;
        opts.timeout = Duration::from_secs(resolver_cfg.timeout);
        opts.attempts = resolver_cfg.attempts;
        opts.server_ordering_strategy = match resolver_cfg.server_ordering_strategy {
            ServerOrdStrategyConfig::QueryStatistics => ServerOrderingStrategy::QueryStatistics,
            ServerOrdStrategyConfig::UserProvidedOrder => ServerOrderingStrategy::UserProvidedOrder,
            ServerOrdStrategyConfig::RoundRobin => ServerOrderingStrategy::RoundRobin,
        };
        opts.num_concurrent_reqs = resolver_cfg.num_concurrent_reqs;
        opts.try_tcp_on_error = resolver_cfg.try_tcp_on_error;
        opts.use_hosts_file = match resolver_cfg.use_hosts_file {
            UseHostsFileConfig::Never => ResolveHosts::Never,
            UseHostsFileConfig::Always => ResolveHosts::Always,
            UseHostsFileConfig::Auto => ResolveHosts::Auto,
        };

        // Устанавливаем стратегию разрешения IP-адресов
        opts.ip_strategy = match cli_args.dns_qtype {
            DnsQType::Ipv4 => LookupIpStrategy::Ipv4Only,
            DnsQType::Ipv6 => LookupIpStrategy::Ipv6Only,
            DnsQType::All => LookupIpStrategy::Ipv4thenIpv6,
        };

        // Устанавливаем конфигурацию DNS (на основе режима и провайдера)
        let raw_config = match (&cli_args.dns_mode, &cli_args.dns_provider) {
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

        // Фильтруем IP-версию самих DNS-серверов в соответствии с QType
        let name_servers = raw_config
            .name_servers()
            .iter()
            .filter(|ns| match cli_args.dns_qtype {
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
    pub async fn resolve_to_socket(
        &self,
        host: &str,
        port: u16,
        session_ctx: &SessionCtx,
    ) -> Result<Vec<SocketAddr>, DnsError> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            trace!("[{session_ctx}] Target {host} is already an IP, skipping DNS resolve");
            return Ok(vec![SocketAddr::new(ip, port)]);
        }

        let ip_records = self.resolve_host_to_ip(host, Some(session_ctx)).await?;
        let addrs: Vec<SocketAddr> = ip_records.iter().map(|ip| SocketAddr::new(ip, port)).collect();

        if addrs.is_empty() {
            return Err(DnsError::NoAddresses(host.to_string()));
        }

        debug!("[{session_ctx}] Resolved {host}:{port} to {} candidate(s): {:?}", addrs.len(), addrs);

        Ok(addrs)
    }

    /// Разрешение доменного имени в набор IP-адресов
    pub async fn resolve_host_to_ip(&self, host: &str, session_ctx: Option<&SessionCtx>) -> Result<LookupIp, DnsError> {
        self.resolver.lookup_ip(host).await.map_err(|err| {
            match session_ctx {
                Some(ctx) => warn!("[{ctx}] DNS resolution failed for {host}: {err}"),
                None => warn!("[Warmup] DNS resolution failed for {host}: {err}"),
            }
            DnsError::from(err)
        })
    }
}
