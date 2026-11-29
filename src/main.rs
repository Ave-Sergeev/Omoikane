use crate::{
    dns::DnsResolver,
    network_manager::NetworkManager,
    proxy::ProxyHandler,
    settings::{CliArgs, LogLevel, Settings, TlsSplitMode, TtlStrategy},
};
use colored::{Color, Colorize};
use env_logger::Builder;
use log::{LevelFilter, error, info, trace, warn};
use std::sync::Arc;
use text_to_ascii_art::to_art;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::time::Duration;
use tokio_util::sync::CancellationToken;

mod dns;
mod fingerprint;
mod http;
mod macros;
mod network_manager;
mod proxy;
mod rand;
mod settings;
mod tls;

struct AppState {
    settings: Settings,
    dns_resolver: DnsResolver,
}

pub struct TargetAddr {
    pub host: String,
    pub port: u16,
}

impl TargetAddr {
    #[must_use]
    pub fn as_tuple(&self) -> (&str, u16) {
        (&self.host, self.port)
    }
}

pub enum ProxyTarget {
    /// TCP-туннель через метод CONNECT (HTTPS, WSS и др)
    Tunnel(TargetAddr),
    /// Обычный HTTP
    Http(TargetAddr),
}

impl ProxyTarget {
    #[must_use]
    pub fn addr(&self) -> &TargetAddr {
        match self {
            Self::Tunnel(addr) | Self::Http(addr) => addr,
        }
    }

    #[must_use]
    pub fn is_tunnel(&self) -> bool {
        matches!(self, Self::Tunnel(_))
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let settings = Settings::new()?;
    let cli_args = settings.args.clone();
    let engine_config = &settings.engine;

    let max_connections = engine_config.max_concurrent_connections;
    let session_duration = Duration::from_secs(engine_config.max_session_duration_secs);
    let shutdown_timeout = Duration::from_secs(engine_config.shutdown_grace_period_secs);

    init_logger(&cli_args.log_level);

    display_app_info(&cli_args);

    NetworkManager::set_proxy_mode(&cli_args, true)?;

    let dns_resolver = DnsResolver::new(&cli_args.dns_mode, &cli_args.dns_qtype, &cli_args.dns_provider);

    let addr = format!("{}:{}", cli_args.ip, cli_args.port);
    let listener = TcpListener::bind(addr).await?;
    info!("Listener is running on port: {}", cli_args.port);

    let app_state = Arc::new(AppState { settings, dns_resolver });

    // Ограничение количества одновременных соединений (чтоб не исчерпать файловые дескрипторы)
    let connection_pool = Arc::new(Semaphore::new(max_connections));
    let cancel_token = CancellationToken::new();
    let ctrl_c_token = cancel_token.clone();

    tokio::spawn(async move {
        tokio::signal::ctrl_c().await.ok();
        println!("\nShutdown signal received (CTRL+C)\n");
        ctrl_c_token.cancel();
    });

    loop {
        let stream_in = tokio::select! {
            biased;
            () = cancel_token.cancelled() => break,
            res = listener.accept() => {
                match res {
                    Ok((stream, _)) => stream,
                    Err(err) => {
                        error!("Accept error: {err}");
                        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                        continue;
                    }
                }
            }
        };

        let permit = tokio::select! {
            biased;
            () = cancel_token.cancelled() => break,
            maybe_permit = connection_pool.clone().acquire_owned() => maybe_permit.expect("Semaphore closed"),
        };

        let state_clone = Arc::clone(&app_state);
        let task_token = cancel_token.clone();

        tokio::spawn(async move {
            let _permit = permit;

            tokio::select! {
                biased;
                () = task_token.cancelled() => {
                    trace!("Session closing due to shutdown...");
                }
                _ = tokio::time::timeout(
                    session_duration,
                    ProxyHandler::handle_connection(stream_in, state_clone, task_token.clone()),
                ) => {}
            }
        });
    }

    info!("Waiting for all connections to close...");
    let max_concurrent_conn = u32::try_from(max_connections)?;
    let shutdown_wait = connection_pool.acquire_many(max_concurrent_conn);

    if tokio::time::timeout(shutdown_timeout, shutdown_wait).await.is_err() {
        warn!("Shutdown timed out, forcing exit...");
    }

    info!("All connections closed. Shutdown complete!");

    NetworkManager::set_proxy_mode(&cli_args, false)?;

    Ok(())
}

/// Настройка уровня логгирования и инициализация Logger
fn init_logger(log_level: &LogLevel) {
    let level = match log_level {
        LogLevel::Off => LevelFilter::Off,
        LogLevel::Error => LevelFilter::Error,
        LogLevel::Warn => LevelFilter::Warn,
        LogLevel::Info => LevelFilter::Info,
        LogLevel::Debug => LevelFilter::Debug,
        LogLevel::Trace => LevelFilter::Trace,
    };
    Builder::new()
        .filter_level(LevelFilter::Info) // Для dependency
        .filter_module("omoikane", level)
        .init();
}

/// Отрисовка баннера и текущих настроек в терминале
fn display_app_info(args: &CliArgs) {
    if args.silent {
        return;
    }

    if let Ok(banner) = to_art("OMOIKANE".to_string(), "standard", 0, 0, 0) {
        let colors = [
            Color::BrightCyan,
            Color::Cyan,
            Color::Blue,
            Color::BrightBlue,
            Color::Magenta,
            Color::BrightMagenta,
        ];

        for (i, line) in banner.lines().enumerate() {
            let color = colors[i % colors.len()];
            println!("{}", line.color(color).bold());
        }
    }

    // Определяем отображение значения TTL более надежным способом
    let greased_padding_display = if args.tls_greased_padding { "True" } else { "False" };
    let (fake_ttl_mode_display, fake_ttl_value_display) = if matches!(args.tls_split_mode, TlsSplitMode::None) {
        ("N/A".to_string(), "N/A".to_string())
    } else {
        let mode = format!("{:?}", args.tls_fake_ttl_mode);
        let value = if matches!(args.tls_fake_ttl_mode, TtlStrategy::None) {
            "N/A".to_string()
        } else {
            args.tls_fake_ttl_value.to_string()
        };

        (mode, value)
    };

    println!("\nAPP:");
    println!("  • {:<16} : {}", "IP", args.ip);
    println!("  • {:<16} : {}", "PORT", args.port);
    println!("  • {:<16} : {:?}", "LOG LEVEL", args.log_level);
    println!("DNS:");
    println!("  • {:<16} : {:?}", "MODE", args.dns_mode);
    println!("  • {:<16} : {:?}", "QTYPE", args.dns_qtype);
    println!("  • {:<16} : {:?}", "PROVIDER", args.dns_provider);
    println!("HTTP:");
    println!("  • {:<16} : {:?}", "SPLIT MODE", args.http_split_mode);
    println!("HTTPS (TLS):");
    println!("  • {:<16} : {:?}", "SPLIT MODE", args.tls_split_mode);
    println!("  • {:<16} : {}", "FAKE TTL MODE", fake_ttl_mode_display);
    println!("  • {:<16} : {}", "FAKE TTL VALUE", fake_ttl_value_display);
    println!("  • {:<16} : {}", "GREASED PADDING", greased_padding_display);
}
