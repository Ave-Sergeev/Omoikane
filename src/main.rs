use colored::{Color, Colorize};
use env_logger::Builder;
use log::{LevelFilter, debug, error, info, warn};
use std::sync::Arc;
use text_to_ascii_art::to_art;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::time::Duration;
use tokio_util::sync::CancellationToken;

use crate::{
    dns::DnsResolver,
    models::{ConnectionKind, SessionCtx},
    network_manager::NetworkManager,
    proxy::{ProxyError, ProxyHandler},
    settings::{CliArgs, LogLevel, Settings, TlsSplitMode, TtlStrategy},
    telegram::TgMangler,
};

mod dns;
mod fingerprint;
mod http;
mod macros;
mod models;
mod network_manager;
mod proxy;
mod rand;
mod settings;
mod telegram;
mod tls;

struct AppState {
    settings: Settings,
    tg_mangler: TgMangler,
    dns_resolver: DnsResolver,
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

    NetworkManager::set_proxy_mode(&cli_args, true)
        .inspect_err(|err| error!("Failed to enable system proxy mode: {err}"))?;

    let dns_resolver = DnsResolver::new(&cli_args, &engine_config.dns_resolver)?;
    let tg_mangler = TgMangler::new(dns_resolver.clone());

    let addr = format!("{}:{}", cli_args.ip, cli_args.port);
    debug!("Binding TCP listener (HTTP/SOCKS) to {addr}...");
    let listener = TcpListener::bind(&addr).await.inspect_err(|err| {
        error!("Failed to bind TCP listener (HTTP/SOCKS) to {addr}: {err}");
        let _ = NetworkManager::set_proxy_mode(&cli_args, false);
    })?;
    info!("Listener (HTTP/SOCKS) is running on: {addr}");

    let mt_addr = format!("{}:{}", cli_args.ip, 1443);
    debug!("Binding TCP listener (MTProto) to {mt_addr}...");
    let mtproto_listener = TcpListener::bind(&mt_addr).await.inspect_err(|err| {
        error!("Failed to bind listener (MTProto) to {mt_addr}: {err}");
    })?;
    info!("Listener (MTProto) is running on: {mt_addr}");

    let tg_proxy_uri = TgMangler::apply_proxy_uri(&cli_args.ip, 1443, "0123456789abcdef0123456789abcdef");
    info!("URI для подключения (в Telegram): {tg_proxy_uri}");

    let app_state = Arc::new(AppState {
        settings,
        tg_mangler,
        dns_resolver,
    });

    // Ограничение количества одновременных соединений (чтоб не исчерпать файловые дескрипторы)
    let connection_pool = Arc::new(Semaphore::new(max_connections));
    let cancel_token = CancellationToken::new();

    spawn_shutdown_handler(cancel_token.clone());

    loop {
        let (stream_in, peer_addr, connection_kind) = tokio::select! {
            biased;
            () = cancel_token.cancelled() => {
              debug!("Accept loop interrupted by cancellation token");
              break
            },
            res = listener.accept() => {
                match res {
                    Ok((stream, addr)) => (stream, addr, ConnectionKind::Proxy),
                    Err(err) => {
                        error!("Accept error: {err}");
                        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                        continue;
                    }
                }
            },
            res = mtproto_listener.accept() => {
                match res {
                    Ok((stream, addr)) => (stream, addr, ConnectionKind::Mtproto),
                    Err(err) => {
                        error!("MTProto accept error: {err}");
                        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                        continue;
                    }
                }
            }
        };

        let session_ctx = SessionCtx::new(peer_addr);

        let available = connection_pool.available_permits();
        let active = max_connections.saturating_sub(available) + 1;
        debug!("[{session_ctx}] New client connection (active sessions: {active}/{max_connections})");

        if available == 0 {
            debug!("[{session_ctx}] Connection pool exhausted, waiting for a free slot...");
        }

        let permit = tokio::select! {
            biased;
            () = cancel_token.cancelled() => {
              debug!("Dropping pending connection from {peer_addr} due to shutdown");
              break
            },
            maybe_permit = connection_pool.clone().acquire_owned() => {
              maybe_permit.expect("Semaphore closed")
            },
        };

        let state_clone = Arc::clone(&app_state);
        let task_token = cancel_token.clone();

        tokio::spawn(async move {
            let _permit = permit;

            tokio::select! {
                biased;
                () = task_token.cancelled() => {
                    debug!("[{session_ctx}] Session aborted due to server shutdown");
                }
                result = async {
                    match connection_kind {
                        ConnectionKind::Proxy => {
                            tokio::time::timeout(
                                session_duration,
                                ProxyHandler::handle_connection(stream_in, state_clone, task_token.clone(), session_ctx),
                            )
                            .await
                        }
                        ConnectionKind::Mtproto => {
                          tokio::time::timeout(
                                  session_duration,
                                  TgMangler::handle_mtproto_client(stream_in, state_clone, session_ctx),
                              )
                              .await
                              .map(|res| res.map_err(ProxyError::from))
                        }
                    }
                } => {
                  match result {
                          Ok(Ok(())) => {
                              debug!("[{session_ctx}] Session completed normally");
                          }
                          Ok(Err(err)) => {
                              warn!("[{session_ctx}] Session ended with error: {err}");
                          }
                          Err(_) => {
                              debug!("[{session_ctx}] Session timed out after {session_duration:?}");
                          }
                      }
                }
            }
        });
    }

    graceful_shutdown(&connection_pool, max_connections, shutdown_timeout).await;

    NetworkManager::set_proxy_mode(&cli_args, false)
        .inspect_err(|err| error!("Failed to disable system proxy mode: {err}"))?;
    debug!("System proxy mode disabled. Exiting main");

    Ok(())
}

/// Мягкое завершение всех активных соединений в пределах `shutdown_timeout`
async fn graceful_shutdown(connection_pool: &Semaphore, max_connections: usize, shutdown_timeout: Duration) {
    info!("Waiting for all connections to close...");

    let active_connections = max_connections.saturating_sub(connection_pool.available_permits());
    debug!("Active connections to drain: {active_connections}/{max_connections}");

    let Ok(max_concurrent_conn) = u32::try_from(max_connections) else {
        error!("Invalid max_connections value ({max_connections}), skipping connection drain");
        return;
    };

    let shutdown_wait = connection_pool.acquire_many(max_concurrent_conn);

    if tokio::time::timeout(shutdown_timeout, shutdown_wait).await.is_ok() {
        info!("All connections closed. Shutdown complete!");
    } else {
        let remaining = max_connections.saturating_sub(connection_pool.available_permits());
        warn!("Shutdown timed out, forcing exit (remaining active connections: {remaining})...");
    }
}

/// Запуск фоновой таски для перехвата сигнала остановки (CTRL+C)
fn spawn_shutdown_handler(token: CancellationToken) {
    tokio::spawn(async move {
        tokio::signal::ctrl_c().await.ok();
        println!("\nShutdown signal received (CTRL+C)\n");
        token.cancel();
    });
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
        .format_timestamp_millis()
        .init();
}

/// Отрисовка баннера (ASCII-art) и текущих настроек в терминале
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

    let tg_enabled_display = if args.tg_proxy_enabled { "True" } else { "False" };
    let fingerprint_entropy_display = if args.tls_fingerprint_entropy { "True" } else { "False" };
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
    println!("  • {:<16} : {}", "FINGERPRINT ENTROPY", fingerprint_entropy_display);
    println!("TELEGRAM:");
    println!("  • {:<16} : {}", "ENABLED", tg_enabled_display);
}
