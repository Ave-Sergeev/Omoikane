use crate::http::HttpMangler;
use crate::models::{ProxyTarget, TargetAddr};
use crate::rand::SmallRng;
use crate::settings::HttpSplitMode;
use crate::{AppState, SessionCtx};
use crate::{dns::DnsError, settings::TlsSplitMode, tls::TlsMangler};

use log::{debug, info, warn};
use std::io::Error;
use std::io::ErrorKind;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, copy_bidirectional};
use tokio::net::TcpStream;
use tokio::time::error::Elapsed;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

#[derive(Error, Debug)]
pub enum ProxyError {
    #[error("I/O error: {0}")]
    Io(#[from] Error),

    #[error("Timeout")]
    Timeout(#[from] Elapsed),

    #[error("Bad request: {0}")]
    BadRequest(String),

    #[error("Manipulation failed ({stage}): {details}")]
    Manipulation { stage: &'static str, details: String },

    #[error("Relay error to {host}: {source}")]
    Relay { host: String, source: Error },

    #[error("DNS error: {0}")]
    Dns(#[from] DnsError),
}

pub struct ProxyHandler;

impl ProxyHandler {
    /// Обработка подключения (TCP-Stream) с модификацией и пробросом трафика в обе стороны
    #[allow(clippy::too_many_lines)]
    pub async fn handle_connection(
        stream_in: TcpStream,
        state: Arc<AppState>,
        cancel_token: CancellationToken,
        session_ctx: SessionCtx,
    ) -> Result<(), ProxyError> {
        stream_in.set_nodelay(true)?;

        let mut rng = SmallRng::new();

        let args = &state.settings.args;
        let engine = &state.settings.engine;

        let socket_ref = socket2::SockRef::from(&stream_in);
        let keepalive = socket2::TcpKeepalive::new()
            .with_time(Duration::from_secs(engine.keepalive.time_secs))
            .with_interval(Duration::from_secs(engine.keepalive.interval_secs))
            .with_retries(engine.keepalive.retries);
        if let Err(err) = socket_ref.set_tcp_keepalive(&keepalive) {
            warn!("[{session_ctx}] Failed to set TCP Keepalive: {err}");
        }

        let mut reader = BufReader::with_capacity(engine.buffer_capacity, stream_in);
        let mut header_buffer = Vec::new();
        let mut line = String::new();

        loop {
            line.clear();
            match reader.read_line(&mut line).await {
                Ok(0) => break,
                Err(ref err) if err.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(err) => return Err(err.into()),
                Ok(_) => {
                    header_buffer.extend_from_slice(line.as_bytes());
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                }
            }
        }

        if header_buffer.is_empty() {
            debug!("[{session_ctx}] Empty request headers, closing stream");
            return Ok(());
        }

        let target = Self::extract_target(&header_buffer)?;

        let (host, port) = target.addr().as_tuple();
        let is_https = target.is_tunnel();

        debug!("[{session_ctx}] Resolving and connecting to {host}:{port}");
        let mut stream_out = timeout(
            Duration::from_millis(engine.dns_connect_timeout_millis),
            state.dns_resolver.race_connect_to_target(host, port, &session_ctx),
        )
        .await??;

        let remote_addr = stream_out
            .peer_addr()
            .map_or_else(|_| "Unknown".into(), |a| a.to_string());
        let proto = if is_https { "TUNNEL" } else { "HTTP" };

        info!("[{session_ctx}] {proto} -> {host}:{port} (resolved: {remote_addr})");

        if is_https {
            let ack = "HTTP/1.1 200 Connection Established\r\n\r\n";
            reader.write_all(ack.as_bytes()).await?;
            debug!("[{session_ctx}] Sent 200 Connection Established. Start reading ClientHello..");

            // Вычитываем полную TLS-record (ожидаем ClientHello)
            let mut tls_record =
                TlsMangler::read_full_record(&mut reader)
                    .await
                    .map_err(|err| ProxyError::Manipulation {
                        stage: "TLS Read",
                        details: err.to_string(),
                    })?;

            debug!("[{session_ctx}] Read TLS-ClientHello ({} bytes)", tls_record.len());

            if args.tls_greased_padding {
                // Подготавливаем данные TLS (пытаемся модифицировать GREASE & Padding)
                tls_record =
                    TlsMangler::prepare_tls_data(&mut rng, &tls_record, &engine.tls_client_hello_shaping, &session_ctx);
                debug!("[{session_ctx}] Applied TLS GREASE & Padding (new size: {} bytes)", tls_record.len());
            }

            match args.tls_split_mode {
                TlsSplitMode::None => {
                    debug!("[{session_ctx}] Sending TLS-ClientHello without fragmentation");
                    stream_out.write_all(&tls_record).await?;
                }
                TlsSplitMode::Sni | TlsSplitMode::Random => {
                    debug!("[{session_ctx}] Fragmenting TLS-ClientHello (mode: {:?})", args.tls_split_mode);
                    TlsMangler::tls_fragmentation(&mut rng, args, engine, &mut stream_out, &tls_record, &session_ctx)
                        .await
                        .map_err(|err| ProxyError::Manipulation {
                            stage: "TLS Fragment",
                            details: err.to_string(),
                        })?;
                }
            }
        } else {
            match args.http_split_mode {
                HttpSplitMode::None => {
                    debug!(
                        "[{session_ctx}] Forwarding HTTP headers without fragmentation ({} bytes)",
                        header_buffer.len()
                    );
                    stream_out
                        .write_all(&header_buffer)
                        .await
                        .map_err(|err| ProxyError::Relay {
                            host: host.into(),
                            source: err,
                        })?;
                }
                HttpSplitMode::Fragment => {
                    debug!("[{session_ctx}] Start modified and fragmenting HTTP headers");
                    // Модифицируем HTTP-headers
                    let modified_headers = HttpMangler::modify_http_headers(&mut rng, &header_buffer, &session_ctx)
                        .map_err(|err| ProxyError::Manipulation {
                            stage: "HTTP Mangle",
                            details: err.to_string(),
                        })?;

                    // Фрагментируем и отправляем HTTP-headers
                    HttpMangler::send_split_request(
                        &mut rng,
                        &engine.http_fragmentation,
                        &mut stream_out,
                        &modified_headers,
                        &session_ctx,
                    )
                    .await
                    .map_err(|err| ProxyError::Manipulation {
                        stage: "HTTP Fragment",
                        details: err.to_string(),
                    })?;
                }
            }

            // Доотправляем остатки данных из буфера
            let pending_data = reader.buffer();
            if !pending_data.is_empty() {
                let len = pending_data.len();
                debug!("[{session_ctx}] Flushing {len} pending bytes from buffer");

                stream_out
                    .write_all(pending_data)
                    .await
                    .map_err(|err| ProxyError::Relay {
                        host: host.into(),
                        source: err,
                    })?;
                reader.consume(len);
            }
        }

        let mut stream_in = reader;

        debug!("[{session_ctx}] Starting bidirectional relay with {host}:{port}");
        let relay_task = copy_bidirectional(&mut stream_in, &mut stream_out);

        let idle_timeout = Duration::from_secs(engine.tcp_idle_timeout_secs);
        let relay_fut = timeout(idle_timeout, relay_task);

        let outcome = tokio::select! {
            biased;
            () = cancel_token.cancelled() => None,
            res = relay_fut => Some(res),
        };

        match outcome {
            None => debug!("[{session_ctx}] Relay cancelled for {host}"),
            Some(Err(_)) => debug!("[{session_ctx}] Relay to {host} timed out (idle)"),
            Some(Ok(Ok((up, down)))) => {
                info!("[{session_ctx}] Relay finished for {host}:{port} | Up: {up} Bytes | Down: {down} Bytes");
            }
            Some(Ok(Err(err))) => match err.kind() {
                ErrorKind::NotConnected | ErrorKind::BrokenPipe | ErrorKind::ConnectionReset => {
                    debug!("[{session_ctx}] Connection to {host} closed by peer ({:?})", err.kind());
                }
                _ => debug!("[{session_ctx}] Relay error with {host}: {err}"),
            },
        }

        Ok(())
    }

    fn extract_target(buffer: &[u8]) -> Result<ProxyTarget, ProxyError> {
        if buffer.is_empty() {
            return Err(ProxyError::BadRequest("Empty buffer".into()));
        }

        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut req = httparse::Request::new(&mut headers);

        let status = req
            .parse(buffer)
            .map_err(|err| ProxyError::BadRequest(err.to_string()))?;

        if status.is_partial() {
            return Err(ProxyError::BadRequest("Incomplete headers".into()));
        }

        let method = req.method.ok_or(ProxyError::BadRequest("Missing method".into()))?;
        let is_connect = method == "CONNECT";

        let raw_host = if is_connect {
            req.path.ok_or(ProxyError::BadRequest("Missing path".into()))?
        } else {
            let host_header = req
                .headers
                .iter()
                .find(|h| h.name.eq_ignore_ascii_case("Host"))
                .ok_or(ProxyError::BadRequest("Host header not found".into()))?;

            std::str::from_utf8(host_header.value).map_err(|err| ProxyError::BadRequest(err.to_string()))?
        };

        let default_port = if is_connect { 443 } else { 80 };

        // TODO: Подумать над обработкой ipv6
        let (host, port) = match raw_host.rsplit_once(':') {
            Some((maybe_host, maybe_port)) => {
                let parsed_port = maybe_port
                    .parse::<u16>()
                    .map_err(|_| ProxyError::BadRequest("Invalid port".into()))?;
                (maybe_host.to_string(), parsed_port)
            }
            None => (raw_host.to_string(), default_port),
        };

        if host.is_empty() {
            return Err(ProxyError::BadRequest("Empty host".into()));
        }

        let address = TargetAddr { host, port };

        Ok(if is_connect {
            ProxyTarget::Tunnel(address)
        } else {
            ProxyTarget::Http(address)
        })
    }
}
