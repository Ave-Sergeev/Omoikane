use std::io::Error;
use std::io::ErrorKind;
use std::net::SocketAddr;

use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use log::{debug, info, trace, warn};
use thiserror::Error;
use tokio::io::AsyncReadExt;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, copy_bidirectional};
use tokio::net::TcpStream;
use tokio::pin;
use tokio::time::error::Elapsed;
use tokio::time::{Duration, Instant, sleep, timeout};
use tokio_util::sync::CancellationToken;

use crate::SharedState;
use crate::http::HttpMangler;
use crate::models::{HandshakeResult, ProtocolKind, ProxyTarget, TargetAddr};
use crate::rand::SmallRng;
use crate::settings::HttpSplitMode;
use crate::settings::ProxyEngineConfig;
use crate::telegram::TgProxyError;
use crate::{AppState, SessionCtx};
use crate::{dns::DnsError, settings::TlsSplitMode, tls::TlsMangler};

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

    #[error("Telegram proxy error: {0}")]
    TgProxy(#[from] TgProxyError),
}

pub struct ProxyHandler;

impl ProxyHandler {
    /// Обработка подключения (TCP-Stream)
    #[allow(clippy::too_many_lines)]
    pub async fn handle_connection(
        stream_in: TcpStream,
        state: SharedState,
        cancel_token: CancellationToken,
        session_ctx: SessionCtx,
    ) -> Result<(), ProxyError> {
        let mut rng = SmallRng::new();
        let proxy_config = &state.settings.proxy_engine;

        Self::configure_tcp_socket(&stream_in, proxy_config, "inbound", &session_ctx)?;

        let mut reader = BufReader::with_capacity(proxy_config.buffer_capacity, stream_in);

        // Подсматриваем первый байт входящего потока
        let buf = reader.fill_buf().await?;
        if buf.is_empty() {
            debug!("[{session_ctx}] Empty stream, closing connection");
            return Ok(());
        }

        let maybe_handshake = match buf[0] {
            0x04 => {
                warn!("[{session_ctx}] SOCKS4 is not supported, closing connection");
                let _ = reader.write_all(&[0x00, 0x5B, 0, 0, 0, 0, 0, 0]).await;
                return Ok(());
            }
            0x05 => Some(Self::handshake_socks5(&mut reader, &session_ctx).await?),
            _ => Self::handshake_http(&mut reader, &session_ctx).await?,
        };

        let Some(HandshakeResult { host, port, protocol }) = maybe_handshake else {
            return Ok(());
        };
        debug!("[{session_ctx}] Resolving and connecting to {host}:{port}");

        let connect_fut = async {
            // Выполнение DNS-resolve доменного имени (host)
            let socket_addrs = state.dns_resolver.resolve_to_socket(&host, port, &session_ctx).await?;
            // Создание подключения к целевому серверу используя параллельный Happy Eyeballs
            Self::race_connect(socket_addrs, &host, port, &session_ctx).await
        };

        let connect_res =
            timeout(Duration::from_millis(state.settings.proxy_engine.connect_timeout_millis), connect_fut).await;

        let mut stream_out = match connect_res {
            Ok(Ok(stream)) => stream,
            Ok(Err(err)) => {
                Self::send_connect_error(&mut reader, &protocol).await;
                return Err(err.into());
            }
            Err(elapsed) => {
                Self::send_connect_error(&mut reader, &protocol).await;
                return Err(elapsed.into());
            }
        };

        Self::configure_tcp_socket(&stream_out, proxy_config, "outbound", &session_ctx)?;

        let remote_addr = stream_out
            .peer_addr()
            .map_or_else(|_| "Unknown".into(), |socket_addr| socket_addr.to_string());

        info!("[{session_ctx}] {protocol} -> {host}:{port} (resolved: {remote_addr})");

        // Подтверждение клиенту и обработка первого пакета
        match protocol {
            ProtocolKind::Http {
                header_buffer,
                is_tunnel,
            } => {
                if is_tunnel {
                    let ack = "HTTP/1.1 200 Connection Established\r\n\r\n";
                    reader.write_all(ack.as_bytes()).await?;
                    debug!("[{session_ctx}] Sent 200 Connection Established. Start reading ClientHello..");

                    Self::process_tls_stream(&mut reader, &mut stream_out, &state, &mut rng, &session_ctx).await?;
                } else {
                    Self::process_http_stream(
                        &mut reader,
                        &mut stream_out,
                        &header_buffer,
                        &host,
                        &state,
                        &mut rng,
                        &session_ctx,
                    )
                    .await?;
                }
            }
            ProtocolKind::Socks5 => {
                // Отправляем клиенту успех (REP = 0x00, ATYP = IPv4 0.0.0.0:0)
                reader.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
                debug!("[{session_ctx}] Sent SOCKS5 Reply Success (REP=0x00). Start streaming payload..");

                Self::process_socks_payload(&mut reader, &mut stream_out, &host, &state, &mut rng, &session_ctx)
                    .await?;
            }
        }

        let mut stream_in = reader;

        // Запускаем двунаправленную передачу (bidirectional relay)
        debug!("[{session_ctx}] Starting bidirectional relay with {host}:{port}");
        let relay_task = copy_bidirectional(&mut stream_in, &mut stream_out);

        let idle_timeout = Duration::from_secs(proxy_config.tcp_idle_timeout_secs);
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

    fn configure_tcp_socket(
        stream: &TcpStream,
        config: &ProxyEngineConfig,
        direction: &str,
        session_ctx: &SessionCtx,
    ) -> std::io::Result<()> {
        stream.set_nodelay(true)?;

        let keepalive = socket2::TcpKeepalive::new()
            .with_time(Duration::from_secs(config.keepalive.time_secs))
            .with_interval(Duration::from_secs(config.keepalive.interval_secs))
            .with_retries(config.keepalive.retries);

        if let Err(err) = socket2::SockRef::from(stream).set_tcp_keepalive(&keepalive) {
            warn!("[{session_ctx}] Failed to set {direction} TCP Keepalive: {err}");
        }

        Ok(())
    }

    async fn send_connect_error(reader: &mut BufReader<TcpStream>, protocol: &ProtocolKind) {
        match protocol {
            ProtocolKind::Socks5 => {
                // 0x05 = SOCKS5, 0x04 = Host unreachable (или 0x01 = General failure),
                // 0x00 = RSV, 0x01 = IPv4, [0; 4] = 0.0.0.0, [0; 2] = port 0
                let reply = [0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
                let _ = reader.write_all(&reply).await;
                let _ = reader.flush().await;
            }
            ProtocolKind::Http { is_tunnel: true, .. } => {
                let _ = reader
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                let _ = reader.flush().await;
            }
            ProtocolKind::Http { is_tunnel: false, .. } => {
                let _ = reader
                    .write_all(
                        b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 11\r\nConnection: close\r\n\r\nBad Gateway",
                    )
                    .await;
                let _ = reader.flush().await;
            }
        }
    }

    async fn handshake_http(
        reader: &mut BufReader<TcpStream>,
        session_ctx: &SessionCtx,
    ) -> Result<Option<HandshakeResult>, ProxyError> {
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
            return Ok(None);
        }

        let target = Self::extract_target(&header_buffer)?;
        let (host, port) = target.addr().as_tuple();
        let is_tunnel = target.is_tunnel();

        Ok(Some(HandshakeResult {
            host: host.to_string(),
            port,
            protocol: ProtocolKind::Http {
                header_buffer,
                is_tunnel,
            },
        }))
    }

    async fn process_tls_stream(
        reader: &mut BufReader<TcpStream>,
        stream_out: &mut TcpStream,
        state: &AppState,
        rng: &mut SmallRng,
        session_ctx: &SessionCtx,
    ) -> Result<(), ProxyError> {
        let args = &state.settings.cli_args;
        let engine = &state.settings.proxy_engine;

        // Вычитываем полную TLS-record (ожидаем ClientHello)
        let mut tls_record = TlsMangler::read_full_record(reader)
            .await
            .map_err(|err| ProxyError::Manipulation {
                stage: "TLS Read",
                details: err.to_string(),
            })?;

        debug!("[{session_ctx}] Read TLS-ClientHello ({} bytes)", tls_record.len());

        if args.tls_fingerprint_entropy {
            // Подготавливаем данные TLS (пытаемся модифицировать TLS-Handshake)
            tls_record = TlsMangler::prepare_tls_data(rng, &tls_record, &engine.tls_client_hello_shaping, session_ctx);
            debug!("[{session_ctx}] Applied TLS GREASE & Padding (new size: {} bytes)", tls_record.len());
        }

        match args.tls_split_mode {
            TlsSplitMode::None => {
                debug!("[{session_ctx}] Sending TLS-ClientHello without fragmentation");
                stream_out.write_all(&tls_record).await?;
            }
            TlsSplitMode::Sni | TlsSplitMode::Random => {
                debug!("[{session_ctx}] Fragmenting TLS-ClientHello (mode: {:?})", args.tls_split_mode);
                TlsMangler::tls_fragmentation(rng, args, engine, stream_out, &tls_record, session_ctx)
                    .await
                    .map_err(|err| ProxyError::Manipulation {
                        stage: "TLS Fragment",
                        details: err.to_string(),
                    })?;
            }
        }

        Ok(())
    }

    async fn process_http_stream(
        reader: &mut BufReader<TcpStream>,
        stream_out: &mut TcpStream,
        header_buffer: &[u8],
        host: &str,
        state: &AppState,
        rng: &mut SmallRng,
        session_ctx: &SessionCtx,
    ) -> Result<(), ProxyError> {
        let cli_args = &state.settings.cli_args;
        let proxy_config = &state.settings.proxy_engine;

        match cli_args.http_split_mode {
            HttpSplitMode::None => {
                debug!(
                    "[{session_ctx}] Forwarding HTTP headers without fragmentation ({} bytes)",
                    header_buffer.len()
                );
                stream_out
                    .write_all(header_buffer)
                    .await
                    .map_err(|err| ProxyError::Relay {
                        host: host.into(),
                        source: err,
                    })?;
            }
            HttpSplitMode::Fragment => {
                debug!("[{session_ctx}] Start modified and fragmenting HTTP headers");
                // Модифицируем HTTP-headers
                let modified_headers =
                    HttpMangler::modify_http_headers(rng, header_buffer, session_ctx).map_err(|err| {
                        ProxyError::Manipulation {
                            stage: "HTTP Mangle",
                            details: err.to_string(),
                        }
                    })?;

                // Фрагментируем и отправляем HTTP-headers
                HttpMangler::send_split_request(
                    rng,
                    &proxy_config.http_fragmentation,
                    stream_out,
                    &modified_headers,
                    session_ctx,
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

        Ok(())
    }

    async fn process_socks_payload(
        reader: &mut BufReader<TcpStream>,
        stream_out: &mut TcpStream,
        host: &str,
        state: &AppState,
        rng: &mut SmallRng,
        session_ctx: &SessionCtx,
    ) -> Result<(), ProxyError> {
        // Подглядываем первый байт payload внутри установленного SOCKS-туннеля
        let buf = reader.fill_buf().await?;
        if buf.is_empty() {
            debug!("[{session_ctx}] Empty SOCKS payload, closing connection");
            return Ok(());
        }

        if buf[0] == 0x16 {
            // Если это TLS-ClientHello ...
            debug!("[{session_ctx}] Detected TLS-ClientHello inside SOCKS tunnel");
            Self::process_tls_stream(reader, stream_out, state, rng, session_ctx).await?;
        } else if Self::looks_like_http(buf) {
            // Если это HTTP-методы ...
            debug!("[{session_ctx}] Detected plain HTTP inside SOCKS tunnel");
            let headers = Self::read_http_headers(reader).await?;
            if !headers.is_empty() {
                Self::process_http_stream(reader, stream_out, &headers, host, state, rng, session_ctx).await?;
            }
        } else {
            // Если это любой другой протокол ...
            debug!(
                "[{session_ctx}] Unknown payload in SOCKS (first byte: {:#04x}). Bypassing enabled",
                buf[0]
            );
        }

        Ok(())
    }

    async fn handshake_socks5(
        reader: &mut BufReader<TcpStream>,
        session_ctx: &SessionCtx,
    ) -> Result<HandshakeResult, ProxyError> {
        // Приветствие клиента: [VER, NMETHODS]
        let mut header = [0u8; 2];
        reader.read_exact(&mut header).await?;

        if header[0] != 0x05 {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "Invalid SOCKS5 version").into());
        }

        let nmethods = header[1] as usize;
        let mut methods = vec![0u8; nmethods];
        reader.read_exact(&mut methods).await?;

        // Проверяем поддержку метода 0x00 (без аутентификации)
        if !methods.contains(&0x00) {
            let _ = reader.write_all(&[0x05, 0xFF]).await;
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "SOCKS5 client requires authentication",
            )
            .into());
        }

        // Отвечаем: версия 5, метод 0x00 (NO AUTHENTICATION REQUIRED)
        reader.write_all(&[0x05, 0x00]).await?;

        // Запрос на соединение: [VER, CMD, RSV, ATYP]
        let mut req_header = [0u8; 4];
        reader.read_exact(&mut req_header).await?;

        if req_header[0] != 0x05 {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "Invalid SOCKS5 request version").into());
        }

        // Поддерживаем только TCP CONNECT (0x01)
        if req_header[1] != 0x01 {
            // REP = 0x07 (Command not supported)
            let _ = reader.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                format!("Unsupported SOCKS5 command: {:#04x}", req_header[1]),
            )
            .into());
        }

        // Читаем адрес назначения в зависимости от ATYP
        let host = match req_header[3] {
            // IPv4 (4 байта)
            0x01 => {
                let mut ip = [0u8; 4];
                reader.read_exact(&mut ip).await?;
                std::net::Ipv4Addr::from(ip).to_string()
            }
            // Доменное имя (1 байт длина + N байт домен)
            0x03 => {
                let len = reader.read_u8().await? as usize;
                if len == 0 {
                    return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "Empty SOCKS5 domain").into());
                }
                let mut domain = vec![0u8; len];
                reader.read_exact(&mut domain).await?;
                String::from_utf8(domain).map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, "Invalid UTF-8 in SOCKS5 domain")
                })?
            }
            // IPv6 (16 байт)
            0x04 => {
                let mut ip = [0u8; 16];
                reader.read_exact(&mut ip).await?;
                std::net::Ipv6Addr::from(ip).to_string()
            }
            atyp => {
                // REP = 0x08 (Address type not supported)
                let _ = reader.write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    format!("Unsupported SOCKS5 address type: {atyp:#04x}"),
                )
                .into());
            }
        };

        // Читаем порт (2 байта, Big-Endian)
        let port = reader.read_u16().await?;

        debug!("[{session_ctx}] SOCKS5 CONNECT target: {host}:{port}");

        Ok(HandshakeResult {
            host,
            port,
            protocol: ProtocolKind::Socks5,
        })
    }

    /// Параллельное открытие соединений (Happy Eyeballs) для выбора рабочего маршрута
    async fn race_connect(
        raw_addrs: Vec<SocketAddr>,
        host: &str,
        port: u16,
        session_ctx: &SessionCtx,
    ) -> Result<TcpStream, DnsError> {
        // Чередуем IPv6 и IPv4, чтобы сломанный IPv6 не задерживал подключение
        let socket_addrs = Self::interleave_addrs(raw_addrs);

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

    async fn read_http_headers(reader: &mut BufReader<TcpStream>) -> Result<Vec<u8>, ProxyError> {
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

        Ok(header_buffer)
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

    fn looks_like_http(buf: &[u8]) -> bool {
        const HTTP_METHODS: &[&[u8]] = &[
            b"GET ",
            b"POST ",
            b"HEAD ",
            b"PUT ",
            b"DELETE ",
            b"OPTIONS ",
            b"PATCH ",
            b"CONNECT ",
        ];

        HTTP_METHODS
            .iter()
            .any(|method| buf.len() >= method.len() && buf.starts_with(method))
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
