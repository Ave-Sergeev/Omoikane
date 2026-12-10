use std::collections::HashMap;
use std::fmt::{self, Display};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use aes::Aes256;
use ctr::Ctr128BE;
use tokio::sync::RwLock;

static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);

pub type Aes256Ctr = Ctr128BE<Aes256>;

pub struct CryptoBridge {
    pub client_dec: Aes256Ctr,   // Расшифровывает поток от клиента (с secret)
    pub client_enc: Aes256Ctr,   // Шифрует ответы для клиента (с secret)
    pub upstream_enc: Aes256Ctr, // Шифрует поток к Telegram WS (без secret)
    pub upstream_dec: Aes256Ctr, // Расшифровывает ответы от Telegram WS (без secret)
}

pub enum ConnectionKind {
    Proxy,
    Mtproto,
}

pub type TgDcCache = Arc<RwLock<HashMap<DcKey, DcInfo>>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DcKey {
    pub dc_id: i16,
    pub is_media: bool,
}

#[derive(Clone, Debug)]
pub struct DcInfo {
    pub ip: IpAddr,          // Конкретный IPv4-адрес сервера
    pub host: String,        // Доменное имя (например `pluto.web.telegram.org`, `kws2.web.telegram.org`)
    pub updated_at: Instant, // Временная метка создания/обновления записи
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

#[derive(Debug, Clone, Copy)]
pub struct SessionCtx {
    pub id: u64,
    pub peer_addr: SocketAddr,
}

impl SessionCtx {
    pub fn new(peer_addr: SocketAddr) -> Self {
        Self {
            id: NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed),
            peer_addr,
        }
    }
}

impl fmt::Display for SessionCtx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "#{:04x} | {}", self.id, self.peer_addr)
    }
}

pub enum ProtocolKind {
    Http { header_buffer: Vec<u8>, is_tunnel: bool },
    Socks5,
}

impl Display for ProtocolKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Http { is_tunnel: true, .. } => f.write_str("HTTP-TUNNEL"),
            Self::Http { is_tunnel: false, .. } => f.write_str("HTTP"),
            Self::Socks5 => f.write_str("SOCKS5"),
        }
    }
}

pub struct HandshakeResult {
    pub host: String,
    pub port: u16,
    pub protocol: ProtocolKind,
}
