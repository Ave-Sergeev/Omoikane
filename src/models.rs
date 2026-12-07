use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);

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

pub struct HandshakeResult {
    pub host: String,
    pub port: u16,
    pub protocol: ProtocolKind,
}
