//! Compact socket address representation for per-peer state.

use core::net::Ipv4Addr;
use core::net::Ipv6Addr;
use core::net::SocketAddr;
use core::net::SocketAddrV4;
use core::net::SocketAddrV6;

/// Compact IPv4/IPv6 socket address.
///
/// `core::net::SocketAddr` is 32 bytes on 32-bit targets because of enum
/// padding. This representation stores the same address and port in 20 bytes,
/// which matters when a peer keeps several candidate endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endpoint {
    V4 { addr: [u8; 4], port: u16 },
    V6 { addr: [u8; 16], port: u16 },
}

impl Endpoint {
    pub const fn from_socket_addr(addr: SocketAddr) -> Self {
        match addr {
            SocketAddr::V4(v4) => Self::V4 { addr: v4.ip().octets(), port: v4.port() },
            SocketAddr::V6(v6) => Self::V6 { addr: v6.ip().octets(), port: v6.port() },
        }
    }

    pub fn to_socket_addr(self) -> SocketAddr {
        match self {
            Self::V4 { addr, port } => SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]),
                port,
            )),
            Self::V6 { addr, port } => {
                SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(addr), port, 0, 0))
            }
        }
    }
}

impl From<SocketAddr> for Endpoint {
    fn from(addr: SocketAddr) -> Self {
        Self::from_socket_addr(addr)
    }
}

impl From<Endpoint> for SocketAddr {
    fn from(ep: Endpoint) -> Self {
        ep.to_socket_addr()
    }
}
