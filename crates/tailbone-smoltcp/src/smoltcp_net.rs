use core::net::IpAddr;
use core::net::Ipv4Addr;
#[cfg(feature = "proto-ipv6")]
use core::net::Ipv6Addr;
use core::net::SocketAddr;
use embedded_io_async::Error as IoError;
use embedded_io_async::ErrorKind;
use embedded_io_async::ErrorType;
use embedded_io_async::Read;
use embedded_io_async::Write;
use smoltcp::iface::SocketHandle;
use smoltcp::iface::SocketSet;
use smoltcp::socket::tcp;
use smoltcp::socket::udp;
use smoltcp::wire::IpAddress;
use smoltcp::wire::IpEndpoint;
#[cfg(feature = "proto-ipv4")]
use smoltcp::wire::Ipv4Address;
#[cfg(feature = "proto-ipv6")]
use smoltcp::wire::Ipv6Address;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmoltcpNetError {
    Closed,
    BufferFull,
    UnsupportedAddress,
}

impl core::fmt::Display for SmoltcpNetError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(self, f)
    }
}

impl core::error::Error for SmoltcpNetError {}

impl IoError for SmoltcpNetError {
    fn kind(&self) -> ErrorKind {
        match self {
            Self::Closed => ErrorKind::BrokenPipe,
            Self::BufferFull => ErrorKind::OutOfMemory,
            Self::UnsupportedAddress => ErrorKind::AddrNotAvailable,
        }
    }
}

pub fn to_smol_endpoint(addr: SocketAddr) -> Result<IpEndpoint, SmoltcpNetError> {
    let ip = match addr.ip() {
        #[cfg(feature = "proto-ipv4")]
        IpAddr::V4(v4) => IpAddress::Ipv4(Ipv4Address::from_octets(v4.octets())),
        #[cfg(feature = "proto-ipv6")]
        IpAddr::V6(v6) => IpAddress::Ipv6(Ipv6Address::from_octets(v6.octets())),
        #[allow(unreachable_patterns)]
        _ => return Err(SmoltcpNetError::UnsupportedAddress),
    };
    Ok(IpEndpoint::new(ip, addr.port()))
}

pub fn from_smol_endpoint(ep: IpEndpoint) -> SocketAddr {
    let ip = match ep.addr {
        #[cfg(feature = "proto-ipv4")]
        IpAddress::Ipv4(v4) => IpAddr::V4(Ipv4Addr::from(v4.octets())),
        #[cfg(feature = "proto-ipv6")]
        IpAddress::Ipv6(v6) => IpAddr::V6(Ipv6Addr::from(v6.octets())),
    };
    SocketAddr::new(ip, ep.port)
}

/// Non-blocking `smoltcp` TCP socket helper for `no_std` outer interfaces driven by a poll loop.
pub struct SmoltcpTcp<'a, 's, P> {
    sockets: &'a mut SocketSet<'s>,
    handle: SocketHandle,
    poll: P,
}

impl<'a, 's, P> SmoltcpTcp<'a, 's, P> {
    pub fn new(sockets: &'a mut SocketSet<'s>, handle: SocketHandle, poll: P) -> Self {
        Self { sockets, handle, poll }
    }
}

impl<P> ErrorType for SmoltcpTcp<'_, '_, P> {
    type Error = SmoltcpNetError;
}

impl<P, Fut> Read for SmoltcpTcp<'_, '_, P>
where
    P: FnMut(&mut SocketSet<'_>) -> Fut,
    Fut: core::future::Future<Output = ()>,
{
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        loop {
            let sock = self.sockets.get_mut::<tcp::Socket>(self.handle);
            if sock.can_recv() {
                if let Ok(n) = sock.recv_slice(buf)
                    && n > 0
                {
                    return Ok(n);
                }
            } else if !sock.may_recv() {
                return Ok(0);
            }
            (self.poll)(self.sockets).await;
        }
    }
}

impl<P, Fut> Write for SmoltcpTcp<'_, '_, P>
where
    P: FnMut(&mut SocketSet<'_>) -> Fut,
    Fut: core::future::Future<Output = ()>,
{
    async fn write(&mut self, buf: &[u8]) -> Result<usize, Self::Error> {
        loop {
            let sock = self.sockets.get_mut::<tcp::Socket>(self.handle);
            if sock.can_send() {
                let n = sock.send_slice(buf).map_err(|_| SmoltcpNetError::Closed)?;
                if n > 0 {
                    return Ok(n);
                }
            } else if !sock.may_send() {
                return Err(SmoltcpNetError::Closed);
            }
            (self.poll)(self.sockets).await;
        }
    }

    async fn flush(&mut self) -> Result<(), Self::Error> {
        (self.poll)(self.sockets).await;
        Ok(())
    }
}

/// Non-blocking `smoltcp` UDP socket helper for `no_std` outer interfaces driven by a poll loop.
pub struct SmoltcpUdp<'a, 's, P> {
    sockets: &'a mut SocketSet<'s>,
    handle: SocketHandle,
    local: Option<SocketAddr>,
    poll: P,
}

impl<'a, 's, P> SmoltcpUdp<'a, 's, P> {
    pub fn new(
        sockets: &'a mut SocketSet<'s>,
        handle: SocketHandle,
        local: Option<SocketAddr>,
        poll: P,
    ) -> Self {
        Self { sockets, handle, local, poll }
    }
}

impl<P, Fut> tailbone_proto::UdpTransport for SmoltcpUdp<'_, '_, P>
where
    P: FnMut(&mut SocketSet<'_>) -> Fut,
    Fut: core::future::Future<Output = ()>,
{
    type Error = SmoltcpNetError;

    async fn send_to(&mut self, buf: &[u8], addr: SocketAddr) -> Result<(), Self::Error> {
        let ep = to_smol_endpoint(addr)?;
        loop {
            let sock = self.sockets.get_mut::<udp::Socket>(self.handle);
            if sock.can_send() {
                sock.send_slice(buf, ep).map_err(|_| SmoltcpNetError::BufferFull)?;
                (self.poll)(self.sockets).await;
                return Ok(());
            }
            (self.poll)(self.sockets).await;
        }
    }

    async fn recv_from(&mut self, buf: &mut [u8]) -> Result<(usize, SocketAddr), Self::Error> {
        loop {
            let sock = self.sockets.get_mut::<udp::Socket>(self.handle);
            if let Ok((n, meta)) = sock.recv_slice(buf) {
                return Ok((n, from_smol_endpoint(meta.endpoint)));
            }
            (self.poll)(self.sockets).await;
        }
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.local
    }
}
