use alloc::boxed::Box;
use core::net::SocketAddr;
use embassy_net::IpEndpoint;
use embassy_net::Stack;
use embassy_net::dns::DnsQueryType;
use embassy_net::tcp::TcpSocket;
use embassy_net::udp::UdpSocket;
use embassy_time::Duration as EmbassyDuration;
use embedded_io_async::ErrorKind;
use embedded_tls::TlsError;
use tailbone_proto::TcpConnector;
use tailbone_proto::UdpTransport;

use crate::tls::TlsStream;

pub(crate) const OUTER_UDP_PORT: u16 = 41641;

#[derive(Debug)]
pub(crate) enum NetError {
    Tls(TlsError),
    Io(ErrorKind),
}

impl core::fmt::Display for NetError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Tls(e) => write!(f, "TLS error: {e:?}"),
            Self::Io(k) => write!(f, "{k:?}"),
        }
    }
}

impl core::error::Error for NetError {}

impl embedded_io_async::Error for NetError {
    fn kind(&self) -> ErrorKind {
        match self {
            Self::Tls(_) => ErrorKind::Other,
            Self::Io(k) => *k,
        }
    }
}

fn to_ip_endpoint(addr: SocketAddr) -> Result<IpEndpoint, NetError> {
    match addr {
        SocketAddr::V4(v4) => Ok(v4.into()),
        SocketAddr::V6(_) => Err(NetError::Io(ErrorKind::AddrNotAvailable)),
    }
}

/// Outer UDP transport backed by an `embassy-net` UDP socket.
pub(crate) struct EmbassyUdp {
    socket: UdpSocket<'static>,
    local: SocketAddr,
}

impl EmbassyUdp {
    pub(crate) fn new(socket: UdpSocket<'static>, local: SocketAddr) -> Self {
        Self { socket, local }
    }
}

impl UdpTransport for EmbassyUdp {
    type Error = NetError;

    async fn send_to(&mut self, buf: &[u8], addr: SocketAddr) -> Result<(), Self::Error> {
        let ep = to_ip_endpoint(addr)?;
        let send = async {
            self.socket.send_to(buf, ep).await.map_err(|_| NetError::Io(ErrorKind::Other))?;
            self.socket.flush().await;
            Ok(())
        };
        match embassy_time::with_timeout(EmbassyDuration::from_millis(200), send).await {
            Ok(res) => res,
            Err(_) => {
                self.socket.close();
                let _ = self.socket.bind(OUTER_UDP_PORT);
                Err(NetError::Io(ErrorKind::Other))
            }
        }
    }

    async fn recv_from(&mut self, buf: &mut [u8]) -> Result<(usize, SocketAddr), Self::Error> {
        let (n, meta) =
            self.socket.recv_from(buf).await.map_err(|_| NetError::Io(ErrorKind::Other))?;
        Ok((n, meta.endpoint.into()))
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        Some(self.local)
    }
}

/// Maximum simultaneous outer TCP connections: control + DERP.
pub(crate) const MAX_CONNECTIONS: usize = 2;

/// Static buffers for one TLS connection.
struct TlsBuffers {
    read: &'static mut [u8],
    write: &'static mut [u8],
}

/// Outer TCP connector backed by `embassy-net`.
///
/// Holds a small pool of sockets and TLS buffer pairs so the control connection
/// and a DERP connection can be open at the same time. The control plane key is
/// provided directly so the `/key` fetch is skipped.
pub(crate) struct EmbassyTcpConnector {
    stack: Stack<'static>,
    sockets: [Option<TcpSocket<'static>>; MAX_CONNECTIONS],
    tls_buffers: [Option<TlsBuffers>; MAX_CONNECTIONS],
}

impl EmbassyTcpConnector {
    pub(crate) fn new(
        stack: Stack<'static>,
        tcp_rx: [&'static mut [u8]; MAX_CONNECTIONS],
        tcp_tx: [&'static mut [u8]; MAX_CONNECTIONS],
        tls_read: [&'static mut [u8]; MAX_CONNECTIONS],
        tls_write: [&'static mut [u8]; MAX_CONNECTIONS],
    ) -> Self {
        let mut rx = tcp_rx.into_iter();
        let mut tx = tcp_tx.into_iter();
        let sockets = core::array::from_fn(|_| {
            Some(TcpSocket::new(stack, rx.next().unwrap(), tx.next().unwrap()))
        });
        let mut read = tls_read.into_iter();
        let mut write = tls_write.into_iter();
        let tls_buffers = core::array::from_fn(|_| {
            Some(TlsBuffers { read: read.next().unwrap(), write: write.next().unwrap() })
        });
        Self { stack, sockets, tls_buffers }
    }
}

impl TcpConnector for EmbassyTcpConnector {
    type Stream = EmbassyStream;
    type Error = NetError;

    async fn connect(
        &mut self,
        host: &str,
        port: u16,
        tls: bool,
    ) -> Result<Self::Stream, Self::Error> {
        let addrs = self
            .stack
            .dns_query(host, DnsQueryType::A)
            .await
            .map_err(|_| NetError::Io(ErrorKind::AddrNotAvailable))?;
        let ip = *addrs.first().ok_or(NetError::Io(ErrorKind::AddrNotAvailable))?;
        let mut socket = self
            .sockets
            .iter_mut()
            .find_map(Option::take)
            .ok_or(NetError::Io(ErrorKind::OutOfMemory))?;
        socket.set_timeout(Some(EmbassyDuration::from_secs(10)));
        socket
            .connect(IpEndpoint::new(ip, port))
            .await
            .map_err(|_| NetError::Io(ErrorKind::ConnectionRefused))?;
        socket.set_timeout(None);
        socket.set_keep_alive(Some(EmbassyDuration::from_secs(30)));
        let stream = EmbassyTcpStream { socket };
        if !tls {
            return Ok(EmbassyStream::Plain(stream));
        }
        let buffers = self
            .tls_buffers
            .iter_mut()
            .find_map(Option::take)
            .ok_or(NetError::Io(ErrorKind::OutOfMemory))?;
        let mut tls = TlsStream::new(stream, buffers.read, buffers.write);
        tls.open(host).await.map_err(NetError::Tls)?;
        Ok(EmbassyStream::Tls(Box::new(tls)))
    }
}

/// `embedded-io-async` stream backed by an `embassy-net` TCP socket.
pub(crate) struct EmbassyTcpStream {
    socket: TcpSocket<'static>,
}

impl embedded_io_async::ErrorType for EmbassyTcpStream {
    type Error = NetError;
}

impl embedded_io_async::Read for EmbassyTcpStream {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        self.socket.read(buf).await.map_err(|_| NetError::Io(ErrorKind::ConnectionReset))
    }
}

impl embedded_io_async::Write for EmbassyTcpStream {
    async fn write(&mut self, buf: &[u8]) -> Result<usize, Self::Error> {
        self.socket.write(buf).await.map_err(|_| NetError::Io(ErrorKind::ConnectionReset))
    }

    async fn flush(&mut self) -> Result<(), Self::Error> {
        self.socket.flush().await.map_err(|_| NetError::Io(ErrorKind::ConnectionReset))
    }
}

/// Stream returned by `EmbassyTcpConnector`: plaintext or TLS.
pub(crate) enum EmbassyStream {
    Plain(EmbassyTcpStream),
    Tls(Box<TlsStream>),
}

impl EmbassyStream {
    /// DERP server key extracted from the TLS chain's trailing self-signed
    /// certificate, if present. Used to bind `FrameServerKey` to the TLS
    /// connection.
    #[allow(dead_code)]
    pub(crate) fn server_key(&self) -> Option<[u8; 32]> {
        match self {
            Self::Plain(_) => None,
            Self::Tls(stream) => stream.server_key(),
        }
    }
}

impl embedded_io_async::ErrorType for EmbassyStream {
    type Error = NetError;
}

impl embedded_io_async::Read for EmbassyStream {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        match self {
            Self::Plain(stream) => stream.read(buf).await,
            Self::Tls(stream) => stream.read(buf).await,
        }
    }
}

impl embedded_io_async::Write for EmbassyStream {
    async fn write(&mut self, buf: &[u8]) -> Result<usize, Self::Error> {
        match self {
            Self::Plain(stream) => stream.write(buf).await,
            Self::Tls(stream) => stream.write(buf).await,
        }
    }

    async fn flush(&mut self) -> Result<(), Self::Error> {
        match self {
            Self::Plain(stream) => stream.flush().await,
            Self::Tls(stream) => stream.flush().await,
        }
    }
}
