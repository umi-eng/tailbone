use core::fmt::Debug;
use core::future::Future;
use core::net::SocketAddr;
use embedded_io_async::Read;
use embedded_io_async::Write;
use wg_proto::Duration;
use wg_proto::Instant;
use wg_proto::Tai64n;

pub trait Clock {
    fn now(&self) -> Instant;
    fn tai64n(&self) -> Tai64n;
    fn sleep(&self, dur: Duration) -> impl Future<Output = ()>;
}

pub trait TcpStream: Read + Write {}
impl<T: Read + Write> TcpStream for T {}

pub trait TcpConnector {
    type Stream: TcpStream;
    type Error: Debug;

    fn connect(
        &mut self,
        host: &str,
        port: u16,
        tls: bool,
    ) -> impl Future<Output = Result<Self::Stream, Self::Error>>;
}

pub trait UdpTransport {
    type Error: Debug;

    fn send_to(
        &mut self,
        buf: &[u8],
        addr: SocketAddr,
    ) -> impl Future<Output = Result<(), Self::Error>>;

    fn recv_from(
        &mut self,
        buf: &mut [u8],
    ) -> impl Future<Output = Result<(usize, SocketAddr), Self::Error>>;

    fn local_addr(&self) -> Option<SocketAddr>;
}
