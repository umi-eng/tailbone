use core::net::SocketAddr;
use embassy_time::Duration as EmbassyDuration;
use embassy_time::Timer;
use embedded_io_async::Error as IoError;
use embedded_io_async::ErrorKind;
use embedded_io_async::ErrorType;
use embedded_io_async::Read;
use embedded_io_async::Write;
use std::io::ErrorKind as StdErrorKind;
use std::io::Read as _;
use std::io::Write as _;
use std::net::TcpStream as OsTcpStream;
use std::net::ToSocketAddrs;
use std::net::UdpSocket;
use std::time::Instant as StdInstant;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;
use tailbone_proto::Clock;
use tailbone_proto::TcpConnector;
use tailbone_proto::UdpTransport;
use wg_proto::Duration;
use wg_proto::Instant;
use wg_proto::Random;
use wg_proto::Tai64n;

#[derive(Debug)]
pub struct StdIoError(pub std::io::Error);

impl core::fmt::Display for StdIoError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.fmt(f)
    }
}

impl core::error::Error for StdIoError {}

impl From<std::io::Error> for StdIoError {
    fn from(e: std::io::Error) -> Self {
        Self(e)
    }
}

impl IoError for StdIoError {
    fn kind(&self) -> ErrorKind {
        match self.0.kind() {
            StdErrorKind::NotFound => ErrorKind::NotFound,
            StdErrorKind::PermissionDenied => ErrorKind::PermissionDenied,
            StdErrorKind::ConnectionRefused => ErrorKind::ConnectionRefused,
            StdErrorKind::ConnectionReset => ErrorKind::ConnectionReset,
            StdErrorKind::ConnectionAborted => ErrorKind::ConnectionAborted,
            StdErrorKind::NotConnected => ErrorKind::NotConnected,
            StdErrorKind::AddrInUse => ErrorKind::AddrInUse,
            StdErrorKind::AddrNotAvailable => ErrorKind::AddrNotAvailable,
            StdErrorKind::BrokenPipe => ErrorKind::BrokenPipe,
            StdErrorKind::TimedOut => ErrorKind::TimedOut,
            StdErrorKind::Interrupted => ErrorKind::Interrupted,
            _ => ErrorKind::Other,
        }
    }
}

pub struct StdClock {
    epoch: StdInstant,
}

impl StdClock {
    pub fn new() -> Self {
        Self { epoch: StdInstant::now() }
    }
}

impl Default for StdClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for StdClock {
    fn now(&self) -> Instant {
        Instant::from_millis(self.epoch.elapsed().as_millis() as u64)
    }

    fn tai64n(&self) -> Tai64n {
        let d = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        Tai64n::from_unix(d.as_secs(), d.subsec_nanos())
    }

    async fn sleep(&self, dur: Duration) {
        let ms = dur.as_millis().max(1);
        Timer::after(EmbassyDuration::from_millis(ms)).await;
    }
}

pub struct StdRng(u64);

impl StdRng {
    pub fn from_seed(seed: u64) -> Self {
        Self(seed | 1)
    }

    pub fn from_time() -> Self {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
        let seed = (nanos as u64) ^ ((nanos >> 64) as u64) ^ (&nanos as *const u128 as u64);
        Self(seed | 1)
    }
}

impl Random for StdRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), wg_proto::RandomError> {
        for chunk in dest.chunks_mut(8) {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            let val = self.0.wrapping_mul(0x2545_f491_4f6c_dd1d).to_le_bytes();
            chunk.copy_from_slice(&val[..chunk.len()]);
        }
        Ok(())
    }
}

pub struct StdTcpStream(OsTcpStream);

impl ErrorType for StdTcpStream {
    type Error = StdIoError;
}

impl Read for StdTcpStream {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        loop {
            match self.0.read(buf) {
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == StdErrorKind::WouldBlock => {
                    Timer::after(EmbassyDuration::from_millis(1)).await;
                }
                Err(e) => return Err(StdIoError(e)),
            }
        }
    }
}

impl Write for StdTcpStream {
    async fn write(&mut self, buf: &[u8]) -> Result<usize, Self::Error> {
        loop {
            match self.0.write(buf) {
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == StdErrorKind::WouldBlock => {
                    Timer::after(EmbassyDuration::from_millis(1)).await;
                }
                Err(e) => return Err(StdIoError(e)),
            }
        }
    }

    async fn flush(&mut self) -> Result<(), Self::Error> {
        loop {
            match self.0.flush() {
                Ok(()) => return Ok(()),
                Err(e) if e.kind() == StdErrorKind::WouldBlock => {
                    Timer::after(EmbassyDuration::from_millis(1)).await;
                }
                Err(e) => return Err(StdIoError(e)),
            }
        }
    }
}

#[derive(Default)]
pub struct StdTcpConnector;

impl TcpConnector for StdTcpConnector {
    type Stream = StdTcpStream;
    type Error = StdIoError;

    async fn connect(
        &mut self,
        host: &str,
        port: u16,
        tls: bool,
    ) -> Result<Self::Stream, Self::Error> {
        if tls {
            return Err(StdIoError(std::io::Error::new(
                StdErrorKind::Unsupported,
                "TLS requested on plaintext StdTcpConnector; wrap with a TLS TcpConnector",
            )));
        }
        let addr = (host, port).to_socket_addrs()?.next().ok_or_else(|| {
            std::io::Error::new(StdErrorKind::AddrNotAvailable, "DNS lookup empty")
        })?;
        let stream = OsTcpStream::connect(addr)?;
        stream.set_nodelay(true)?;
        stream.set_nonblocking(true)?;
        Ok(StdTcpStream(stream))
    }
}

pub struct StdUdpTransport {
    socket: UdpSocket,
    advertised: Option<SocketAddr>,
}

impl StdUdpTransport {
    pub fn bind(addr: SocketAddr) -> std::io::Result<Self> {
        let socket = UdpSocket::bind(addr)?;
        socket.set_nonblocking(true)?;
        let local = socket.local_addr().ok().filter(|a| !a.ip().is_unspecified());
        Ok(Self { socket, advertised: local })
    }

    pub fn with_advertised_addr(mut self, addr: SocketAddr) -> Self {
        self.advertised = Some(addr);
        self
    }

    pub fn bound_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }
}

impl UdpTransport for StdUdpTransport {
    type Error = StdIoError;

    async fn send_to(&mut self, buf: &[u8], addr: SocketAddr) -> Result<(), Self::Error> {
        loop {
            match self.socket.send_to(buf, addr) {
                Ok(_) => return Ok(()),
                Err(e) if e.kind() == StdErrorKind::WouldBlock => {
                    Timer::after(EmbassyDuration::from_millis(1)).await;
                }
                Err(e) => return Err(StdIoError(e)),
            }
        }
    }

    async fn recv_from(&mut self, buf: &mut [u8]) -> Result<(usize, SocketAddr), Self::Error> {
        loop {
            match self.socket.recv_from(buf) {
                Ok(res) => return Ok(res),
                Err(e) if e.kind() == StdErrorKind::WouldBlock => {
                    Timer::after(EmbassyDuration::from_millis(1)).await;
                }
                Err(e) => return Err(StdIoError(e)),
            }
        }
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.advertised
    }
}
