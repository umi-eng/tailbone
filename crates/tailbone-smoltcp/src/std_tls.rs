use crate::std_net::StdIoError;
use embassy_time::Duration as EmbassyDuration;
use embassy_time::Timer;
use embedded_io_async::ErrorType;
use embedded_io_async::Read;
use embedded_io_async::Write;
use rustls::ClientConfig;
use rustls::ClientConnection;
use rustls::RootCertStore;
use rustls::StreamOwned;
use rustls::pki_types::ServerName;
use std::io::ErrorKind as StdErrorKind;
use std::io::Read as _;
use std::io::Write as _;
use std::net::TcpStream as OsTcpStream;
use std::net::ToSocketAddrs;
use std::sync::Arc;
use tailbone_proto::TcpConnector;

pub enum StdTlsStream {
    Plain(OsTcpStream),
    Tls(Box<StreamOwned<ClientConnection, OsTcpStream>>),
}

impl ErrorType for StdTlsStream {
    type Error = StdIoError;
}

impl Read for StdTlsStream {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        loop {
            let res = match self {
                Self::Plain(s) => s.read(buf),
                Self::Tls(s) => s.read(buf),
            };
            match res {
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == StdErrorKind::WouldBlock => {
                    Timer::after(EmbassyDuration::from_millis(1)).await;
                }
                Err(e) => return Err(StdIoError(e)),
            }
        }
    }
}

impl Write for StdTlsStream {
    async fn write(&mut self, buf: &[u8]) -> Result<usize, Self::Error> {
        loop {
            let res = match self {
                Self::Plain(s) => s.write(buf),
                Self::Tls(s) => s.write(buf),
            };
            match res {
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == StdErrorKind::WouldBlock => {
                    Timer::after(EmbassyDuration::from_millis(1)).await;
                }
                Err(e) => return Err(StdIoError(e)),
            }
        }
    }

    async fn flush(&mut self) -> Result<(), Self::Error> {
        let res = match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        };
        res.map_err(StdIoError)
    }
}

/// `std` connector that speaks TLS to `https` servers and plaintext otherwise.
pub struct StdTlsConnector {
    config: Arc<ClientConfig>,
}

impl StdTlsConnector {
    pub fn new() -> Self {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        // ring keeps the build light; it just has no post-quantum key exchange.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("ring supports the default protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        // tailscaled offers no ALPN either: the control server must answer HTTP/1.1
        // before the `/ts2021` upgrade.
        config.alpn_protocols.clear();
        Self { config: Arc::new(config) }
    }
}

impl Default for StdTlsConnector {
    fn default() -> Self {
        Self::new()
    }
}

impl TcpConnector for StdTlsConnector {
    type Stream = StdTlsStream;
    type Error = StdIoError;

    async fn connect(
        &mut self,
        host: &str,
        port: u16,
        tls: bool,
    ) -> Result<Self::Stream, Self::Error> {
        let addr = (host, port).to_socket_addrs()?.next().ok_or_else(|| {
            std::io::Error::new(StdErrorKind::AddrNotAvailable, "DNS lookup empty")
        })?;
        let tcp = OsTcpStream::connect(addr)?;
        tcp.set_nodelay(true)?;

        if !tls {
            tcp.set_nonblocking(true)?;
            return Ok(StdTlsStream::Plain(tcp));
        }

        let name = ServerName::try_from(host)
            .map_err(|e| std::io::Error::new(StdErrorKind::InvalidInput, e))?
            .to_owned();
        let conn = ClientConnection::new(self.config.clone(), name)
            .map_err(|e| std::io::Error::new(StdErrorKind::InvalidInput, e))?;
        let mut stream = StreamOwned::new(conn, tcp);
        stream.conn.complete_io(&mut stream.sock)?;
        stream.sock.set_nonblocking(true)?;
        Ok(StdTlsStream::Tls(Box::new(stream)))
    }
}
