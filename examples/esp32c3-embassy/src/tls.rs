use crate::net::EmbassyTcpStream;
use crate::net::NetError;
use crate::platform::EspRng;
use embedded_tls::Aes128GcmSha256;
use embedded_tls::Certificate;
use embedded_tls::CryptoProvider;
use embedded_tls::NoClock;
use embedded_tls::TlsConfig;
use embedded_tls::TlsConnection;
use embedded_tls::TlsContext;
use embedded_tls::TlsError;
use embedded_tls::TlsVerifier;
use embedded_tls::pki::CertVerifier;

pub(crate) const TLS_READ_BUF_SIZE: usize = 8 * 1024;
pub(crate) const TLS_WRITE_BUF_SIZE: usize = 2 * 1024;
const TLS_CERT_SIZE: usize = 6144;
const RAW_BUF_SIZE: usize = TLS_READ_BUF_SIZE + 5;
const CA_CERT: &[u8] = include_bytes!("isrg-root-x1.der");

/// TLS provider that verifies the server chain against ISRG Root X1.
struct TlsProvider {
    rng: EspRng,
    verifier: CertVerifier<'static, Aes128GcmSha256, NoClock, TLS_CERT_SIZE>,
}

impl TlsProvider {
    fn new() -> Self {
        Self { rng: EspRng::new(), verifier: CertVerifier::new(Certificate::X509(CA_CERT)) }
    }
}

impl CryptoProvider for TlsProvider {
    type CipherSuite = Aes128GcmSha256;
    type Signature = [u8; 0];

    fn rng(&mut self) -> impl rand_core::CryptoRngCore {
        &mut self.rng
    }

    fn verifier(&mut self) -> Result<&mut impl TlsVerifier<Self::CipherSuite>, TlsError> {
        Ok(&mut self.verifier)
    }
}

/// Buffered raw TLS bytes read from the TCP socket.
struct RawBuffer {
    buf: [u8; RAW_BUF_SIZE],
    pos: usize,
    len: usize,
    /// End offset of the TLS record currently being handed to `TlsConnection`,
    /// or 0 when `pos` is at a record boundary.
    record_end: usize,
}

impl RawBuffer {
    fn new() -> Self {
        Self { buf: [0u8; RAW_BUF_SIZE], pos: 0, len: 0, record_end: 0 }
    }

    fn record_len(&self) -> usize {
        u16::from_be_bytes([self.buf[self.pos + 3], self.buf[self.pos + 4]]) as usize
    }

    fn has_complete_record(&self) -> bool {
        self.pos + 5 <= self.len && self.pos + 5 + self.record_len() <= self.len
    }

    fn compact(&mut self) {
        let unread = self.len - self.pos;
        self.buf.copy_within(self.pos..self.len, 0);
        self.pos = 0;
        self.len = unread;
    }
}

/// TCP transport that hands `TlsConnection` one complete TLS record at a time.
///
/// `embedded-tls` is not cancel-safe while reading a record, so a record is
/// only handed over once it is fully buffered; serving it then never awaits.
struct PrefetchTcpStream {
    tcp: EmbassyTcpStream,
    raw: RawBuffer,
}

impl embedded_io_async::ErrorType for PrefetchTcpStream {
    type Error = NetError;
}

impl embedded_io_async::Read for PrefetchTcpStream {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.raw.record_end == 0 {
            while !self.raw.has_complete_record() {
                self.raw.compact();
                if self.raw.len == self.raw.buf.len() {
                    return Err(NetError::Tls(TlsError::InsufficientSpace));
                }
                let n = self.tcp.read(&mut self.raw.buf[self.raw.len..]).await?;
                if n == 0 {
                    return Ok(0);
                }
                self.raw.len += n;
            }
            self.raw.record_end = self.raw.pos + 5 + self.raw.record_len();
        }
        let n = (self.raw.record_end - self.raw.pos).min(buf.len());
        buf[..n].copy_from_slice(&self.raw.buf[self.raw.pos..self.raw.pos + n]);
        self.raw.pos += n;
        if self.raw.pos == self.raw.record_end {
            self.raw.record_end = 0;
        }
        Ok(n)
    }
}

impl embedded_io_async::Write for PrefetchTcpStream {
    async fn write(&mut self, buf: &[u8]) -> Result<usize, Self::Error> {
        self.tcp.write(buf).await
    }

    async fn flush(&mut self) -> Result<(), Self::Error> {
        self.tcp.flush().await
    }
}

/// Cancel-safe TLS stream.
pub(crate) struct TlsStream {
    tls: TlsConnection<'static, PrefetchTcpStream, Aes128GcmSha256>,
}

impl TlsStream {
    pub(crate) fn new(
        tcp: EmbassyTcpStream,
        read_buf: &'static mut [u8],
        write_buf: &'static mut [u8],
    ) -> Self {
        let transport = PrefetchTcpStream { tcp, raw: RawBuffer::new() };
        Self { tls: TlsConnection::new(transport, read_buf, write_buf) }
    }

    pub(crate) async fn open(&mut self, host: &str) -> Result<(), TlsError> {
        let config = TlsConfig::new().with_server_name(host);
        self.tls.open(TlsContext::new(&config, TlsProvider::new())).await
    }
}

impl embedded_io_async::ErrorType for TlsStream {
    type Error = NetError;
}

impl embedded_io_async::Read for TlsStream {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut rb = self.tls.read_buffered().await.map_err(NetError::Tls)?;
        Ok(rb.pop_into(buf))
    }
}

impl embedded_io_async::Write for TlsStream {
    async fn write(&mut self, buf: &[u8]) -> Result<usize, Self::Error> {
        self.tls.write(buf).await.map_err(NetError::Tls)
    }

    async fn flush(&mut self) -> Result<(), Self::Error> {
        self.tls.flush().await.map_err(NetError::Tls)
    }
}
