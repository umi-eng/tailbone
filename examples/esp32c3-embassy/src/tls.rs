use core::cell::Cell;
use crate::net::EmbassyTcpStream;
use crate::net::NetError;
use crate::platform::EspRng;
use embedded_tls::Aes128GcmSha256;
use embedded_tls::Certificate;
use embedded_tls::CryptoProvider;
use embedded_tls::MaxFragmentLength;
use embedded_tls::NoClock;
use embedded_tls::TlsConfig;
use embedded_tls::TlsConnection;
use embedded_tls::TlsContext;
use embedded_tls::TlsError;
use embedded_tls::TlsVerifier;
use embedded_tls::pki::CertVerifier;
use log::info;

/// Largest TLS record content length observed from the control server is 4367 B
/// (the handshake certificate record is ~3.5 KiB); 5 KiB leaves ~750 B of
/// headroom. The example logs any new record-size maximum.
pub(crate) const TLS_READ_BUF_SIZE: usize = 5 * 1024;
/// Fits the ~207 B ClientHello and a full 1043 B Noise frame (1024 B payload +
/// 3 B header + 16 B tag) plus `TLS_RECORD_OVERHEAD` (128 B) in one record.
pub(crate) const TLS_WRITE_BUF_SIZE: usize = 1280;
const TLS_CERT_SIZE: usize = 6144;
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

/// Drop guard that flags the current TLS record header for replay if the read
/// future is cancelled before it completes.
struct ReplayGuard<'a> {
    flag: &'a Cell<bool>,
    armed: bool,
}

impl Drop for ReplayGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.flag.set(true);
        }
    }
}

/// TCP transport that makes `embedded-tls` record reads cancel-safe.
///
/// `embedded-tls` reads a 5-byte record header into a stack local and then
/// streams the record body into its own `TLS_READ` buffer, tracking progress
/// in persistent state. Only the header is lost on cancellation, so this
/// transport keeps the header in a small persistent buffer and replays it when
/// a cancelled read is retried. Record bodies are streamed straight into the
/// caller's buffer, avoiding the second 8 KiB record buffer.
struct PrefetchTcpStream {
    tcp: EmbassyTcpStream,
    /// Persistent header of the current TLS record.
    header: [u8; 5],
    /// Bytes of `header` read from the TCP socket so far.
    header_len: usize,
    /// Bytes of `header` already handed to `TlsConnection`.
    header_pos: usize,
    /// Content length of the current record.
    content_len: usize,
    /// Content bytes already handed to `TlsConnection`.
    content_delivered: usize,
    /// Set when a read future is cancelled; the next read replays the header.
    replay: Cell<bool>,
    /// Largest TLS record content length observed on this connection.
    max_record_len: usize,
}

impl PrefetchTcpStream {
    fn new(tcp: EmbassyTcpStream) -> Self {
        Self {
            tcp,
            header: [0; 5],
            header_len: 0,
            header_pos: 0,
            content_len: 0,
            content_delivered: 0,
            replay: Cell::new(false),
            max_record_len: 0,
        }
    }
}

impl embedded_io_async::ErrorType for PrefetchTcpStream {
    type Error = NetError;
}

impl embedded_io_async::Read for PrefetchTcpStream {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        if buf.is_empty() {
            return Ok(0);
        }
        let Self {
            tcp,
            header,
            header_len,
            header_pos,
            content_len,
            content_delivered,
            replay,
            max_record_len,
        } = self;

        // A fully delivered record means the next read starts a new record.
        if *header_pos == 5 && *content_delivered == *content_len {
            *header_len = 0;
            *header_pos = 0;
            *content_len = 0;
            *content_delivered = 0;
        }
        // If the previous read was cancelled, replay the current record header.
        if replay.replace(false) {
            *header_pos = 0;
        }

        let mut guard = ReplayGuard { flag: replay, armed: true };
        let result = async {
            if *header_pos < 5 {
                while *header_len < 5 {
                    let n = tcp.read(&mut header[*header_len..]).await?;
                    if n == 0 {
                        return Ok(0);
                    }
                    *header_len += n;
                }
                *content_len = u16::from_be_bytes([header[3], header[4]]) as usize;
                if *content_len > *max_record_len {
                    *max_record_len = *content_len;
                    info!("TLS record: type={} content_len={} (new max)", header[0], *content_len);
                }
                let n = (5 - *header_pos).min(buf.len());
                buf[..n].copy_from_slice(&header[*header_pos..*header_pos + n]);
                *header_pos += n;
                return Ok(n);
            }

            let remaining = *content_len - *content_delivered;
            let want = remaining.min(buf.len());
            let n = tcp.read(&mut buf[..want]).await?;
            if n == 0 {
                return Ok(0);
            }
            *content_delivered += n;
            Ok(n)
        }
        .await;
        guard.armed = false;
        result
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
        let transport = PrefetchTcpStream::new(tcp);
        Self { tls: TlsConnection::new(transport, read_buf, write_buf) }
    }

    pub(crate) async fn open(&mut self, host: &str) -> Result<(), TlsError> {
        // Request 4 KiB max fragment length (RFC 6066). The Tailscale control
        // server currently ignores this extension, so it does not yet let us
        // shrink `TLS_READ`; it is kept so a server that honors it will cap
        // records at 4 KiB. Note that `embedded-tls` cannot reassemble
        // handshake messages split across records, so the 3.5 KiB certificate
        // chain requires at least `Bits12`.
        let config = TlsConfig::new()
            .with_server_name(host)
            .with_max_fragment_length(MaxFragmentLength::Bits12);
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
