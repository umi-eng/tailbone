use crate::net::EmbassyTcpStream;
use crate::net::NetError;
use crate::platform::EspRng;
use alloc::boxed::Box;
use core::cell::Cell;
use embedded_tls::Aes128GcmSha256;
use embedded_tls::Certificate;
use embedded_tls::CertificateEntryRef;
use embedded_tls::CertificateRef;
use embedded_tls::CertificateVerifyRef;
use embedded_tls::CryptoProvider;
use embedded_tls::MaxFragmentLength;
use embedded_tls::NoClock;
use embedded_tls::TlsCipherSuite;
use embedded_tls::TlsClock;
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
const TLS_CERT_SIZE: usize = 4608;
/// Buffer for re-encoding a certificate chain's raw entries. The largest chain
/// we handle is the Let's Encrypt chain (~3.6 KiB) plus DERP's self-signed cert.
const RAW_CERT_BUF_SIZE: usize = 4096;
const CA_CERT: &[u8] = include_bytes!("isrg-root-x1.der");

/// Wraps `CertVerifier` to tolerate DERP's trailing self-signed key certificate.
///
/// DERP servers append a self-signed certificate whose SPKI is the DERP node
/// key to the normal CA-signed chain. The stock verifier walks every entry and
/// rejects that extra cert. This verifier first tries the chain as sent (the
/// control server has no extra cert); if that fails, it retries without the
/// trailing entry and records the extracted key so the DERP client can bind
/// `FrameServerKey` to the TLS connection.
struct DerpAwareVerifier<'a, CipherSuite, Clock, const CERT_SIZE: usize>
where
    CipherSuite: TlsCipherSuite,
    Clock: TlsClock,
{
    inner: CertVerifier<'static, CipherSuite, Clock, CERT_SIZE>,
    server_key: &'a Cell<Option<[u8; 32]>>,
}

impl<CipherSuite, Clock, const CERT_SIZE: usize> TlsVerifier<CipherSuite>
    for DerpAwareVerifier<'_, CipherSuite, Clock, CERT_SIZE>
where
    CipherSuite: TlsCipherSuite,
    Clock: TlsClock,
{
    fn set_hostname_verification(&mut self, hostname: &str) -> Result<(), TlsError> {
        self.inner.set_hostname_verification(hostname)
    }

    fn verify_certificate(
        &mut self,
        transcript: &CipherSuite::Hash,
        cert: CertificateRef,
    ) -> Result<(), TlsError> {
        let n = cert.entries.len();
        // Copy the entries so we can retry if the chain as sent fails.
        let mut entries = alloc::vec::Vec::with_capacity(n);
        for e in &cert.entries {
            entries.push(match e {
                CertificateEntryRef::X509(bytes) => CertificateEntryRef::X509(bytes),
                CertificateEntryRef::RawPublicKey(bytes) => {
                    CertificateEntryRef::RawPublicKey(bytes)
                }
            });
        }
        // Try the chain as sent first. This is the normal control-server path
        // and preserves the original raw entries that `verify_signature` needs.
        match self.inner.verify_certificate(transcript, cert) {
            Ok(()) => Ok(()),
            Err(_) if n > 1 => self.verify_trimmed(transcript, &entries),
            Err(err) => Err(err),
        }
    }

    fn verify_signature(&mut self, verify: CertificateVerifyRef) -> Result<(), TlsError> {
        self.inner.verify_signature(verify)
    }
}

impl<CipherSuite, Clock, const CERT_SIZE: usize> DerpAwareVerifier<'_, CipherSuite, Clock, CERT_SIZE>
where
    CipherSuite: TlsCipherSuite,
    Clock: TlsClock,
{
    /// Retries verification without the trailing entry (DERP's self-signed key
    /// certificate) and records its key for `FrameServerKey` binding.
    ///
    /// Kept out of line so its raw-entry buffer does not inflate the common
    /// control-server path's stack frame.
    #[inline(never)]
    fn verify_trimmed<'a>(
        &mut self,
        transcript: &CipherSuite::Hash,
        entries: &[CertificateEntryRef<'a>],
    ) -> Result<(), TlsError> {
        let n = entries.len();
        let mut raw = [0u8; RAW_CERT_BUF_SIZE];
        let trimmed = rebuild_cert(&entries[..n - 1], &mut raw)?;
        self.inner.verify_certificate(transcript, trimmed)?;
        if let CertificateEntryRef::X509(der) = &entries[n - 1] {
            if let Some(key) = extract_ed25519_spki(der) {
                self.server_key.set(Some(key));
            }
        }
        Ok(())
    }
}

/// Re-encodes `entries` as a TLS `Certificate` message body and parses it back
/// into a `CertificateRef` whose `raw_entries` are populated.
fn rebuild_cert<'a>(
    entries: &[CertificateEntryRef<'a>],
    raw: &'a mut [u8],
) -> Result<CertificateRef<'a>, TlsError> {
    let mut pos = 0usize;
    // request_context_len = 0
    raw[pos] = 0;
    pos += 1;
    let entries_len_pos = pos;
    pos += 3;
    let entries_start = pos;
    for entry in entries {
        let der = match entry {
            CertificateEntryRef::X509(bytes) => *bytes,
            CertificateEntryRef::RawPublicKey(_) => return Err(TlsError::InvalidCertificate),
        };
        let len = der.len();
        if pos + 3 + len + 2 > raw.len() {
            return Err(TlsError::InsufficientSpace);
        }
        raw[pos] = (len >> 16) as u8;
        raw[pos + 1] = (len >> 8) as u8;
        raw[pos + 2] = len as u8;
        pos += 3;
        raw[pos..pos + len].copy_from_slice(der);
        pos += len;
        // extensions_len = 0
        raw[pos] = 0;
        raw[pos + 1] = 0;
        pos += 2;
    }
    let entries_len = pos - entries_start;
    raw[entries_len_pos] = (entries_len >> 16) as u8;
    raw[entries_len_pos + 1] = (entries_len >> 8) as u8;
    raw[entries_len_pos + 2] = entries_len as u8;
    let mut pb = (&raw[..pos]).into();
    CertificateRef::parse(&mut pb)
}

/// Minimal DER TLV reader for extracting the SPKI from an X.509 certificate.
struct Der<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Der<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn read_tlv(&mut self) -> Option<(u8, &'a [u8])> {
        let tag = *self.data.get(self.pos)?;
        self.pos += 1;
        let len = self.read_len()?;
        let start = self.pos;
        let end = start.checked_add(len)?;
        let value = self.data.get(start..end)?;
        self.pos = end;
        Some((tag, value))
    }

    fn read_len(&mut self) -> Option<usize> {
        let first = *self.data.get(self.pos)?;
        self.pos += 1;
        if first & 0x80 == 0 {
            return Some(first as usize);
        }
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 4 {
            return None;
        }
        let mut len = 0usize;
        for _ in 0..count {
            let b = *self.data.get(self.pos)?;
            self.pos += 1;
            len = (len << 8) | b as usize;
        }
        Some(len)
    }
}

/// Extract the 32-byte Ed25519 public key from a certificate's SPKI.
fn extract_ed25519_spki(cert_der: &[u8]) -> Option<[u8; 32]> {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let (tag, cert_body) = Der::new(cert_der).read_tlv()?;
    if tag != 0x30 {
        return None;
    }
    // TBSCertificate ::= SEQUENCE { version [0] OPTIONAL, serialNumber, signature,
    //                               issuer, validity, subject, subjectPublicKeyInfo, ... }
    let (tag, tbs) = Der::new(cert_body).read_tlv()?;
    if tag != 0x30 {
        return None;
    }
    let mut r = Der::new(tbs);
    let (mut tag, _) = r.read_tlv()?;
    if tag == 0xa0 {
        // version present; advance to serialNumber
        let (next, _) = r.read_tlv()?;
        tag = next;
    }
    if tag != 0x02 {
        return None; // serialNumber
    }
    // signature, issuer, validity, subject
    for _ in 0..4 {
        let (tag, _) = r.read_tlv()?;
        if tag != 0x30 {
            return None;
        }
    }
    // subjectPublicKeyInfo
    let (tag, spki) = r.read_tlv()?;
    if tag != 0x30 {
        return None;
    }
    let mut sr = Der::new(spki);
    // algorithm AlgorithmIdentifier
    let (tag, alg) = sr.read_tlv()?;
    if tag != 0x30 {
        return None;
    }
    let mut ar = Der::new(alg);
    let (tag, oid) = ar.read_tlv()?;
    // Ed25519 OID 1.3.101.112
    if tag != 0x06 || oid != [0x2b, 0x65, 0x70].as_slice() {
        return None;
    }
    // subjectPublicKey BIT STRING
    let (tag, bits) = sr.read_tlv()?;
    if tag != 0x03 || bits.len() != 33 || bits[0] != 0 {
        return None;
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bits[1..]);
    Some(key)
}

/// TLS provider that verifies the server chain against ISRG Root X1.
struct TlsProvider<'a> {
    rng: EspRng,
    verifier: DerpAwareVerifier<'a, Aes128GcmSha256, NoClock, TLS_CERT_SIZE>,
}

impl<'a> TlsProvider<'a> {
    fn new(server_key: &'a Cell<Option<[u8; 32]>>) -> Self {
        Self {
            rng: EspRng::new(),
            verifier: DerpAwareVerifier {
                inner: CertVerifier::new(Certificate::X509(CA_CERT)),
                server_key,
            },
        }
    }
}

impl CryptoProvider for TlsProvider<'_> {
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
    server_key: Option<[u8; 32]>,
}

impl TlsStream {
    pub(crate) fn new(
        tcp: EmbassyTcpStream,
        read_buf: &'static mut [u8],
        write_buf: &'static mut [u8],
    ) -> Self {
        let transport = PrefetchTcpStream::new(tcp);
        Self {
            tls: TlsConnection::new(transport, read_buf, write_buf),
            server_key: None,
        }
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
        let server_key = Cell::new(None);
        let provider = TlsProvider::new(&server_key);
        // Box the handshake future so it does not inflate the enclosing
        // `connect_control` future (and thus the main task's poll frame).
        Box::pin(self.tls.open(TlsContext::new(&config, provider))).await?;
        self.server_key = server_key.get();
        Ok(())
    }

    /// DERP server key extracted from the TLS chain's trailing self-signed
    /// certificate, if present. Used to bind `FrameServerKey` to the TLS
    /// connection.
    #[allow(dead_code)]
    pub(crate) fn server_key(&self) -> Option<[u8; 32]> {
        self.server_key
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
