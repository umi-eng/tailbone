//! ESP32-C3 Tailscale node over Wi-Fi using Embassy + smoltcp.
//!
//! `embassy-net` provides the outer Wi-Fi UDP/TCP sockets and `tailbone-smoltcp`
//! runs the Tailscale control/DERP/WireGuard stack plus the inner smoltcp
//! interface. The example exposes ICMP echo reply, HTTP on TCP :80, and UDP
//! echo on :7777.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::boxed::Box;
use alloc::rc::Rc;
use core::cell::Cell;
use core::cell::RefCell;
use core::net::IpAddr;
use core::net::Ipv4Addr;
use core::net::SocketAddr;
use embassy_executor::Spawner;
use embassy_net::Config as NetConfig;
use embassy_net::IpAddress;
use embassy_net::IpEndpoint;
use embassy_net::Runner;
use embassy_net::Stack;
use embassy_net::StackResources;
use embassy_net::dns::DnsQueryType;
use embassy_net::tcp::TcpSocket;
use embassy_net::udp::PacketMetadata as NetMeta;
use embassy_net::udp::UdpSocket;
use embassy_time::Duration as EmbassyDuration;
use embassy_time::Instant as EmbassyInstant;
use embassy_time::Timer;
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
use esp_alloc as _;
use esp_backtrace as _;
use esp_hal::clock::CpuClock;
use esp_hal::interrupt::software::SoftwareInterruptControl;
use esp_hal::ram;
use esp_hal::rng::Rng;
use esp_hal::timer::timg::TimerGroup;
use esp_println as _;
use esp_radio::wifi::Config as WifiConfig;
use esp_radio::wifi::ControllerConfig;
use esp_radio::wifi::Interface as WifiInterface;
use esp_radio::wifi::WifiController;
use esp_radio::wifi::sta::StationConfig;
use log::debug;
use log::error;
use log::info;
use log::warn;
use smoltcp::iface::SocketSet;
use smoltcp::iface::SocketStorage;
use smoltcp::socket::tcp as smol_tcp;
use smoltcp::socket::tcp::SocketBuffer as TcpBuffer;
use smoltcp::socket::udp as smol_udp;
use smoltcp::socket::udp::PacketBuffer;
use smoltcp::socket::udp::PacketMetadata;
use static_cell::StaticCell;
use tailbone_client::Auth;
use tailbone_client::ClientConfig;
use tailbone_proto::Clock;
use tailbone_proto::DiscoPrivate;
use tailbone_proto::MachinePrivate;
use tailbone_proto::MachinePublic;
use tailbone_proto::NodePrivate;
use tailbone_proto::PeerTable;
use tailbone_proto::TcpConnector;
use tailbone_proto::UdpTransport;
use tailbone_smoltcp::TailboneNode;
use wg_proto::AllowedIp;
use wg_proto::Duration as WgDuration;
use wg_proto::Instant as WgInstant;
use wg_proto::ManagedSlice;
use wg_proto::Peer;
use wg_proto::Random;
use wg_proto::RandomError;
use wg_proto::SoftwareCrypto;
use wg_proto::Tai64n;
use wg_proto::Tunnel;

esp_bootloader_esp_idf::esp_app_desc!();

const MAX_PEERS: usize = 8;
const MAX_IPS: usize = 4;
const MAX_EPS: usize = 4;
const MAX_REGIONS: usize = 4;
const MTU: usize = 1420;
const BUF_SIZE: usize = 1488;
const REPLAY_WORDS: usize = 4;
const MAP_BUF_SIZE: usize = 32 * 1024;
const TCP_BUF_SIZE: usize = 2048;
const TLS_READ_BUF_SIZE: usize = 8 * 1024;
const TLS_WRITE_BUF_SIZE: usize = 2 * 1024;
const TLS_CERT_SIZE: usize = 6144;
const RAW_BUF_SIZE: usize = TLS_READ_BUF_SIZE + 5;
const OUTER_UDP_PORT: u16 = 41641;
const TAILSCALE_CONTROL_KEY: &str =
    "mkey:7d2792f9c98d753d2042471536801949104c247f95eac770f8fb321595e2173b";
const CA_CERT: &[u8] = include_bytes!("isrg-root-x1.der");

type Node = TailboneNode<
    'static,
    EmbassyStream,
    SoftwareCrypto,
    MAX_PEERS,
    MAX_IPS,
    MAX_EPS,
    MAX_REGIONS,
    MTU,
    BUF_SIZE,
    REPLAY_WORDS,
>;

/// ESP32-C3 hardware RNG-backed randomness source.
struct HardwareRng(Rng);

impl Random for HardwareRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RandomError> {
        self.0.read(dest);
        Ok(())
    }
}

/// `rand_core` RNG adapter for `embedded-tls`.
struct TlsRng(Rng);

impl rand_core::RngCore for TlsRng {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0u8; 4];
        self.0.read(&mut bytes);
        u32::from_le_bytes(bytes)
    }

    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0u8; 8];
        self.0.read(&mut bytes);
        u64::from_le_bytes(bytes)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.read(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.0.read(dest);
        Ok(())
    }
}

impl rand_core::CryptoRng for TlsRng {}

/// Placeholder signature type; the example does not use client certificates.
struct NoSignature;

impl AsRef<[u8]> for NoSignature {
    fn as_ref(&self) -> &[u8] {
        &[]
    }
}

/// TLS provider that verifies the server chain against ISRG Root X1.
struct TlsProvider {
    rng: TlsRng,
    verifier: CertVerifier<'static, Aes128GcmSha256, NoClock, TLS_CERT_SIZE>,
}

impl CryptoProvider for TlsProvider {
    type CipherSuite = Aes128GcmSha256;
    type Signature = NoSignature;

    fn rng(&mut self) -> impl rand_core::CryptoRngCore {
        &mut self.rng
    }

    fn verifier(&mut self) -> Result<&mut impl TlsVerifier<Self::CipherSuite>, TlsError> {
        Ok(&mut self.verifier)
    }
}

/// Monotonic clock backed by `embassy-time`.
struct EmbassyClock;

impl Clock for EmbassyClock {
    fn now(&self) -> WgInstant {
        WgInstant::from_millis(EmbassyInstant::now().as_millis())
    }

    fn tai64n(&self) -> Tai64n {
        let us = EmbassyInstant::now().as_micros();
        // Fixed base + uptime. WireGuard peers reject non-increasing timestamps,
        // so a reboot can delay the next handshake until uptime catches up.
        // Persist a boot counter or use an RTC for production.
        Tai64n::from_unix(1_700_000_000 + (us / 1_000_000), ((us % 1_000_000) * 1_000) as u32)
    }

    async fn sleep(&self, dur: WgDuration) {
        Timer::after(EmbassyDuration::from_millis(dur.as_millis().max(1))).await;
    }
}

#[derive(Debug, Clone, Copy)]
enum NetError {
    NoFreeSocket,
    Dns,
    NoAddress,
    TcpConnect,
    ConnectionReset,
    UdpSend,
    UdpRecv,
    Tls(TlsError),
    NeedMoreData,
    UnsupportedAddress,
}

impl core::fmt::Display for NetError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Tls(e) => write!(f, "TLS error: {e}"),
            _ => core::fmt::Debug::fmt(self, f),
        }
    }
}

impl core::error::Error for NetError {}

impl embedded_io_async::Error for NetError {
    fn kind(&self) -> embedded_io_async::ErrorKind {
        match self {
            Self::NoFreeSocket => embedded_io_async::ErrorKind::OutOfMemory,
            Self::Dns | Self::NoAddress => embedded_io_async::ErrorKind::AddrNotAvailable,
            Self::TcpConnect => embedded_io_async::ErrorKind::ConnectionRefused,
            Self::ConnectionReset => embedded_io_async::ErrorKind::ConnectionReset,
            Self::UdpSend | Self::UdpRecv => embedded_io_async::ErrorKind::Other,
            Self::Tls(_) | Self::NeedMoreData => embedded_io_async::ErrorKind::Other,
            Self::UnsupportedAddress => embedded_io_async::ErrorKind::AddrNotAvailable,
        }
    }
}

fn to_ip_endpoint(addr: SocketAddr) -> Result<IpEndpoint, NetError> {
    match addr {
        SocketAddr::V4(v4) => Ok(IpEndpoint::new(IpAddress::Ipv4(*v4.ip()), v4.port())),
        SocketAddr::V6(_) => Err(NetError::UnsupportedAddress),
    }
}

fn from_ip_endpoint(ep: IpEndpoint) -> SocketAddr {
    match ep.addr {
        IpAddress::Ipv4(v4) => SocketAddr::new(IpAddr::V4(v4), ep.port),
    }
}

/// Outer UDP transport backed by an `embassy-net` UDP socket.
struct EmbassyUdp {
    socket: UdpSocket<'static>,
    local: Option<SocketAddr>,
}

impl UdpTransport for EmbassyUdp {
    type Error = NetError;

    async fn send_to(&mut self, buf: &[u8], addr: SocketAddr) -> Result<(), Self::Error> {
        let ep = to_ip_endpoint(addr)?;
        debug!("outer UDP TX {} bytes to {}", buf.len(), addr);
        let res = match embassy_time::with_timeout(
            EmbassyDuration::from_millis(200),
            async {
                self.socket.send_to(buf, ep).await.map_err(|_| NetError::UdpSend)?;
                self.socket.flush().await;
                Ok::<(), NetError>(())
            },
        )
        .await
        {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(e),
            Err(_) => {
                debug!("outer UDP TX to {} timed out; resetting outer UDP socket", addr);
                self.socket.close();
                if self.socket.bind(OUTER_UDP_PORT).is_err() {
                    debug!("failed to rebind outer UDP socket");
                }
                Err(NetError::UdpSend)
            }
        };
        if let Err(e) = &res {
            debug!("outer UDP TX to {} failed: {:?}", addr, e);
        }
        res
    }

    async fn recv_from(&mut self, buf: &mut [u8]) -> Result<(usize, SocketAddr), Self::Error> {
        let (n, meta) = self.socket.recv_from(buf).await.map_err(|_| NetError::UdpRecv)?;
        let src = from_ip_endpoint(meta.endpoint);
        debug!("outer UDP RX {} bytes from {}", n, src);
        Ok((n, src))
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.local
    }
}

/// Static buffers for one TLS connection.
struct TlsBuffers {
    read: &'static mut [u8],
    write: &'static mut [u8],
}

/// Outer TCP connector backed by `embassy-net`.
///
/// One socket and one TLS buffer pair cover the control connection. DERP is
/// disabled in this example, and the control plane key is provided directly so
/// the `/key` fetch is skipped.
struct EmbassyTcpConnector {
    stack: Stack<'static>,
    socket: Option<TcpSocket<'static>>,
    tls_buffers: Option<TlsBuffers>,
}

impl EmbassyTcpConnector {
    async fn resolve(&self, host: &str) -> Result<IpAddress, NetError> {
        let addrs = self.stack.dns_query(host, DnsQueryType::A).await.map_err(|_| NetError::Dns)?;
        addrs.first().copied().ok_or(NetError::NoAddress)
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
        let ip = self.resolve(host).await?;
        let mut socket = self.socket.take().ok_or(NetError::NoFreeSocket)?;
        socket.set_timeout(Some(EmbassyDuration::from_secs(10)));
        socket.connect(IpEndpoint::new(ip, port)).await.map_err(|_| NetError::TcpConnect)?;
        socket.set_timeout(None);
        socket.set_keep_alive(Some(EmbassyDuration::from_secs(30)));
        let stream = EmbassyTcpStream { socket };
        if !tls {
            return Ok(EmbassyStream::Plain(stream));
        }
        let buffers = self.tls_buffers.take().ok_or(NetError::NoFreeSocket)?;
        let mut tls = TlsStream::new(stream, buffers.read, buffers.write);
        let config = TlsConfig::new().with_server_name(host);
        let provider = TlsProvider {
            rng: TlsRng(Rng::new()),
            verifier: CertVerifier::new(Certificate::X509(CA_CERT)),
        };
        tls.tls.open(TlsContext::new(&config, provider)).await.map_err(NetError::Tls)?;
        tls.handshake_done.set(true);
        Ok(EmbassyStream::Tls(Box::new(tls)))
    }
}

/// `embedded-io-async` stream backed by an `embassy-net` TCP socket.
struct EmbassyTcpStream {
    socket: TcpSocket<'static>,
}

impl embedded_io_async::ErrorType for EmbassyTcpStream {
    type Error = NetError;
}

impl embedded_io_async::Read for EmbassyTcpStream {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        self.socket.read(buf).await.map_err(|_| NetError::ConnectionReset)
    }
}

impl embedded_io_async::Write for EmbassyTcpStream {
    async fn write(&mut self, buf: &[u8]) -> Result<usize, Self::Error> {
        self.socket.write(buf).await.map_err(|_| NetError::ConnectionReset)
    }

    async fn flush(&mut self) -> Result<(), Self::Error> {
        self.socket.flush().await.map_err(|_| NetError::ConnectionReset)
    }
}

/// Buffered raw TLS bytes read from the TCP socket.
struct RawBuffer {
    buf: [u8; RAW_BUF_SIZE],
    pos: usize,
    len: usize,
    /// End offset of a TLS record currently being handed to `TlsConnection`,
    /// or 0 when `pos` is at a record boundary.
    record_end: usize,
}

/// TCP transport that serves buffered raw TLS bytes before reading the socket.
struct PrefetchTcpStream {
    tcp: Rc<RefCell<EmbassyTcpStream>>,
    raw: Rc<RefCell<RawBuffer>>,
    handshake_done: Rc<Cell<bool>>,
}

impl embedded_io_async::ErrorType for PrefetchTcpStream {
    type Error = NetError;
}

// The TLS connection and the outer stream are used sequentially on one task,
// so holding the shared TCP borrow across an await cannot conflict.
#[allow(clippy::await_holding_refcell_ref)]
impl embedded_io_async::Read for PrefetchTcpStream {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        {
            let mut raw = self.raw.borrow_mut();
            if raw.pos < raw.len {
                // Only check for a complete record at record boundaries. Once a
                // record has been started, its remaining bytes are handed over
                // as-is even though `pos` is inside the record.
                if raw.record_end == 0 {
                    if !has_complete_record(&raw) {
                        return Err(NetError::NeedMoreData);
                    }
                    raw.record_end = raw.pos + 5 + record_len(&raw);
                }
                let n = (raw.record_end - raw.pos).min(buf.len());
                buf[..n].copy_from_slice(&raw.buf[raw.pos..raw.pos + n]);
                raw.pos += n;
                if raw.pos == raw.record_end {
                    raw.record_end = 0;
                }
                return Ok(n);
            }
        }
        if self.handshake_done.get() {
            return Err(NetError::NeedMoreData);
        }
        self.tcp.borrow_mut().read(buf).await
    }
}

#[allow(clippy::await_holding_refcell_ref)]
impl embedded_io_async::Write for PrefetchTcpStream {
    async fn write(&mut self, buf: &[u8]) -> Result<usize, Self::Error> {
        self.tcp.borrow_mut().write(buf).await
    }

    async fn flush(&mut self) -> Result<(), Self::Error> {
        self.tcp.borrow_mut().flush().await
    }
}

/// Cancel-safe TLS stream.
///
/// `embedded-tls` is not cancel-safe while reading a record, so this wrapper
/// buffers complete TLS records before letting `TlsConnection` consume them.
struct TlsStream {
    tls: TlsConnection<'static, PrefetchTcpStream, Aes128GcmSha256>,
    tcp: Rc<RefCell<EmbassyTcpStream>>,
    raw: Rc<RefCell<RawBuffer>>,
    handshake_done: Rc<Cell<bool>>,
    has_buffered_plaintext: bool,
}

impl TlsStream {
    fn new(
        tcp: EmbassyTcpStream,
        read_buf: &'static mut [u8],
        write_buf: &'static mut [u8],
    ) -> Self {
        let tcp = Rc::new(RefCell::new(tcp));
        let raw = Rc::new(RefCell::new(RawBuffer {
            buf: [0u8; RAW_BUF_SIZE],
            pos: 0,
            len: 0,
            record_end: 0,
        }));
        let handshake_done = Rc::new(Cell::new(false));
        let transport = PrefetchTcpStream {
            tcp: tcp.clone(),
            raw: raw.clone(),
            handshake_done: handshake_done.clone(),
        };
        let tls = TlsConnection::new(transport, read_buf, write_buf);
        Self { tls, tcp, raw, handshake_done, has_buffered_plaintext: false }
    }
}

fn record_len(raw: &RawBuffer) -> usize {
    u16::from_be_bytes([raw.buf[raw.pos + 3], raw.buf[raw.pos + 4]]) as usize
}

fn has_complete_record(raw: &RawBuffer) -> bool {
    if raw.pos + 5 > raw.len {
        return false;
    }
    raw.pos + 5 + record_len(raw) <= raw.len
}

fn has_pending_record(raw: &RawBuffer) -> bool {
    raw.record_end != 0 || has_complete_record(raw)
}

impl embedded_io_async::ErrorType for TlsStream {
    type Error = NetError;
}

#[allow(clippy::await_holding_refcell_ref)]
impl embedded_io_async::Read for TlsStream {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if !self.has_buffered_plaintext && !has_pending_record(&self.raw.borrow()) {
                let (start, space) = {
                    let mut raw = self.raw.borrow_mut();
                    if raw.len == raw.buf.len() {
                        let pos = raw.pos;
                        let len = raw.len;
                        let unread = len - pos;
                        raw.buf.copy_within(pos..len, 0);
                        raw.pos = 0;
                        raw.len = unread;
                        raw.record_end = 0;
                        if raw.len == raw.buf.len() {
                            return Err(NetError::Tls(TlsError::InsufficientSpace));
                        }
                    }
                    (raw.len, raw.buf.len() - raw.len)
                };
                let mut tmp = [0u8; 512];
                let read_len = space.min(tmp.len());
                let n = {
                    let mut tcp = self.tcp.borrow_mut();
                    tcp.read(&mut tmp[..read_len]).await?
                };
                if n == 0 {
                    return Ok(0);
                }
                let mut raw = self.raw.borrow_mut();
                raw.buf[start..start + n].copy_from_slice(&tmp[..n]);
                raw.len += n;
                continue;
            }
            match self.tls.read_buffered().await {
                Ok(mut rb) => {
                    let available = rb.len();
                    let n = rb.pop_into(buf);
                    drop(rb);
                    self.has_buffered_plaintext = available > n;
                    return Ok(n);
                }
                Err(TlsError::Io(embedded_io_async::ErrorKind::Other))
                    if !has_pending_record(&self.raw.borrow()) =>
                {
                    // `TlsConnection` consumed a non-application record and needs
                    // another complete record; fill the buffer and retry.
                    continue;
                }
                Err(e) => return Err(NetError::Tls(e)),
            }
        }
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

/// Stream returned by `EmbassyTcpConnector`: plaintext or TLS.
enum EmbassyStream {
    Plain(EmbassyTcpStream),
    Tls(Box<TlsStream>),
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

fn tcp_state_name(state: smol_tcp::State) -> &'static str {
    match state {
        smol_tcp::State::Closed => "closed",
        smol_tcp::State::Listen => "listen",
        smol_tcp::State::SynReceived => "syn-received",
        smol_tcp::State::SynSent => "syn-sent",
        smol_tcp::State::Established => "established",
        smol_tcp::State::FinWait1 => "fin-wait-1",
        smol_tcp::State::FinWait2 => "fin-wait-2",
        smol_tcp::State::CloseWait => "close-wait",
        smol_tcp::State::Closing => "closing",
        smol_tcp::State::LastAck => "last-ack",
        smol_tcp::State::TimeWait => "time-wait",
    }
}

#[embassy_executor::task]
async fn wifi_connection(mut controller: WifiController<'static>) {
    loop {
        info!("Connecting to Wi-Fi...");
        match controller.connect_async().await {
            Ok(info) => {
                info!("Wi-Fi connected: {:?}", info);
                let info = controller.wait_for_disconnect_async().await.ok();
                warn!("Wi-Fi disconnected: {:?}", info);
            }
            Err(e) => {
                warn!("Failed to connect to Wi-Fi: {:?}", e);
            }
        }
        Timer::after(EmbassyDuration::from_secs(2)).await;
    }
}

#[embassy_executor::task]
async fn net_task(mut runner: Runner<'static, WifiInterface<'static>>) -> ! {
    runner.run().await
}

#[esp_rtos::main]
async fn main(spawner: Spawner) -> ! {
    esp_println::logger::init_logger_from_env();
    let config = esp_hal::Config::default().with_cpu_clock(CpuClock::max());
    let peripherals = esp_hal::init(config);
    info!("esp32c3-embassy tailbone starting");

    esp_alloc::heap_allocator!(#[ram(reclaimed)] size: 64 * 1024);
    esp_alloc::heap_allocator!(size: 32 * 1024);

    let timg0 = TimerGroup::new(peripherals.TIMG0);
    let sw_int = SoftwareInterruptControl::new(peripherals.SW_INTERRUPT);
    esp_rtos::start(timg0.timer0, sw_int.software_interrupt0);

    let mut rng = HardwareRng(Rng::new());

    let Some(ssid) = option_env!("WIFI_SSID") else {
        warn!("WIFI_SSID not set at build time; set WIFI_SSID and WIFI_PASSWORD and rebuild");
        loop {
            Timer::after(EmbassyDuration::from_secs(1)).await;
        }
    };
    let password = option_env!("WIFI_PASSWORD").unwrap_or("");
    let station_config = WifiConfig::Station(
        StationConfig::default().with_ssid(ssid).with_password(password.into()),
    );

    info!("Starting Wi-Fi for SSID: {}", ssid);
    let radio_config = ControllerConfig::default()
        .with_initial_config(station_config)
        // Leave room in the heap for the boxed Tailscale node and TLS buffers.
        .with_static_rx_buf_num(6)
        .with_dynamic_rx_buf_num(8)
        .with_dynamic_tx_buf_num(8);
    let (controller, interfaces) =
        esp_radio::wifi::new(peripherals.WIFI, radio_config).expect("Wi-Fi init failed");
    let wifi_interface = interfaces.station;

    let rng_seed = Rng::new();
    let seed = (rng_seed.random() as u64) << 32 | rng_seed.random() as u64;

    static RESOURCES: StaticCell<StackResources<4>> = StaticCell::new();
    let (stack, runner) = embassy_net::new(
        wifi_interface,
        NetConfig::dhcpv4(Default::default()),
        RESOURCES.init(StackResources::new()),
        seed,
    );
    spawner.spawn(wifi_connection(controller).unwrap());
    spawner.spawn(net_task(runner).unwrap());

    info!("Waiting for DHCP...");
    stack.wait_config_up().await;
    let Some(net_cfg) = stack.config_v4() else {
        error!("No IPv4 configuration after DHCP");
        loop {
            Timer::after(EmbassyDuration::from_secs(1)).await;
        }
    };
    let local_ip = net_cfg.address.address();
    info!("Wi-Fi IPv4: {}", local_ip);

    // Outer UDP socket for Tailscale/WireGuard traffic.
    static UDP_RX_META: StaticCell<[NetMeta; 4]> = StaticCell::new();
    static UDP_RX_BUF: StaticCell<[u8; 2048]> = StaticCell::new();
    static UDP_TX_META: StaticCell<[NetMeta; 4]> = StaticCell::new();
    static UDP_TX_BUF: StaticCell<[u8; 2048]> = StaticCell::new();
    let mut outer_udp = UdpSocket::new(
        stack,
        UDP_RX_META.init([NetMeta::EMPTY; 4]),
        UDP_RX_BUF.init([0u8; 2048]),
        UDP_TX_META.init([NetMeta::EMPTY; 4]),
        UDP_TX_BUF.init([0u8; 2048]),
    );
    outer_udp.bind(OUTER_UDP_PORT).expect("bind outer UDP");
    let mut udp = EmbassyUdp {
        socket: outer_udp,
        local: Some(SocketAddr::new(IpAddr::V4(local_ip), OUTER_UDP_PORT)),
    };
    info!("Tailscale outer UDP listening on :{}", OUTER_UDP_PORT);

    // TCP socket and TLS record buffers for the control connection.
    static TCP_RX: StaticCell<[u8; TCP_BUF_SIZE]> = StaticCell::new();
    static TCP_TX: StaticCell<[u8; TCP_BUF_SIZE]> = StaticCell::new();
    static TLS_READ: StaticCell<[u8; TLS_READ_BUF_SIZE]> = StaticCell::new();
    static TLS_WRITE: StaticCell<[u8; TLS_WRITE_BUF_SIZE]> = StaticCell::new();
    let mut connector = EmbassyTcpConnector {
        stack,
        socket: Some(TcpSocket::new(
            stack,
            TCP_RX.init([0u8; TCP_BUF_SIZE]),
            TCP_TX.init([0u8; TCP_BUF_SIZE]),
        )),
        tls_buffers: Some(TlsBuffers {
            read: TLS_READ.init([0u8; TLS_READ_BUF_SIZE]),
            write: TLS_WRITE.init([0u8; TLS_WRITE_BUF_SIZE]),
        }),
    };

    let control_url = option_env!("CONTROL_URL").unwrap_or("http://192.168.1.100:8080");
    let auth_key = option_env!("PREAUTH_KEY").unwrap_or("");
    let hostname = option_env!("HOSTNAME").unwrap_or("esp32c3");
    if auth_key.is_empty() {
        warn!("PREAUTH_KEY not set at build time; registration will fail");
    }

    let mut crypto = SoftwareCrypto;
    let machine_key = MachinePrivate::generate(&mut rng);
    let node_key = NodePrivate::generate(&mut rng);
    let disco_key = DiscoPrivate::generate(&mut rng);

    static ALLOWED_POOL: StaticCell<[[AllowedIp; MAX_IPS]; MAX_PEERS]> = StaticCell::new();
    static WG_PEERS: StaticCell<[Peer<'static, REPLAY_WORDS>; MAX_PEERS]> = StaticCell::new();
    static MAP_BUF: StaticCell<[u8; MAP_BUF_SIZE]> = StaticCell::new();

    let allowed_pool =
        ALLOWED_POOL.init([[AllowedIp::v4(Ipv4Addr::UNSPECIFIED, 0); MAX_IPS]; MAX_PEERS]);
    let (peers, wg_peers) = PeerTable::<MAX_PEERS, MAX_EPS>::init_borrowed::<
        _,
        MAX_IPS,
        REPLAY_WORDS,
    >(
        &mut crypto, &node_key, allowed_pool, Some(WgDuration::from_secs(25))
    )
    .expect("init peer slots");
    let wg_peers = WG_PEERS.init(wg_peers);
    let tunnel =
        Tunnel::new(SoftwareCrypto, node_key.0.clone(), ManagedSlice::Borrowed(&mut wg_peers[..]));
    let map_buf = MAP_BUF.init([0u8; MAP_BUF_SIZE]);

    let mut cfg = ClientConfig::new(
        control_url,
        hostname,
        Auth::PreAuthKey(auth_key),
        machine_key,
        node_key,
        disco_key,
    );
    // The Tailscale control plane key is stable; providing it skips the `/key`
    // fetch and saves a TLS connection.
    cfg.server_key =
        Some(MachinePublic::parse_str(TAILSCALE_CONTROL_KEY).expect("valid Tailscale control key"));
    // DERP servers append a self-signed key certificate to their TLS chain,
    // which the embedded verifier does not handle. Use direct UDP instead.
    cfg.allow_derp = false;
    let clock = EmbassyClock;

    info!("Connecting to control server {}", control_url);
    // Build the node in a heap allocation: TailboneNode is ~17 KiB, and keeping
    // it inline in the connect future and its return value makes the main
    // task's DRAM-backed stack overflow during the TLS handshake.
    let mut node = match Node::connect_boxed(
        &mut connector,
        &mut udp,
        &clock,
        SoftwareCrypto,
        &mut rng,
        &cfg,
        tunnel,
        peers,
        ManagedSlice::Borrowed(&mut map_buf[..]),
    )
    .await
    {
        Ok(node) => node,
        Err(e) => {
            error!("Tailbone connect failed: {:?}", e);
            loop {
                Timer::after(EmbassyDuration::from_secs(1)).await;
            }
        }
    };

    info!(
        "Connected as {}: ip={:?}, derp={:?}, peers={}",
        hostname,
        node.self_node.ipv4(),
        node.derp.as_ref().map(|d| d.region_id()),
        node.peers.iter().count()
    );
    info!("self endpoints: {:?}", node.router.self_endpoints);
    for (idx, peer) in node.peers.iter() {
        info!(
            "peer[{}] id={} endpoints={:?} best_direct={:?} home_derp={}",
            idx, peer.id, peer.endpoints, peer.best_direct, peer.home_derp
        );
    }

    // Inner smoltcp sockets: UDP echo on :7777 and HTTP on :80.
    let mut rx_meta = [PacketMetadata::EMPTY; 2];
    let mut rx_payload = [0u8; 512];
    let mut tx_meta = [PacketMetadata::EMPTY; 2];
    let mut tx_payload = [0u8; 512];
    let mut inner_udp = smol_udp::Socket::new(
        PacketBuffer::new(&mut rx_meta[..], &mut rx_payload[..]),
        PacketBuffer::new(&mut tx_meta[..], &mut tx_payload[..]),
    );
    inner_udp.bind(7777).unwrap();

    let mut tcp_rx = [0u8; 512];
    let mut tcp_tx = [0u8; 512];
    let mut inner_tcp =
        smol_tcp::Socket::new(TcpBuffer::new(&mut tcp_rx[..]), TcpBuffer::new(&mut tcp_tx[..]));
    inner_tcp.listen(80).unwrap();

    let mut sock_storage = [SocketStorage::EMPTY; 2];
    let mut sockets = SocketSet::new(&mut sock_storage[..]);
    let udp_handle = sockets.add(inner_udp);
    let tcp_handle = sockets.add(inner_tcp);

    info!("Tailscale inner stack ready: HTTP :80, UDP echo :7777");

    let mut echo_scratch = [0u8; 512];
    let mut http_req_buf = [0u8; 256];
    let mut last_tcp_state = "closed";
    let mut last_status = EmbassyInstant::now();

    loop {
        if last_status.elapsed() >= EmbassyDuration::from_secs(5) {
            last_status = EmbassyInstant::now();
            debug!(
                "status: peers={} self_endpoints={:?}",
                node.peers.iter().count(),
                node.router.self_endpoints
            );
            for (idx, peer) in node.peers.iter() {
                debug!(
                    "peer[{}] id={} best_direct={:?} endpoints={:?} disco_key={} disco_shared={}",
                    idx,
                    peer.id,
                    peer.best_direct,
                    peer.endpoints,
                    peer.disco_key.is_some(),
                    peer.disco_shared.is_some()
                );
            }
        }

        // UDP echo server on the Tailscale IP :7777.
        {
            let sock = sockets.get_mut::<smol_udp::Socket>(udp_handle);
            if let Ok((data, meta)) = sock.recv() {
                let len = data.len().min(echo_scratch.len());
                echo_scratch[..len].copy_from_slice(&data[..len]);
                let queued = sock.send_slice(&echo_scratch[..len], meta.endpoint).is_ok();
                info!("UDP echo {} bytes from {} queued={}", len, meta.endpoint.port, queued);
            }
        }

        // Minimal HTTP server on the Tailscale IP :80.
        {
            let sock = sockets.get_mut::<smol_tcp::Socket>(tcp_handle);
            let state = tcp_state_name(sock.state());
            if state != last_tcp_state {
                last_tcp_state = state;
                info!("TCP {}", state);
            }
            if sock.can_recv() {
                if let Ok(n) = sock.recv_slice(&mut http_req_buf)
                    && n > 0
                {
                    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 31\r\nConnection: close\r\n\r\nhello from esp32-c3 tailscale!\n";
                    let queued = sock.send_slice(resp).is_ok();
                    sock.close();
                    info!("HTTP {}B request, response queued={}", n, queued);
                }
            } else if matches!(sock.state(), smol_tcp::State::Closed | smol_tcp::State::TimeWait) {
                let _ = sock.listen(80);
            }
        }

        node.step(&mut sockets, &mut udp, &clock, &mut rng, WgDuration::from_millis(20)).await;
    }
}
