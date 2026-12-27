//! ESP32-C3 Tailscale node over Wi-Fi using Embassy + smoltcp.
//!
//! `embassy-net` provides the outer Wi-Fi UDP/TCP sockets and `tailbone-smoltcp`
//! runs the Tailscale control/DERP/WireGuard stack plus the inner smoltcp
//! interface. The example exposes ICMP echo reply, HTTP on TCP :80, and UDP
//! echo on :7777.

#![no_std]
#![no_main]

extern crate alloc;

mod net;
mod platform;
mod tls;

use alloc::boxed::Box;
use core::future::Future;
use core::net::IpAddr;
use core::net::Ipv4Addr;
use core::net::SocketAddr;
use core::pin::Pin;
use embassy_executor::Spawner;
use embassy_net::Config as NetConfig;
use embassy_net::Runner;
use embassy_net::StackResources;
use embassy_net::udp::PacketMetadata as NetMeta;
use embassy_net::udp::UdpSocket;
use embassy_time::Duration as EmbassyDuration;
use embassy_time::Instant as EmbassyInstant;
use embassy_time::Timer;
use esp_alloc as _;
use esp_backtrace as _;
use esp_hal::clock::CpuClock;
use esp_hal::interrupt::software::SoftwareInterruptControl;
use esp_hal::ram;
use esp_hal::rng::TrngSource;
use esp_hal::timer::timg::TimerGroup;
use esp_println as _;
use esp_radio::wifi::Config as WifiConfig;
use esp_radio::wifi::ControllerConfig;
use esp_radio::wifi::Interface as WifiInterface;
use esp_radio::wifi::WifiController;
use esp_radio::wifi::sta::StationConfig;
use log::info;
use log::warn;
use rand_core::RngCore;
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
use tailbone_client::ControlClient;
use tailbone_client::ControlClientError;
use tailbone_proto::Clock;
use tailbone_proto::DiscoPrivate;
use tailbone_proto::MachinePrivate;
use tailbone_proto::MachinePublic;
use tailbone_proto::NodePrivate;
use tailbone_proto::PeerTable;
use tailbone_smoltcp::AuthPoll;
use tailbone_smoltcp::ControlConnect;
use tailbone_smoltcp::NodeError;
use tailbone_smoltcp::TailboneNode;
use wg_proto::AllowedIp;
use wg_proto::Duration as WgDuration;
use wg_proto::ManagedSlice;
use wg_proto::Peer;
use wg_proto::SoftwareCrypto;
use wg_proto::Tunnel;

use crate::net::EmbassyStream;
use crate::net::EmbassyTcpConnector;
use crate::net::EmbassyUdp;
use crate::net::MAX_CONNECTIONS;
use crate::net::NetError;
use crate::net::OUTER_UDP_PORT;
use crate::platform::EmbassyClock;
use crate::platform::EspRng;
use crate::tls::TLS_READ_BUF_SIZE;
use crate::tls::TLS_WRITE_BUF_SIZE;

esp_bootloader_esp_idf::esp_app_desc!();

/// Logs current, peak, and available heap usage in bytes and KiB.
fn log_heap(stage: &str) {
    let stats = esp_alloc::HEAP.stats();
    let used = stats.current_usage;
    let max = stats.max_usage;
    let total = stats.size;
    let available = total.saturating_sub(used);
    info!(
        "heap [{stage}]: used {used} B ({} KiB), max {max} B ({} KiB), available {available} B ({} KiB), total {total} B ({} KiB)",
        used / 1024,
        max / 1024,
        available / 1024,
        total / 1024,
    );
}

/// Splits a static array of buffers into one mutable slice per connection.
fn split_buffers<const N: usize>(
    buffers: &'static mut [[u8; N]; MAX_CONNECTIONS],
) -> [&'static mut [u8]; MAX_CONNECTIONS] {
    let (first, second) = buffers.split_at_mut(1);
    [&mut first[0][..], &mut second[0][..]]
}

const MAX_PEERS: usize = 8;
const MAX_IPS: usize = 4;
const MAX_EPS: usize = 4;
const MAX_REGIONS: usize = 4;
const MTU: usize = 1420;
const BUF_SIZE: usize = 1488;
const REPLAY_WORDS: usize = 4;
// Above the 1460 B TCP MSS and the 1488 B max WireGuard packet.
const TCP_BUF_SIZE: usize = 1536;
const UDP_BUF_SIZE: usize = 1536;
const TAILSCALE_CONTROL_KEY: &str =
    "mkey:7d2792f9c98d753d2042471536801949104c247f95eac770f8fb321595e2173b";
const HTTP_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 31\r\nConnection: close\r\n\r\nhello from esp32-c3 tailscale!\n";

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

/// Constructs and boxes the control-connect future out of line so its large
/// temporary does not inflate the main task's poll frame.
#[inline(never)]
fn connect_control_boxed<'a, 'b>(
    connector: &'a mut EmbassyTcpConnector,
    crypto: &'a SoftwareCrypto,
    rng: &'a mut EspRng,
    cfg: &'a ClientConfig<'b>,
) -> Pin<
    Box<
        impl Future<
            Output = Result<
                ControlConnect<EmbassyStream, SoftwareCrypto>,
                ControlClientError<NetError, NetError>,
            >,
        > + 'a,
    >,
> {
    Box::pin(Node::connect_control(connector, crypto, rng, cfg))
}

/// Initializes the peer table and static peer slots out of line so the large
/// `[Peer; MAX_PEERS]` temporary does not inflate the main task's poll frame.
#[inline(never)]
fn init_peers(
    crypto: &mut SoftwareCrypto,
    node_key: &NodePrivate,
    allowed_pool: &'static mut [[AllowedIp; MAX_IPS]; MAX_PEERS],
    wg_peers: &'static StaticCell<[Peer<'static, REPLAY_WORDS>; MAX_PEERS]>,
) -> (PeerTable<'static, MAX_PEERS, MAX_EPS>, &'static mut [Peer<'static, REPLAY_WORDS>]) {
    let (peers, peers_arr) = PeerTable::<MAX_PEERS, MAX_EPS>::init_borrowed::<
        _,
        MAX_IPS,
        REPLAY_WORDS,
    >(crypto, node_key, allowed_pool, Some(WgDuration::from_secs(25)))
    .expect("init peer slots");
    let wg_peers = wg_peers.init(peers_arr);
    (peers, &mut wg_peers[..])
}

/// Constructs and boxes the node-finish future out of line so its large
/// temporary does not inflate the main task's poll frame.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn finish_boxed_future<'a, 'b>(
    control: ControlClient<EmbassyStream, SoftwareCrypto>,
    connector: &'a mut EmbassyTcpConnector,
    udp: &'a mut EmbassyUdp,
    clock: &'a EmbassyClock,
    crypto: SoftwareCrypto,
    rng: &'a mut EspRng,
    cfg: &'a ClientConfig<'b>,
    tunnel: Tunnel<'static, SoftwareCrypto, REPLAY_WORDS>,
    peers: PeerTable<'static, MAX_PEERS, MAX_EPS>,
) -> Pin<Box<impl Future<Output = Result<Box<Node>, NodeError<NetError, NetError, NetError>>> + 'a>>
{
    Box::pin(Node::finish_boxed(control, connector, udp, clock, crypto, rng, cfg, tunnel, peers))
}

#[embassy_executor::task]
async fn wifi_connection(mut controller: WifiController<'static>) {
    loop {
        if let Err(e) = controller.connect_async().await {
            warn!("Wi-Fi connect failed: {e:?}");
        } else {
            info!("Wi-Fi connected");
            let _ = controller.wait_for_disconnect_async().await;
            warn!("Wi-Fi disconnected");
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

    // Wi-Fi station uses ~47-57 KiB of heap, and the control + DERP TLS
    // handshakes and boxed node/futures need ~60 KiB more, plus RSA
    // verification and Wi-Fi's dynamic RX buffers. The linker gives leftover
    // DRAM to the main stack, which needs ~118 KiB for the TLS handshake.
    esp_alloc::heap_allocator!(#[ram(reclaimed)] size: 64 * 1024);
    esp_alloc::heap_allocator!(size: 64 * 1024);
    log_heap("init");

    let timg0 = TimerGroup::new(peripherals.TIMG0);
    let sw_int = SoftwareInterruptControl::new(peripherals.SW_INTERRUPT);
    esp_rtos::start(timg0.timer0, sw_int.software_interrupt0);

    // Enable the SAR ADC entropy source so the hardware RNG is a true TRNG
    // for the lifetime of the program, independent of radio power state. The
    // guard occupies ADC1 and must outlive every `EspRng` instance.
    let _trng_source = TrngSource::new(peripherals.RNG, peripherals.ADC1);

    let mut rng = EspRng::new();

    let ssid = option_env!("WIFI_SSID").expect("WIFI_SSID must be set at build time");
    let password = option_env!("WIFI_PASSWORD").unwrap_or("");
    let station_config = WifiConfig::Station(
        StationConfig::default().with_ssid(ssid).with_password(password.into()),
    );
    // Trim Wi-Fi's heap footprint: the default 10 static RX buffers (~1.6 KiB
    // each) plus AMPDU buffers leave too little heap for the control + DERP TLS
    // connections and the boxed TailboneNode. Dynamic RX buffers are allocated
    // from the heap on demand, so cap them to bound the peak during TLS
    // handshakes.
    let radio_config = ControllerConfig::default()
        .with_initial_config(station_config)
        .with_static_rx_buf_num(4)
        .with_dynamic_rx_buf_num(4)
        .with_rx_ba_win(4)
        .with_ampdu_rx_enable(false)
        .with_ampdu_tx_enable(false);
    let (controller, interfaces) =
        esp_radio::wifi::new(peripherals.WIFI, radio_config).expect("Wi-Fi init failed");
    let wifi_interface = interfaces.station;

    let seed = rng.next_u64();

    // Sockets: DNS + DHCP + outer UDP + one TCP per connection (control, DERP).
    static RESOURCES: StaticCell<StackResources<5>> = StaticCell::new();
    let (stack, runner) = embassy_net::new(
        wifi_interface,
        NetConfig::dhcpv4(Default::default()),
        RESOURCES.init(StackResources::new()),
        seed,
    );
    spawner.spawn(wifi_connection(controller).unwrap());
    spawner.spawn(net_task(runner).unwrap());

    stack.wait_config_up().await;
    let net_cfg = stack.config_v4().expect("no IPv4 configuration after DHCP");
    let local_ip = net_cfg.address.address();
    info!("Wi-Fi IPv4: {}", local_ip);
    log_heap("wifi up");

    // Outer UDP socket for Tailscale/WireGuard traffic.
    static UDP_RX_META: StaticCell<[NetMeta; 4]> = StaticCell::new();
    static UDP_RX_BUF: StaticCell<[u8; UDP_BUF_SIZE]> = StaticCell::new();
    static UDP_TX_META: StaticCell<[NetMeta; 4]> = StaticCell::new();
    static UDP_TX_BUF: StaticCell<[u8; UDP_BUF_SIZE]> = StaticCell::new();
    let mut outer_udp = UdpSocket::new(
        stack,
        UDP_RX_META.init([NetMeta::EMPTY; 4]),
        UDP_RX_BUF.init([0u8; UDP_BUF_SIZE]),
        UDP_TX_META.init([NetMeta::EMPTY; 4]),
        UDP_TX_BUF.init([0u8; UDP_BUF_SIZE]),
    );
    outer_udp.bind(OUTER_UDP_PORT).expect("bind outer UDP");
    let mut udp = EmbassyUdp::new(outer_udp, SocketAddr::new(IpAddr::V4(local_ip), OUTER_UDP_PORT));

    // TCP sockets and TLS record buffers for the control and DERP connections.
    static TCP_RX: StaticCell<[[u8; TCP_BUF_SIZE]; MAX_CONNECTIONS]> = StaticCell::new();
    static TCP_TX: StaticCell<[[u8; TCP_BUF_SIZE]; MAX_CONNECTIONS]> = StaticCell::new();
    static TLS_READ: StaticCell<[[u8; TLS_READ_BUF_SIZE]; MAX_CONNECTIONS]> = StaticCell::new();
    static TLS_WRITE: StaticCell<[[u8; TLS_WRITE_BUF_SIZE]; MAX_CONNECTIONS]> = StaticCell::new();
    let tcp_rx = TCP_RX.init([[0u8; TCP_BUF_SIZE]; MAX_CONNECTIONS]);
    let tcp_tx = TCP_TX.init([[0u8; TCP_BUF_SIZE]; MAX_CONNECTIONS]);
    let tls_read = TLS_READ.init([[0u8; TLS_READ_BUF_SIZE]; MAX_CONNECTIONS]);
    let tls_write = TLS_WRITE.init([[0u8; TLS_WRITE_BUF_SIZE]; MAX_CONNECTIONS]);
    let mut connector = EmbassyTcpConnector::new(
        stack,
        split_buffers(tcp_rx),
        split_buffers(tcp_tx),
        split_buffers(tls_read),
        split_buffers(tls_write),
    );

    let control_url = option_env!("CONTROL_URL").unwrap_or("https://controlplane.tailscale.com");
    let hostname = option_env!("HOSTNAME").unwrap_or("esp32c3");

    let mut crypto = SoftwareCrypto;
    let machine_key = MachinePrivate::generate(&mut rng);
    let node_key = NodePrivate::generate(&mut rng);
    let disco_key = DiscoPrivate::generate(&mut rng);

    static ALLOWED_POOL: StaticCell<[[AllowedIp; MAX_IPS]; MAX_PEERS]> = StaticCell::new();
    static WG_PEERS: StaticCell<[Peer<'static, REPLAY_WORDS>; MAX_PEERS]> = StaticCell::new();

    let allowed_pool =
        ALLOWED_POOL.init([[AllowedIp::v4(Ipv4Addr::UNSPECIFIED, 0); MAX_IPS]; MAX_PEERS]);
    let (peers, wg_peers) = init_peers(&mut crypto, &node_key, allowed_pool, &WG_PEERS);
    let tunnel = Tunnel::new(SoftwareCrypto, node_key.0.clone(), ManagedSlice::Borrowed(wg_peers));

    let mut cfg = ClientConfig::new(
        control_url,
        hostname,
        Auth::Interactive,
        machine_key,
        node_key,
        disco_key,
    );
    // The Tailscale control plane key is stable; providing it skips the `/key`
    // fetch and saves a TLS connection.
    cfg.server_key =
        Some(MachinePublic::parse_str(TAILSCALE_CONTROL_KEY).expect("valid Tailscale control key"));
    // DERP is off by default so the node uses direct UDP. Set `FORCE_DERP=1`
    // at build time to disable direct paths and relay all peer traffic through
    // the home DERP region, which exercises the DERP client and TLS verifier.
    let force_derp = matches!(option_env!("FORCE_DERP"), Some("1") | Some("true"));
    if force_derp {
        cfg.allow_direct = false;
        cfg.allow_derp = true;
    } else {
        cfg.allow_derp = false;
    }
    // Report tailbone and the hardware platform to the Tailscale admin UI.
    cfg.os = "tailbone";
    cfg.os_version = "ESP32-C3";
    cfg.ipn_version = concat!("tailbone-", env!("CARGO_PKG_VERSION"));
    // The inner HTTP server on :80 answers `tailscale ping --peerapi`.
    cfg.peerapi_port = 80;
    let clock = EmbassyClock;

    info!("Connecting to control server {}", control_url);
    log_heap("before connect");
    // Box the connect futures: they embed the TLS handshake (~29 KiB) and,
    // if kept inline, inflate the main task's executor POOL and poll frame
    // enough to overflow the DRAM-backed stack.
    let control = match connect_control_boxed(&mut connector, &crypto, &mut rng, &cfg)
        .await
        .expect("connect to control plane")
    {
        ControlConnect::Authorized(c) => c,
        ControlConnect::Rejected(msg) => panic!("registration rejected: {msg}"),
        ControlConnect::Pending(mut pending) => {
            info!("Open this URL in a browser to log in: {}", pending.auth_url());
            loop {
                match pending.poll::<NetError>(&cfg, &mut crypto).await {
                    Ok(AuthPoll::Pending) => clock.sleep(WgDuration::from_secs(2)).await,
                    Ok(AuthPoll::Authorized(c)) => break c,
                    Ok(AuthPoll::Rejected(msg)) => panic!("registration rejected: {msg}"),
                    Err(e) => {
                        warn!("poll auth: {e:?}");
                        clock.sleep(WgDuration::from_secs(2)).await;
                    }
                }
            }
        }
    };
    log_heap("control connected");
    // Build the node in a heap allocation: TailboneNode is ~21 KiB, and keeping
    // it inline in the connect future and its return value makes the main
    // task's DRAM-backed stack overflow during the TLS handshake.
    let mut node = finish_boxed_future(
        control,
        &mut connector,
        &mut udp,
        &clock,
        crypto,
        &mut rng,
        &cfg,
        tunnel,
        peers,
    )
    .await
    .expect("connect to control plane");

    info!(
        "Connected as {}: ip={:?}, peers={}",
        hostname,
        node.self_node.ipv4(),
        node.peers.iter().count()
    );
    log_heap("connected");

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

    let mut socket_storage = [SocketStorage::EMPTY; 2];
    let mut sockets = SocketSet::new(&mut socket_storage[..]);
    let udp_handle = sockets.add(inner_udp);
    let tcp_handle = sockets.add(inner_tcp);

    info!("Tailscale inner stack ready: HTTP :80, UDP echo :7777");

    let mut echo_scratch = [0u8; 512];
    let mut http_req_buf = [0u8; 256];
    let mut last_heap_log = EmbassyInstant::now();

    loop {
        if last_heap_log.elapsed() >= EmbassyDuration::from_secs(10) {
            log_heap("running");
            last_heap_log = EmbassyInstant::now();
        }
        // UDP echo server on the Tailscale IP :7777.
        let sock = sockets.get_mut::<smol_udp::Socket>(udp_handle);
        if let Ok((data, meta)) = sock.recv() {
            let len = data.len().min(echo_scratch.len());
            echo_scratch[..len].copy_from_slice(&data[..len]);
            let _ = sock.send_slice(&echo_scratch[..len], meta.endpoint);
        }

        // Minimal HTTP server on the Tailscale IP :80.
        let sock = sockets.get_mut::<smol_tcp::Socket>(tcp_handle);
        if sock.can_recv() && sock.recv_slice(&mut http_req_buf).is_ok_and(|n| n > 0) {
            let _ = sock.send_slice(HTTP_RESPONSE);
            sock.close();
        } else if matches!(sock.state(), smol_tcp::State::Closed | smol_tcp::State::TimeWait) {
            let _ = sock.listen(80);
        }

        node.step(&mut sockets, &mut udp, &clock, &mut rng, WgDuration::from_millis(20)).await;
    }
}
