#[cfg(feature = "alloc")]
use alloc::boxed::Box;
use core::net::IpAddr;
use core::net::SocketAddr;
use embassy_futures::select::Either;
use embassy_futures::select::Either3;
use embassy_futures::select::select;
use embassy_futures::select::select3;
use log::debug;
use log::warn;
use smoltcp::iface::Config as IfaceConfig;
use smoltcp::iface::Interface;
use smoltcp::iface::SocketSet;
use smoltcp::wire::HardwareAddress;
use smoltcp::wire::IpCidr;
use smoltcp::wire::Ipv4Address;
use smoltcp::wire::Ipv4Cidr;
#[cfg(feature = "proto-ipv6")]
use smoltcp::wire::Ipv6Address;
#[cfg(feature = "proto-ipv6")]
use smoltcp::wire::Ipv6Cidr;
use tailbone_client::ClientConfig;
use tailbone_client::ControlClient;
use tailbone_client::ControlClientError;
use tailbone_client::ControlUrl;
use tailbone_client::DerpClient;
use tailbone_client::DerpClientError;
use tailbone_client::DerpDiscoReply;
use tailbone_client::DerpEvent;
use tailbone_client::MagicRouter;
use tailbone_client::SendPath;
use tailbone_client::router::encode_src_addr;
use tailbone_proto::Clock;
use tailbone_proto::DerpMap;
use tailbone_proto::DiscoPrivate;
use tailbone_proto::Endpoint;
use tailbone_proto::MapSink;
use tailbone_proto::MapStreamParser;
use tailbone_proto::MapUpdate;
use tailbone_proto::NodePrivate;
use tailbone_proto::NodePublic;
use tailbone_proto::PeerInfo;
use tailbone_proto::PeerPatch;
use tailbone_proto::PeerTable;
use tailbone_proto::SelfNode;
use tailbone_proto::TcpConnector;
use tailbone_proto::TcpStream;
use tailbone_proto::UdpTransport;
use tailbone_proto::disco;
use tailbone_proto::stun;
use wg_proto::Crypto;
use wg_proto::Duration;
use wg_proto::HANDSHAKE_INIT_SIZE;
use wg_proto::HANDSHAKE_RESP_SIZE;
use wg_proto::Random;
use wg_proto::Tunnel;
use wg_smoltcp::DEFAULT_MTU;
use wg_smoltcp::IngestResult;
use wg_smoltcp::WgDevice;
use wg_smoltcp::to_smoltcp_instant;

use crate::tsmp::TsmpDevice;

/// Outer UDP/DERP receive buffers. Above the 1488 B max WireGuard packet.
const RX_BUF_SIZE: usize = 1536;

fn apply_self_addresses(iface: &mut Interface, self_node: &SelfNode) {
    let mut first_v4 = None;
    #[cfg(feature = "proto-ipv6")]
    let mut first_v6 = None;

    iface.update_ip_addrs(|addrs| {
        addrs.clear();
        for cidr in &self_node.addresses {
            match cidr.addr() {
                #[cfg(feature = "proto-ipv4")]
                IpAddr::V4(v4) => {
                    let smol_ip = Ipv4Address::from_octets(v4.octets());
                    if first_v4.is_none() {
                        first_v4 = Some(smol_ip);
                    }
                    let _ = addrs.push(IpCidr::Ipv4(Ipv4Cidr::new(smol_ip, cidr.prefix_len())));
                }
                #[cfg(feature = "proto-ipv6")]
                IpAddr::V6(v6) => {
                    let smol_ip = Ipv6Address::from_octets(v6.octets());
                    if first_v6.is_none() {
                        first_v6 = Some(smol_ip);
                    }
                    let _ = addrs.push(IpCidr::Ipv6(Ipv6Cidr::new(smol_ip, cidr.prefix_len())));
                }
                #[allow(unreachable_patterns)]
                _ => {}
            }
        }
    });

    #[cfg(feature = "proto-ipv4")]
    if let Some(gw) = first_v4 {
        let _ = iface.routes_mut().add_default_ipv4_route(gw);
    }
    #[cfg(feature = "proto-ipv6")]
    if let Some(gw) = first_v6 {
        let _ = iface.routes_mut().add_default_ipv6_route(gw);
    }
}

fn wg_packet_kind(pkt: &[u8]) -> &'static str {
    match pkt.first() {
        Some(&1) => "wg-handshake-init",
        Some(&2) => "wg-handshake-resp",
        Some(&3) => "wg-cookie-reply",
        Some(&4) => "wg-data",
        Some(_) => "wg-unknown",
        None => "empty",
    }
}

#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum NodeError<CE, SE, UE> {
    Control(ControlClientError<CE, SE>),
    Derp(DerpClientError<CE, SE>),
    Udp(UE),
    RegistrationRejected(heapless::String<128>),
    NeedsInteractiveAuth(heapless::String<256>),
}

impl<CE, SE, UE> From<ControlClientError<CE, SE>> for NodeError<CE, SE, UE> {
    fn from(e: ControlClientError<CE, SE>) -> Self {
        Self::Control(e)
    }
}

/// Result of starting a control connection.
#[allow(clippy::large_enum_variant)]
pub enum ControlConnect<S: TcpStream, C: Crypto> {
    /// Authorized; pass the client to [`TailboneNode::finish`].
    Authorized(ControlClient<S, C>),
    /// Waiting for interactive login approval.
    Pending(PendingAuth<S, C>),
    /// The control server rejected registration.
    Rejected(heapless::String<128>),
}

/// A control connection awaiting interactive login approval.
pub struct PendingAuth<S: TcpStream, C: Crypto> {
    control: Option<ControlClient<S, C>>,
    auth_url: heapless::String<256>,
}

/// Outcome of polling for interactive login approval.
#[allow(clippy::large_enum_variant)]
pub enum AuthPoll<S: TcpStream, C: Crypto> {
    Pending,
    Authorized(ControlClient<S, C>),
    Rejected(heapless::String<128>),
}

impl<S: TcpStream, C: Crypto> PendingAuth<S, C> {
    /// The URL the user must open in a browser to approve this node.
    pub fn auth_url(&self) -> &str {
        &self.auth_url
    }

    pub fn into_auth_url(self) -> heapless::String<256> {
        self.auth_url
    }

    /// Polls the control server once. Call again after a short delay while the
    /// result is [`AuthPoll::Pending`]. Transient errors (e.g. a long-poll
    /// timeout, HTTP 510) can be retried by calling this again.
    pub async fn poll<CE>(
        &mut self,
        cfg: &ClientConfig<'_>,
        crypto: &mut impl Crypto,
    ) -> Result<AuthPoll<S, C>, ControlClientError<CE, S::Error>> {
        let control = self.control.as_mut().expect("polled after authorization");
        let reg = control.register::<CE>(cfg, crypto, Some(&self.auth_url)).await?;
        if !reg.error.is_empty() {
            return Ok(AuthPoll::Rejected(reg.error));
        }
        if reg.machine_authorized {
            Ok(AuthPoll::Authorized(self.control.take().expect("control present")))
        } else {
            Ok(AuthPoll::Pending)
        }
    }
}

/// Storage abstraction so the connect logic can construct the node either
/// inline (`connect`) or on the heap (`connect_boxed`).
trait NodeStorage: core::ops::DerefMut + Sized {
    fn from_node(node: Self::Target) -> Self;
}

struct InlineNode<T>(T);

impl<T> core::ops::Deref for InlineNode<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T> core::ops::DerefMut for InlineNode<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<T> NodeStorage for InlineNode<T> {
    #[inline(always)]
    fn from_node(node: T) -> Self {
        Self(node)
    }
}

#[cfg(feature = "alloc")]
struct BoxedNode<T>(Box<T>);

#[cfg(feature = "alloc")]
impl<T> core::ops::Deref for BoxedNode<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        self.0.as_ref()
    }
}

#[cfg(feature = "alloc")]
impl<T> core::ops::DerefMut for BoxedNode<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.0.as_mut()
    }
}

#[cfg(feature = "alloc")]
impl<T> NodeStorage for BoxedNode<T> {
    #[inline(always)]
    fn from_node(node: T) -> Self {
        Self(Box::new(node))
    }
}

struct NodeMapSink<
    'n,
    'a,
    C: Crypto,
    const MAX_PEERS: usize,
    const MAX_IPS: usize,
    const MAX_EPS: usize,
    const MAX_REGIONS: usize,
    const MTU: usize,
    const BUF_SIZE: usize,
    const REPLAY_WORDS: usize,
> {
    peers: &'n mut PeerTable<'a, MAX_PEERS, MAX_EPS>,
    wg: &'n mut WgDevice<'a, C, MTU, BUF_SIZE, REPLAY_WORDS>,
    iface: &'n mut Interface,
    node_priv: &'n NodePrivate,
    disco_priv: &'n DiscoPrivate,
    self_node: &'n mut SelfNode,
    derp_map: &'n mut DerpMap<MAX_REGIONS>,
    keep_alive: bool,
    self_changed: bool,
    peers_seen: usize,
    peers_changed: usize,
    peers_removed: usize,
    patches_seen: usize,
}

impl<
    'n,
    'a,
    C: Crypto,
    const MAX_PEERS: usize,
    const MAX_IPS: usize,
    const MAX_EPS: usize,
    const MAX_REGIONS: usize,
    const MTU: usize,
    const BUF_SIZE: usize,
    const REPLAY_WORDS: usize,
> NodeMapSink<'n, 'a, C, MAX_PEERS, MAX_IPS, MAX_EPS, MAX_REGIONS, MTU, BUF_SIZE, REPLAY_WORDS>
{
    #[allow(clippy::too_many_arguments)]
    fn new(
        peers: &'n mut PeerTable<'a, MAX_PEERS, MAX_EPS>,
        wg: &'n mut WgDevice<'a, C, MTU, BUF_SIZE, REPLAY_WORDS>,
        iface: &'n mut Interface,
        node_priv: &'n NodePrivate,
        disco_priv: &'n DiscoPrivate,
        self_node: &'n mut SelfNode,
        derp_map: &'n mut DerpMap<MAX_REGIONS>,
    ) -> Self {
        Self {
            peers,
            wg,
            iface,
            node_priv,
            disco_priv,
            self_node,
            derp_map,
            keep_alive: false,
            self_changed: false,
            peers_seen: 0,
            peers_changed: 0,
            peers_removed: 0,
            patches_seen: 0,
        }
    }
}

impl<
    'n,
    'a,
    C: Crypto,
    const MAX_PEERS: usize,
    const MAX_IPS: usize,
    const MAX_EPS: usize,
    const MAX_REGIONS: usize,
    const MTU: usize,
    const BUF_SIZE: usize,
    const REPLAY_WORDS: usize,
> MapSink<MAX_IPS, MAX_EPS, MAX_REGIONS>
    for NodeMapSink<
        'n,
        'a,
        C,
        MAX_PEERS,
        MAX_IPS,
        MAX_EPS,
        MAX_REGIONS,
        MTU,
        BUF_SIZE,
        REPLAY_WORDS,
    >
{
    fn begin_message(&mut self) {
        self.peers.begin_message();
        self.keep_alive = false;
        self.self_changed = false;
        self.peers_seen = 0;
        self.peers_changed = 0;
        self.peers_removed = 0;
        self.patches_seen = 0;
    }

    fn on_keep_alive(&mut self, keep_alive: bool) {
        self.keep_alive = keep_alive;
    }

    fn on_self_node(&mut self, node: &SelfNode) {
        *self.self_node = node.clone();
        apply_self_addresses(self.iface, self.self_node);
        self.self_changed = true;
    }

    fn begin_full_peers(&mut self) {
        self.peers.begin_full_peers();
    }

    fn on_peer(&mut self, peer: &PeerInfo<MAX_IPS, MAX_EPS>, full: bool) {
        debug!(
            "map peer id={} full={} allowed_ips={:?} endpoints={:?} disco_key={}",
            peer.id,
            full,
            peer.allowed_ips,
            peer.endpoints,
            peer.disco_key.is_some()
        );
        self.peers.apply_peer(self.wg.tunnel_mut(), self.node_priv, self.disco_priv, peer);
        if full {
            self.peers_seen += 1;
        } else {
            self.peers_changed += 1;
        }
    }

    fn on_peer_removed(&mut self, id: u64) {
        self.peers.remove_by_id(self.wg.tunnel_mut(), self.node_priv, id);
        self.peers_removed += 1;
    }

    fn on_peer_patch(&mut self, patch: &PeerPatch<MAX_EPS>) {
        self.peers.apply_patch(self.wg.tunnel_mut(), self.disco_priv, patch);
        self.patches_seen += 1;
    }

    fn on_derp_map(&mut self, map: &DerpMap<MAX_REGIONS>) {
        *self.derp_map = map.clone();
    }

    fn end_message(&mut self) {
        self.peers.finish_update(self.wg.tunnel_mut(), self.node_priv);
        debug!(
            "map update: keep_alive={} self_changed={} peers={} changed={} removed={} patches={}",
            self.keep_alive,
            self.self_changed,
            self.peers_seen,
            self.peers_changed,
            self.peers_removed,
            self.patches_seen
        );
    }
}

pub struct TailboneNode<
    'a,
    S: TcpStream,
    C: Crypto,
    const MAX_PEERS: usize = 16,
    const MAX_IPS: usize = 8,
    const MAX_EPS: usize = 8,
    const MAX_REGIONS: usize = 16,
    const MTU: usize = DEFAULT_MTU,
    const BUF_SIZE: usize = 1488,
    const REPLAY_WORDS: usize = 32,
> {
    pub wg: WgDevice<'a, C, MTU, BUF_SIZE, REPLAY_WORDS>,
    pub iface: Interface,
    pub peers: PeerTable<'a, MAX_PEERS, MAX_EPS>,
    pub router: MagicRouter<MAX_EPS>,
    pub control: ControlClient<S, C>,
    pub derp: Option<DerpClient<S>>,
    pub derp_map: DerpMap<MAX_REGIONS>,
    pub self_node: SelfNode,
    node_priv: NodePrivate,
    disco_priv: DiscoPrivate,
    map_parser: MapStreamParser<MAX_PEERS, MAX_IPS, MAX_EPS, MAX_REGIONS>,
    udp_rx_buf: [u8; RX_BUF_SIZE],
    derp_rx_buf: [u8; RX_BUF_SIZE],
    preferred_derp: u16,
    capability_version: u16,
    hostname: heapless::String<64>,
    os: heapless::String<32>,
    os_version: heapless::String<64>,
    ipn_version: heapless::String<32>,
    peerapi_port: u16,
    peerapi_ipv6: bool,
}

impl<
    'a,
    S: TcpStream,
    C: Crypto + Clone,
    const MAX_PEERS: usize,
    const MAX_IPS: usize,
    const MAX_EPS: usize,
    const MAX_REGIONS: usize,
    const MTU: usize,
    const BUF_SIZE: usize,
    const REPLAY_WORDS: usize,
> TailboneNode<'a, S, C, MAX_PEERS, MAX_IPS, MAX_EPS, MAX_REGIONS, MTU, BUF_SIZE, REPLAY_WORDS>
{
    // `NodeError` embeds inline `heapless::String` diagnostics and cannot be boxed
    // in a `no_std` build without `alloc`; see the `large_enum_variant` allow on it.
    #[allow(clippy::too_many_arguments, clippy::result_large_err)]
    pub async fn connect<Conn, U, Clk>(
        connector: &mut Conn,
        udp: &mut U,
        clock: &Clk,
        crypto: C,
        rng: &mut impl Random,
        cfg: &ClientConfig<'_>,
        tunnel: Tunnel<'a, C, REPLAY_WORDS>,
        peers: PeerTable<'a, MAX_PEERS, MAX_EPS>,
    ) -> Result<Self, NodeError<Conn::Error, S::Error, U::Error>>
    where
        Conn: TcpConnector<Stream = S>,
        U: UdpTransport,
        Clk: Clock,
    {
        Self::connect_inner::<InlineNode<Self>, Conn, U, Clk>(
            connector, udp, clock, crypto, rng, cfg, tunnel, peers,
        )
        .await
        .map(|node| node.0)
    }

    /// Boxed variant of [`Self::connect`] for constrained targets: the node is
    /// constructed on the heap instead of being stored inline in the returned
    /// future and value.
    #[cfg(feature = "alloc")]
    #[allow(clippy::too_many_arguments, clippy::result_large_err)]
    pub async fn connect_boxed<Conn, U, Clk>(
        connector: &mut Conn,
        udp: &mut U,
        clock: &Clk,
        crypto: C,
        rng: &mut impl Random,
        cfg: &ClientConfig<'_>,
        tunnel: Tunnel<'a, C, REPLAY_WORDS>,
        peers: PeerTable<'a, MAX_PEERS, MAX_EPS>,
    ) -> Result<Box<Self>, NodeError<Conn::Error, S::Error, U::Error>>
    where
        Conn: TcpConnector<Stream = S>,
        U: UdpTransport,
        Clk: Clock,
    {
        Self::connect_inner::<BoxedNode<Self>, Conn, U, Clk>(
            connector, udp, clock, crypto, rng, cfg, tunnel, peers,
        )
        .await
        .map(|node| node.0)
    }

    /// Connects to the control server and registers. Returns an authorized
    /// control client, a pending interactive login, or a rejection.
    #[allow(clippy::result_large_err)]
    pub async fn connect_control<Conn>(
        connector: &mut Conn,
        crypto: &C,
        rng: &mut impl Random,
        cfg: &ClientConfig<'_>,
    ) -> Result<ControlConnect<S, C>, ControlClientError<Conn::Error, S::Error>>
    where
        Conn: TcpConnector<Stream = S>,
    {
        let mut crypto = crypto.clone();
        let mut control =
            ControlClient::<S, C>::connect(connector, crypto.clone(), rng, cfg).await?;
        let mut cfg_owned = (*cfg).clone();
        cfg_owned.peerapi_ipv6 = cfg!(feature = "proto-ipv6");
        let reg = control.register::<Conn::Error>(&cfg_owned, &mut crypto, None).await?;
        if !reg.error.is_empty() {
            return Ok(ControlConnect::Rejected(reg.error));
        }
        if !reg.machine_authorized && !reg.auth_url.is_empty() {
            return Ok(ControlConnect::Pending(PendingAuth {
                control: Some(control),
                auth_url: reg.auth_url,
            }));
        }
        Ok(ControlConnect::Authorized(control))
    }

    /// Finishes connecting with an authorized control client from
    /// [`Self::connect_control`] or [`PendingAuth::poll`].
    #[allow(clippy::too_many_arguments, clippy::result_large_err)]
    pub async fn finish<Conn, U, Clk>(
        control: ControlClient<S, C>,
        connector: &mut Conn,
        udp: &mut U,
        clock: &Clk,
        crypto: C,
        rng: &mut impl Random,
        cfg: &ClientConfig<'_>,
        tunnel: Tunnel<'a, C, REPLAY_WORDS>,
        peers: PeerTable<'a, MAX_PEERS, MAX_EPS>,
    ) -> Result<Self, NodeError<Conn::Error, S::Error, U::Error>>
    where
        Conn: TcpConnector<Stream = S>,
        U: UdpTransport,
        Clk: Clock,
    {
        Self::finish_inner::<InlineNode<Self>, Conn, U, Clk>(
            control, connector, udp, clock, crypto, rng, cfg, tunnel, peers,
        )
        .await
        .map(|node| node.0)
    }

    /// Boxed variant of [`Self::finish`] for constrained targets.
    #[cfg(feature = "alloc")]
    #[allow(clippy::too_many_arguments, clippy::result_large_err)]
    pub async fn finish_boxed<Conn, U, Clk>(
        control: ControlClient<S, C>,
        connector: &mut Conn,
        udp: &mut U,
        clock: &Clk,
        crypto: C,
        rng: &mut impl Random,
        cfg: &ClientConfig<'_>,
        tunnel: Tunnel<'a, C, REPLAY_WORDS>,
        peers: PeerTable<'a, MAX_PEERS, MAX_EPS>,
    ) -> Result<Box<Self>, NodeError<Conn::Error, S::Error, U::Error>>
    where
        Conn: TcpConnector<Stream = S>,
        U: UdpTransport,
        Clk: Clock,
    {
        Self::finish_inner::<BoxedNode<Self>, Conn, U, Clk>(
            control, connector, udp, clock, crypto, rng, cfg, tunnel, peers,
        )
        .await
        .map(|node| node.0)
    }

    #[allow(clippy::too_many_arguments, clippy::result_large_err)]
    async fn connect_inner<N, Conn, U, Clk>(
        connector: &mut Conn,
        udp: &mut U,
        clock: &Clk,
        crypto: C,
        rng: &mut impl Random,
        cfg: &ClientConfig<'_>,
        tunnel: Tunnel<'a, C, REPLAY_WORDS>,
        peers: PeerTable<'a, MAX_PEERS, MAX_EPS>,
    ) -> Result<N, NodeError<Conn::Error, S::Error, U::Error>>
    where
        Conn: TcpConnector<Stream = S>,
        U: UdpTransport,
        Clk: Clock,
        N: NodeStorage<Target = Self>,
    {
        let control = match Self::connect_control::<Conn>(connector, &crypto, rng, cfg).await? {
            ControlConnect::Authorized(c) => c,
            ControlConnect::Pending(p) => {
                return Err(NodeError::NeedsInteractiveAuth(p.into_auth_url()));
            }
            ControlConnect::Rejected(m) => return Err(NodeError::RegistrationRejected(m)),
        };
        Self::finish_inner::<N, Conn, U, Clk>(
            control, connector, udp, clock, crypto, rng, cfg, tunnel, peers,
        )
        .await
    }

    /// Constructs the node out of line so its large temporary does not get
    /// stored in the `finish_inner` future's state (which would inflate the
    /// future and the caller's stack frame).
    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    fn build(
        wg: WgDevice<'a, C, MTU, BUF_SIZE, REPLAY_WORDS>,
        iface: Interface,
        peers: PeerTable<'a, MAX_PEERS, MAX_EPS>,
        router: MagicRouter<MAX_EPS>,
        control: ControlClient<S, C>,
        node_priv: NodePrivate,
        disco_priv: DiscoPrivate,
        capability_version: u16,
        hostname: heapless::String<64>,
        os: heapless::String<32>,
        os_version: heapless::String<64>,
        ipn_version: heapless::String<32>,
        peerapi_port: u16,
        peerapi_ipv6: bool,
        derp: Option<DerpClient<S>>,
        preferred_derp: u16,
        self_node: SelfNode,
        derp_map: DerpMap<MAX_REGIONS>,
        map_parser: MapStreamParser<MAX_PEERS, MAX_IPS, MAX_EPS, MAX_REGIONS>,
    ) -> Self {
        Self {
            wg,
            iface,
            peers,
            router,
            control,
            derp,
            derp_map,
            self_node,
            node_priv,
            disco_priv,
            map_parser,
            udp_rx_buf: [0u8; RX_BUF_SIZE],
            derp_rx_buf: [0u8; RX_BUF_SIZE],
            preferred_derp,
            capability_version,
            hostname,
            os,
            os_version,
            ipn_version,
            peerapi_port,
            peerapi_ipv6,
        }
    }

    /// Builds and stores the node out of line so the large `Self` return slot
    /// does not inflate the `finish_inner` poll frame while the DERP handshake
    /// is in progress.
    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    fn build_node<N>(
        wg: WgDevice<'a, C, MTU, BUF_SIZE, REPLAY_WORDS>,
        iface: Interface,
        peers: PeerTable<'a, MAX_PEERS, MAX_EPS>,
        router: MagicRouter<MAX_EPS>,
        control: ControlClient<S, C>,
        node_priv: NodePrivate,
        disco_priv: DiscoPrivate,
        capability_version: u16,
        hostname: heapless::String<64>,
        os: heapless::String<32>,
        os_version: heapless::String<64>,
        ipn_version: heapless::String<32>,
        peerapi_port: u16,
        peerapi_ipv6: bool,
        derp: Option<DerpClient<S>>,
        preferred_derp: u16,
        self_node: SelfNode,
        derp_map: DerpMap<MAX_REGIONS>,
        map_parser: MapStreamParser<MAX_PEERS, MAX_IPS, MAX_EPS, MAX_REGIONS>,
    ) -> N
    where
        N: NodeStorage<Target = Self>,
    {
        N::from_node(Self::build(
            wg,
            iface,
            peers,
            router,
            control,
            node_priv,
            disco_priv,
            capability_version,
            hostname,
            os,
            os_version,
            ipn_version,
            peerapi_port,
            peerapi_ipv6,
            derp,
            preferred_derp,
            self_node,
            derp_map,
            map_parser,
        ))
    }

    #[allow(clippy::too_many_arguments, clippy::result_large_err)]
    async fn finish_inner<N, Conn, U, Clk>(
        mut control: ControlClient<S, C>,
        connector: &mut Conn,
        udp: &mut U,
        clock: &Clk,
        mut crypto: C,
        rng: &mut impl Random,
        cfg: &ClientConfig<'_>,
        tunnel: Tunnel<'a, C, REPLAY_WORDS>,
        mut peers: PeerTable<'a, MAX_PEERS, MAX_EPS>,
    ) -> Result<N, NodeError<Conn::Error, S::Error, U::Error>>
    where
        Conn: TcpConnector<Stream = S>,
        U: UdpTransport,
        Clk: Clock,
        N: NodeStorage<Target = Self>,
    {
        let mut cfg_owned = (*cfg).clone();
        cfg_owned.peerapi_ipv6 = cfg!(feature = "proto-ipv6");
        let cfg = &cfg_owned;

        let url = ControlUrl::parse(cfg.control_url)
            .ok_or(NodeError::Control(ControlClientError::InvalidUrl))?;

        let local_node_pub = cfg.node_key.public(&mut crypto);
        let local_disco_pub = cfg.disco_key.public(&mut crypto);
        let mut router = MagicRouter::<MAX_EPS>::new(
            local_node_pub,
            local_disco_pub,
            cfg.allow_direct,
            cfg.allow_derp,
        );
        if cfg.allow_direct
            && let Some(local) = udp.local_addr()
        {
            router.add_self_endpoint(local);
        }

        let _stream_id = control
            .start_map_poll::<Conn::Error>(cfg, &mut crypto, &router.self_endpoints, 0)
            .await?;

        let mut wg = WgDevice::new(tunnel);
        let mut iface = Interface::new(
            IfaceConfig::new(HardwareAddress::Ip),
            &mut wg,
            to_smoltcp_instant(clock.now()),
        );

        let mut control_host: heapless::String<64> = heapless::String::new();
        let _ = control_host.push_str(url.host);
        let mut hostname = heapless::String::new();
        let _ = hostname.push_str(cfg.hostname);
        let mut os = heapless::String::new();
        let _ = os.push_str(cfg.os);
        let mut os_version = heapless::String::new();
        let _ = os_version.push_str(cfg.os_version);
        let mut ipn_version = heapless::String::new();
        let _ = ipn_version.push_str(cfg.ipn_version);

        let node_priv = cfg.node_key.clone();
        let disco_priv = cfg.disco_key.clone();
        let mut self_node = SelfNode::default();
        let mut derp_map = DerpMap::default();
        let mut map_parser = MapStreamParser::new();

        // Wait for the initial netmap containing our Tailscale IP + DERPMap + peers.
        loop {
            {
                let mut sink = NodeMapSink::new(
                    &mut peers,
                    &mut wg,
                    &mut iface,
                    &node_priv,
                    &disco_priv,
                    &mut self_node,
                    &mut derp_map,
                );
                control
                    .next_map_into::<Conn::Error, MAX_PEERS, MAX_IPS, MAX_EPS, MAX_REGIONS>(
                        &mut map_parser,
                        &mut sink,
                    )
                    .await?;
            }
            if self_node.id != 0 || !self_node.addresses.is_empty() {
                break;
            }
        }

        // Explicitly publish our direct endpoints. The initial streaming map
        // request includes them, but some control servers only apply endpoint
        // updates from a non-streaming map request.
        if cfg.allow_direct {
            let endpoints = router.self_endpoints.clone();
            let res =
                control.send_endpoint_update::<Conn::Error>(cfg, &mut crypto, &endpoints, 0).await;
            debug!("initial endpoint update: {:?}", res);
        }

        // Connect to home/first DERP region if enabled. This happens before the
        // node is boxed so the node allocation is not live alongside the TLS
        // handshake futures, which would exhaust the heap on constrained targets.
        let mut derp = None;
        let mut preferred_derp = 0u16;
        if cfg.allow_derp {
            // The DERP connect future embeds the TLS handshake future (~29 KiB on
            // constrained targets); box it so it does not inflate the connect
            // future when DERP is compiled in but unused.
            #[cfg(feature = "alloc")]
            let connected = Box::pin(Self::connect_derp(
                connector,
                &mut crypto,
                rng,
                cfg,
                &self_node,
                &derp_map,
                url.tls,
                &control_host,
                url.port,
                &node_priv,
                &router.self_endpoints,
                &mut control,
            ))
            .await;
            #[cfg(not(feature = "alloc"))]
            let connected = Self::connect_derp(
                connector,
                &mut crypto,
                rng,
                cfg,
                &self_node,
                &derp_map,
                url.tls,
                &control_host,
                url.port,
                &node_priv,
                &router.self_endpoints,
                &mut control,
            )
            .await;
            if let Some((client, region_id)) = connected {
                derp = Some(client);
                preferred_derp = region_id;
            }
        }

        let mut node = Self::build_node::<N>(
            wg,
            iface,
            peers,
            router,
            control,
            node_priv,
            disco_priv,
            cfg.capability_version,
            hostname,
            os,
            os_version,
            ipn_version,
            cfg.peerapi_port,
            cfg.peerapi_ipv6,
            derp,
            preferred_derp,
            self_node,
            derp_map,
            map_parser,
        );

        // Send an initial STUN probe if direct UDP is enabled and a STUN node exists.
        if cfg.allow_direct {
            node.send_stun_probe(udp, rng).await;
        }

        Ok(node)
    }

    #[allow(clippy::too_many_arguments)]
    async fn connect_derp<Conn>(
        connector: &mut Conn,
        crypto: &mut C,
        rng: &mut impl Random,
        cfg: &ClientConfig<'_>,
        self_node: &SelfNode,
        derp_map: &DerpMap<MAX_REGIONS>,
        control_tls: bool,
        control_host: &str,
        control_port: u16,
        node_priv: &NodePrivate,
        self_endpoints: &[SocketAddr],
        control: &mut ControlClient<S, C>,
    ) -> Option<(DerpClient<S>, u16)>
    where
        Conn: TcpConnector<Stream = S>,
    {
        let target =
            if self_node.home_derp != 0 { derp_map.find_region(self_node.home_derp) } else { None }
                .or_else(|| derp_map.first_derp_region())
                .cloned();

        let region = target?;
        let host = region.node.host_name.as_str();
        let port = region.node.effective_derp_port();
        let tls = cfg.derp_tls_override.unwrap_or_else(|| {
            if !control_tls && host == control_host && port == control_port {
                false
            } else {
                port != 80
            }
        });

        let client = DerpClient::connect(
            connector,
            crypto,
            rng,
            region.region_id,
            host,
            port,
            tls,
            node_priv,
        )
        .await
        .ok()?;

        let _ = control
            .send_endpoint_update::<Conn::Error>(cfg, crypto, self_endpoints, region.region_id)
            .await;

        Some((client, region.region_id))
    }

    async fn send_stun_probe<U: UdpTransport>(&mut self, udp: &mut U, rng: &mut impl Random) {
        let Some(region) = self.derp_map.first_derp_region() else {
            return;
        };
        let Some(stun_port) = region.node.effective_stun_port() else {
            return;
        };
        let ip = region.node.ipv4.or_else(|| region.node.host_name.as_str().parse().ok());
        let Some(ip) = ip else {
            return;
        };
        let req = self.router.build_stun_probe(rng);
        let _ = udp.send_to(&req, SocketAddr::new(IpAddr::V4(ip), stun_port)).await;
    }

    pub fn apply_map_update(
        &mut self,
        update: &MapUpdate<MAX_PEERS, MAX_IPS, MAX_EPS, MAX_REGIONS>,
    ) {
        debug!(
            "map update: self={:?} full_peers={} peers={} changed={} removed={} patches={}",
            update.self_node,
            update.has_full_peers,
            update.peers.len(),
            update.peers_changed.len(),
            update.peers_removed.len(),
            update.peers_changed_patch.len(),
        );
        for p in update.peers.iter().chain(update.peers_changed.iter()) {
            debug!(
                "map peer id={} allowed_ips={:?} endpoints={:?} disco_key={}",
                p.id,
                p.allowed_ips,
                p.endpoints,
                p.disco_key.is_some()
            );
        }
        if let Some(ref sn) = update.self_node {
            self.self_node = sn.clone();
            self.apply_self_addresses();
        }
        if let Some(ref dm) = update.derp_map {
            self.derp_map = dm.clone();
        }
        self.peers.apply_update(self.wg.tunnel_mut(), &self.node_priv, &self.disco_priv, update);
    }

    fn apply_self_addresses(&mut self) {
        apply_self_addresses(&mut self.iface, &self.self_node);
    }

    /// Pumps the inner smoltcp stack, WireGuard timers, and awaits the next control/DERP/UDP/timer event.
    pub async fn step<U, Clk>(
        &mut self,
        sockets: &mut SocketSet<'_>,
        udp: &mut U,
        clock: &Clk,
        rng: &mut impl Random,
        max_wait: Duration,
    ) where
        U: UdpTransport,
        Clk: Clock,
    {
        self.pump_inner_and_timers(sockets, udp, clock, rng).await;

        let now = clock.now();
        let mut wait = max_wait;
        if let Some(dl) = self.wg.next_deadline() {
            let rem = dl.saturating_duration_since(now);
            if rem < wait {
                wait = rem;
            }
        }
        if let Some(smol_delay) = self.iface.poll_delay(to_smoltcp_instant(now), sockets) {
            let d = Duration::from_millis(smol_delay.total_millis());
            if d < wait {
                wait = d;
            }
        }

        // Wait for the earliest of: UDP RX, DERP RX, Control MapUpdate, or timer tick.
        if self.derp.is_some() {
            let Self {
                udp_rx_buf,
                derp,
                derp_rx_buf,
                control,
                map_parser,
                peers,
                wg,
                iface,
                node_priv,
                disco_priv,
                self_node,
                derp_map,
                ..
            } = self;
            let udp_fut = udp.recv_from(udp_rx_buf);
            let derp_fut = derp.as_mut().unwrap().recv_event::<()>(derp_rx_buf);
            let mut sink =
                NodeMapSink::new(peers, wg, iface, node_priv, disco_priv, self_node, derp_map);
            let ctrl_or_timer = select(
                control.next_map_into::<(), MAX_PEERS, MAX_IPS, MAX_EPS, MAX_REGIONS>(
                    map_parser, &mut sink,
                ),
                clock.sleep(wait),
            );
            match select3(udp_fut, derp_fut, ctrl_or_timer).await {
                Either3::First(Ok((n, src))) => {
                    self.handle_udp_packet(n, src, sockets, udp, clock, rng).await;
                }
                Either3::First(Err(e)) => {
                    debug!("outer UDP recv error: {:?}", e);
                }
                Either3::Second(Ok(ev)) => {
                    self.handle_derp_event(ev, sockets, udp, clock, rng).await;
                }
                Either3::Second(Err(e)) => {
                    debug!("DERP recv error: {:?}", e);
                    self.derp = None;
                }
                Either3::Third(Either::First(Ok(()))) => {}
                Either3::Third(Either::First(Err(e))) => {
                    warn!("control map update error: {:?}", e);
                    clock.sleep(Duration::from_secs(1)).await;
                }
                Either3::Third(Either::Second(())) => {}
            }
        } else {
            let Self {
                udp_rx_buf,
                control,
                map_parser,
                peers,
                wg,
                iface,
                node_priv,
                disco_priv,
                self_node,
                derp_map,
                ..
            } = self;
            let udp_fut = udp.recv_from(udp_rx_buf);
            let mut sink =
                NodeMapSink::new(peers, wg, iface, node_priv, disco_priv, self_node, derp_map);
            let ctrl_fut = control.next_map_into::<(), MAX_PEERS, MAX_IPS, MAX_EPS, MAX_REGIONS>(
                map_parser, &mut sink,
            );
            let timer_fut = clock.sleep(wait);
            match select3(udp_fut, ctrl_fut, timer_fut).await {
                Either3::First(Ok((n, src))) => {
                    self.handle_udp_packet(n, src, sockets, udp, clock, rng).await;
                }
                Either3::First(Err(e)) => {
                    debug!("outer UDP recv error: {:?}", e);
                }
                Either3::Second(Ok(())) => {}
                Either3::Second(Err(e)) => {
                    warn!("control map update error: {:?}", e);
                    clock.sleep(Duration::from_secs(1)).await;
                }
                Either3::Third(()) => {}
            }
        }

        self.pump_inner_and_timers(sockets, udp, clock, rng).await;
    }

    fn poll_iface(&mut self, sockets: &mut SocketSet<'_>, now: wg_proto::Instant) {
        let Self { iface, wg, .. } = self;
        let mut dev = TsmpDevice::new(wg);
        iface.poll(to_smoltcp_instant(now), &mut dev, sockets);
    }

    async fn pump_inner_and_timers<U: UdpTransport, Clk: Clock>(
        &mut self,
        sockets: &mut SocketSet<'_>,
        udp: &mut U,
        clock: &Clk,
        rng: &mut impl Random,
    ) {
        let now = clock.now();
        for _ in 0..8 {
            self.poll_iface(sockets, now);
            let mut progressed = false;

            if let Some((peer_idx, pkt)) = self.wg.take_tx() {
                debug!("WG TX peer={} len={}", peer_idx, pkt.len());
                let mut copy = [0u8; 2048];
                let len = pkt.len().min(copy.len());
                copy[..len].copy_from_slice(&pkt[..len]);
                self.send_to_peer(peer_idx, &copy[..len], udp, now, rng).await;
                progressed = true;
            }

            if let Some(peer_idx) = self.wg.take_handshake_needed() {
                debug!("WG handshake needed for peer={}", peer_idx);
                let mut init_buf = [0u8; HANDSHAKE_INIT_SIZE];
                match self.wg.tunnel_mut().initiate_handshake(
                    peer_idx,
                    now,
                    clock.tai64n(),
                    rng,
                    &mut init_buf,
                ) {
                    Ok(len) => {
                        debug!("WG handshake init peer={} len={}", peer_idx, len);
                        self.send_to_peer(peer_idx, &init_buf[..len], udp, now, rng).await;
                    }
                    Err(e) => debug!("WG handshake init peer={} failed: {:?}", peer_idx, e),
                }
                progressed = true;
            }

            if !progressed {
                break;
            }
        }

        let mut timer_buf = [0u8; HANDSHAKE_INIT_SIZE];
        match self.wg.poll_timers(now, clock.tai64n(), rng, &mut timer_buf) {
            Ok(Some((peer_idx, len))) => {
                debug!("WG timer packet peer={} len={}", peer_idx, len);
                self.send_to_peer(peer_idx, &timer_buf[..len], udp, now, rng).await;
            }
            Ok(None) => {}
            Err(e) => debug!("WG poll_timers failed: {:?}", e),
        }
    }

    async fn send_to_peer<U: UdpTransport>(
        &mut self,
        peer_idx: usize,
        pkt: &[u8],
        udp: &mut U,
        now: wg_proto::Instant,
        rng: &mut impl Random,
    ) {
        match self.router.select_path(&self.peers, peer_idx, now) {
            Some(SendPath::Udp(ep)) => {
                let res = udp.send_to(pkt, ep).await;
                debug!("WG TX peer={} len={} via UDP {} -> {:?}", peer_idx, pkt.len(), ep, res);
                if res.is_err() {
                    self.remove_peer_endpoint(peer_idx, ep);
                }
            }
            Some(SendPath::Derp(dst_key)) => {
                debug!("WG TX peer={} len={} via DERP", peer_idx, pkt.len());
                if let Some(derp) = self.derp.as_mut() {
                    let _ = derp.send_packet::<()>(&dst_key, pkt).await;
                }
            }
            None => debug!("WG TX peer={} len={} has no path", peer_idx, pkt.len()),
        }

        // Probe all advertised endpoints with DISCO whenever direct is allowed and
        // we do not yet have an active direct path. This must also run when DERP is
        // disabled, otherwise we only ever try `peer.endpoints.first()`.
        if self.router.should_probe_direct(&self.peers, peer_idx, now) {
            let mut cmm_buf = [0u8; 256];
            let mut ping_buf = [0u8; 160];
            if let Some((key, cmm_len, targets, ping_len)) = self.router.build_direct_probe(
                &mut self.peers,
                peer_idx,
                now,
                rng,
                &mut cmm_buf,
                &mut ping_buf,
            ) {
                debug!(
                    "DISCO probe peer={} targets={:?} cmm_len={} ping_len={}",
                    peer_idx, targets, cmm_len, ping_len
                );
                if cmm_len > 0
                    && let Some(derp) = self.derp.as_mut()
                {
                    let _ = derp.send_packet::<()>(&key, &cmm_buf[..cmm_len]).await;
                }
                if ping_len > 0 {
                    for ep in targets {
                        let ep = ep.to_socket_addr();
                        let res = udp.send_to(&ping_buf[..ping_len], ep).await;
                        debug!("DISCO ping peer={} to {} -> {:?}", peer_idx, ep, res);
                        if res.is_err() {
                            self.remove_peer_endpoint(peer_idx, ep);
                        }
                    }
                }
            }
        }
    }

    fn remove_peer_endpoint(&mut self, peer_idx: usize, ep: SocketAddr) {
        let Some(peer) = self.peers.get_mut(peer_idx) else {
            return;
        };
        let ep = Endpoint::from(ep);
        let mut i = 0;
        while i < peer.endpoints.len() {
            if peer.endpoints[i] == ep {
                peer.endpoints.remove(i);
                debug!("removed unreachable endpoint {:?} from peer={}", ep, peer_idx);
            } else {
                i += 1;
            }
        }
    }

    async fn handle_udp_packet<U: UdpTransport, Clk: Clock>(
        &mut self,
        len: usize,
        src: SocketAddr,
        sockets: &mut SocketSet<'_>,
        udp: &mut U,
        clock: &Clk,
        rng: &mut impl Random,
    ) {
        let now = clock.now();
        let pkt = &self.udp_rx_buf[..len];
        let kind = if stun::is_stun_packet(pkt) {
            "stun"
        } else if disco::looks_like_disco(pkt) {
            "disco"
        } else {
            wg_packet_kind(pkt)
        };
        debug!("outer UDP RX {} bytes from {} ({})", len, src, kind);

        if stun::is_stun_packet(pkt) {
            let handled = self.router.handle_stun(pkt).is_some();
            debug!("STUN from {} handled={}", src, handled);
            if handled {
                self.push_endpoint_update().await;
            }
            return;
        }

        if disco::looks_like_disco(pkt) {
            let mut reply = [0u8; 160];
            let rlen =
                self.router.handle_udp_disco(&mut self.peers, pkt, src, now, rng, &mut reply);
            debug!("DISCO from {} reply_len={:?}", src, rlen);
            if let Some(rlen) = rlen {
                let res = udp.send_to(&reply[..rlen], src).await;
                debug!("DISCO reply to {} len={} -> {:?}", src, rlen, res);
            }
            return;
        }

        let mut addr_buf = [0u8; 18];
        let src_bytes = encode_src_addr(src, &mut addr_buf);
        let mut reply_buf = [0u8; HANDSHAKE_RESP_SIZE];
        let res = self.wg.ingest_udp(pkt, src_bytes, now, rng, &mut reply_buf);
        match res {
            Ok(ing) => {
                debug!("WG ingest from {} -> {:?}", src, ing);
                match ing {
                    IngestResult::SendReply { peer_idx, len: rlen } => {
                        if let Some(idx) = peer_idx
                            && self.router.allow_direct
                            && let Some(p) = self.peers.get_mut(idx)
                        {
                            p.note_direct(src, now);
                        }
                        let res = udp.send_to(&reply_buf[..rlen], src).await;
                        debug!("WG reply to {} len={} -> {:?}", src, rlen, res);
                    }
                    IngestResult::PacketReady { peer_idx } => {
                        if self.router.allow_direct
                            && let Some(p) = self.peers.get_mut(peer_idx)
                        {
                            p.note_direct(src, now);
                        }
                        self.poll_iface(sockets, now);
                    }
                    IngestResult::Keepalive { peer_idx } => {
                        if self.router.allow_direct
                            && let Some(p) = self.peers.get_mut(peer_idx)
                        {
                            p.note_direct(src, now);
                        }
                    }
                    IngestResult::Done => {}
                }
            }
            Err(e) => debug!("WG ingest from {} failed: {:?}", src, e),
        }
    }

    async fn handle_derp_event<U: UdpTransport, Clk: Clock>(
        &mut self,
        event: DerpEvent,
        sockets: &mut SocketSet<'_>,
        udp: &mut U,
        clock: &Clk,
        rng: &mut impl Random,
    ) {
        let DerpEvent::Packet { src, len } = event else {
            return;
        };
        let now = clock.now();
        let pkt = &self.derp_rx_buf[..len];
        debug!("DERP RX {} bytes", len);

        if disco::looks_like_disco(pkt) {
            let mut reply_buf = [0u8; 160];
            match self.router.handle_derp_disco(&mut self.peers, &src, pkt, rng, &mut reply_buf) {
                Some(DerpDiscoReply::Pong(len)) => {
                    if let Some(derp) = self.derp.as_mut() {
                        let _ = derp.send_packet::<()>(&src, &reply_buf[..len]).await;
                    }
                }
                Some(DerpDiscoReply::Ping(targets, len)) => {
                    for ep in targets {
                        let _ = udp.send_to(&reply_buf[..len], ep.to_socket_addr()).await;
                    }
                }
                None => {}
            }
            return;
        }

        let mut reply_buf = [0u8; HANDSHAKE_RESP_SIZE];
        let res = self.wg.ingest_udp(pkt, src.as_bytes(), now, rng, &mut reply_buf);
        match res {
            Ok(ing) => {
                debug!("DERP WG ingest -> {:?}", ing);
                match ing {
                    IngestResult::SendReply { peer_idx, len: rlen } => {
                        if let Some(idx) = peer_idx {
                            self.send_to_peer(idx, &reply_buf[..rlen], udp, now, rng).await;
                        } else if let Some(derp) = self.derp.as_mut() {
                            let _ = derp.send_packet::<()>(&src, &reply_buf[..rlen]).await;
                        }
                    }
                    IngestResult::PacketReady { .. } => {
                        self.poll_iface(sockets, now);
                    }
                    IngestResult::Keepalive { .. } | IngestResult::Done => {}
                }
            }
            Err(e) => debug!("DERP WG ingest failed: {:?}", e),
        }
    }

    async fn push_endpoint_update(&mut self) {
        let mut req_buf = [0u8; 1024];
        let Ok(req_len) = tailbone_proto::control::encode_map_request(
            &tailbone_proto::control::MapParams {
                version: self.capability_version,
                node_key: self.router.local_node_pub,
                disco_key: self.router.local_disco_pub,
                endpoints: &self.router.self_endpoints,
                stream: false,
                omit_peers: true,
                read_only: false,
                hostname: &self.hostname,
                os: &self.os,
                os_version: &self.os_version,
                ipn_version: &self.ipn_version,
                preferred_derp: self.preferred_derp,
                peerapi_port: self.peerapi_port,
                peerapi_ipv6: self.peerapi_ipv6,
            },
            &mut req_buf,
        ) else {
            return;
        };
        let _ = self.control.send_endpoint_update_raw::<()>(&req_buf[..req_len]).await;
    }

    pub fn peer_has_direct_path(&self, peer_key: &NodePublic, now: wg_proto::Instant) -> bool {
        self.peers
            .find_by_node_key(peer_key)
            .and_then(|idx| self.peers.get(idx))
            .is_some_and(|p| p.active_direct(now).is_some())
    }
}
