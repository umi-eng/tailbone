use core::net::SocketAddr;
use heapless::Vec;
use tailbone_proto::DiscoPublic;
use tailbone_proto::Endpoint;
use tailbone_proto::NodePublic;
use tailbone_proto::PeerTable;
use tailbone_proto::disco;
use tailbone_proto::stun;
use wg_proto::Instant;
use wg_proto::Random;

const DISCO_PROBE_COOLDOWN_MS: u64 = 2_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendPath {
    Udp(SocketAddr),
    Derp(NodePublic),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutboundControl<const MAX_PROBES: usize = 8> {
    None,
    SendUdp {
        addr: SocketAddr,
        len: usize,
    },
    ProbePeers {
        cmm_derp_dst: Option<NodePublic>,
        cmm_len: usize,
        ping_targets: Vec<SocketAddr, MAX_PROBES>,
        ping_len: usize,
    },
}

pub struct MagicRouter<const MAX_EPS: usize = 8> {
    pub local_node_pub: NodePublic,
    pub local_disco_pub: DiscoPublic,
    pub allow_direct: bool,
    pub allow_derp: bool,
    pub self_endpoints: Vec<SocketAddr, MAX_EPS>,
    pub stun_txid: Option<stun::TxId>,
}

impl<const MAX_EPS: usize> MagicRouter<MAX_EPS> {
    pub fn new(
        local_node_pub: NodePublic,
        local_disco_pub: DiscoPublic,
        allow_direct: bool,
        allow_derp: bool,
    ) -> Self {
        Self {
            local_node_pub,
            local_disco_pub,
            allow_direct,
            allow_derp,
            self_endpoints: Vec::new(),
            stun_txid: None,
        }
    }

    pub fn add_self_endpoint(&mut self, addr: SocketAddr) -> bool {
        if addr.ip().is_unspecified() || addr.port() == 0 {
            return false;
        }
        if self.self_endpoints.contains(&addr) {
            return false;
        }
        self.self_endpoints.push(addr).is_ok()
    }

    pub fn build_stun_probe(&mut self, rng: &mut impl Random) -> [u8; stun::BINDING_REQUEST_LEN] {
        let mut txid = [0u8; 12];
        rng.fill_bytes(&mut txid);
        self.stun_txid = Some(txid);
        stun::build_binding_request(txid)
    }

    /// Handles an incoming STUN response. Returns `Some(addr)` if a new self endpoint was learned.
    pub fn handle_stun(&mut self, pkt: &[u8]) -> Option<SocketAddr> {
        let (txid, addr) = stun::parse_binding_response(pkt)?;
        if self.stun_txid != Some(txid) {
            return None;
        }
        self.stun_txid = None;
        if !is_routable(addr.ip()) {
            return None;
        }
        if self.add_self_endpoint(addr) { Some(addr) } else { None }
    }

    /// Selects the current best transport path for sending a WireGuard packet to `peer_idx`.
    pub fn select_path<'a, const MAX_PEERS: usize>(
        &self,
        peers: &PeerTable<'a, MAX_PEERS, MAX_EPS>,
        peer_idx: usize,
        now: Instant,
    ) -> Option<SendPath> {
        let peer = peers.get(peer_idx)?;
        if self.allow_direct
            && let Some(ep) = peer.active_direct(now)
        {
            return Some(SendPath::Udp(ep));
        }
        if self.allow_derp {
            return Some(SendPath::Derp(peer.key));
        }
        if self.allow_direct
            && let Some(&ep) = peer.endpoints.first()
        {
            return Some(SendPath::Udp(ep.to_socket_addr()));
        }
        None
    }

    /// Returns true if we should initiate a DISCO hole-punch probe for `peer_idx`.
    pub fn should_probe_direct<'a, const MAX_PEERS: usize>(
        &self,
        peers: &PeerTable<'a, MAX_PEERS, MAX_EPS>,
        peer_idx: usize,
        now: Instant,
    ) -> bool {
        if !self.allow_direct {
            return false;
        }
        let Some(peer) = peers.get(peer_idx) else {
            return false;
        };
        if peer.active_direct(now).is_some() || peer.disco_shared.is_none() {
            return false;
        }
        match peer.last_disco_probe {
            None => true,
            Some(last) => {
                now.saturating_duration_since(last).as_millis() >= DISCO_PROBE_COOLDOWN_MS
            }
        }
    }

    /// Builds a DISCO `CallMeMaybe` (for DERP) and a `Ping` (for direct UDP candidates).
    pub fn build_direct_probe<'a, const MAX_PEERS: usize>(
        &self,
        peers: &mut PeerTable<'a, MAX_PEERS, MAX_EPS>,
        peer_idx: usize,
        now: Instant,
        rng: &mut impl Random,
        cmm_out: &mut [u8],
        ping_out: &mut [u8],
    ) -> Option<(NodePublic, usize, Vec<Endpoint, MAX_EPS>, usize)> {
        let peer = peers.get_mut(peer_idx)?;
        let shared = peer.disco_shared.as_ref()?;
        peer.last_disco_probe = Some(now);

        let mut cmm_len = 0usize;
        if !self.self_endpoints.is_empty() {
            let msg: disco::Message<MAX_EPS> =
                disco::Message::CallMeMaybe { endpoints: self.self_endpoints.clone() };
            cmm_len = disco::seal(shared, &self.local_disco_pub, &msg, rng, cmm_out).unwrap_or(0);
        }

        let mut txid = [0u8; 12];
        rng.fill_bytes(&mut txid);
        let ping: disco::Message<MAX_EPS> =
            disco::Message::Ping { txid, node_key: Some(self.local_node_pub) };
        let ping_len =
            disco::seal(shared, &self.local_disco_pub, &ping, rng, ping_out).unwrap_or(0);

        Some((peer.key, cmm_len, peer.endpoints.clone(), ping_len))
    }

    /// Handles an incoming DISCO packet arriving over UDP from `src`.
    /// If a `Pong` reply should be sent back to `src`, writes it into `reply_out` and returns `Some(len)`.
    pub fn handle_udp_disco<'a, const MAX_PEERS: usize>(
        &self,
        peers: &mut PeerTable<'a, MAX_PEERS, MAX_EPS>,
        pkt: &[u8],
        src: SocketAddr,
        now: Instant,
        rng: &mut impl Random,
        reply_out: &mut [u8],
    ) -> Option<usize> {
        let sender = disco::sender_key(pkt)?;
        let slot = peers.find_by_disco_key(&sender)?;
        let peer = peers.get_mut(slot)?;
        let shared = peer.disco_shared.as_ref()?;
        let (_, msg) = disco::open::<MAX_EPS>(shared, pkt)?;
        match msg {
            disco::Message::Ping { txid, .. } => {
                let pong: disco::Message<MAX_EPS> = disco::Message::Pong { txid, src };
                let reply = disco::seal(shared, &self.local_disco_pub, &pong, rng, reply_out);
                if self.allow_direct {
                    peer.note_direct(src, now);
                }
                reply
            }
            disco::Message::Pong { .. } => {
                if self.allow_direct {
                    peer.note_direct(src, now);
                }
                None
            }
            disco::Message::CallMeMaybe { endpoints } => {
                for ep in endpoints {
                    let ep = Endpoint::from(ep);
                    if !is_valid_endpoint(ep) {
                        continue;
                    }
                    if !peer.endpoints.contains(&ep) {
                        let _ = peer.endpoints.push(ep);
                    }
                }
                None
            }
        }
    }

    /// Handles an incoming DISCO packet arriving via DERP from `src_node`.
    /// On `CallMeMaybe`, returns candidate UDP endpoints and a sealed `Ping` in `ping_out`.
    pub fn handle_derp_disco<'a, const MAX_PEERS: usize>(
        &self,
        peers: &mut PeerTable<'a, MAX_PEERS, MAX_EPS>,
        src_node: &NodePublic,
        pkt: &[u8],
        rng: &mut impl Random,
        ping_out: &mut [u8],
    ) -> Option<(Vec<Endpoint, MAX_EPS>, usize)> {
        if !self.allow_direct {
            return None;
        }
        let sender = disco::sender_key(pkt)?;
        let slot = peers.find_by_disco_key(&sender).or_else(|| peers.find_by_node_key(src_node))?;
        let peer = peers.get_mut(slot)?;
        let shared = peer.disco_shared.as_ref()?;
        let (_, msg) = disco::open::<MAX_EPS>(shared, pkt)?;
        match msg {
            disco::Message::CallMeMaybe { endpoints } => {
                let mut targets = Vec::new();
                for ep in endpoints {
                    let ep = Endpoint::from(ep);
                    if !is_valid_endpoint(ep) {
                        continue;
                    }
                    if !peer.endpoints.contains(&ep) {
                        let _ = peer.endpoints.push(ep);
                    }
                    let _ = targets.push(ep);
                }
                if targets.is_empty() {
                    return None;
                }
                let mut txid = [0u8; 12];
                rng.fill_bytes(&mut txid);
                let ping: disco::Message<MAX_EPS> =
                    disco::Message::Ping { txid, node_key: Some(self.local_node_pub) };
                let ping_len = disco::seal(shared, &self.local_disco_pub, &ping, rng, ping_out)?;
                Some((targets, ping_len))
            }
            _ => None,
        }
    }
}

fn is_valid_endpoint(ep: Endpoint) -> bool {
    let addr = ep.to_socket_addr();
    addr.port() != 0 && is_routable(addr.ip())
}

fn is_routable(ip: core::net::IpAddr) -> bool {
    match ip {
        core::net::IpAddr::V4(v4) => {
            !(v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast())
        }
        core::net::IpAddr::V6(v6) => {
            !(v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_unicast_link_local()
                || v6.is_multicast())
        }
    }
}

pub fn encode_src_addr(addr: SocketAddr, buf: &mut [u8; 18]) -> &[u8] {
    match addr {
        SocketAddr::V4(v4) => {
            buf[..4].copy_from_slice(&v4.ip().octets());
            buf[4..6].copy_from_slice(&v4.port().to_be_bytes());
            &buf[..6]
        }
        SocketAddr::V6(v6) => {
            buf[..16].copy_from_slice(&v6.ip().octets());
            buf[16..18].copy_from_slice(&v6.port().to_be_bytes());
            &buf[..18]
        }
    }
}
