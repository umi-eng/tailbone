use crate::endpoint::Endpoint;
use crate::key::DiscoPrivate;
use crate::key::DiscoPublic;
use crate::key::NodePrivate;
use crate::key::NodePublic;
use crate::nacl::SharedKey;
use core::net::IpAddr;
use core::net::Ipv4Addr;
use core::net::SocketAddr;
use heapless::String;
use heapless::Vec;
use managed::ManagedSlice;
use wg_proto::AllowedIp;
use wg_proto::Crypto;
use wg_proto::CryptoError;
use wg_proto::Duration;
use wg_proto::Instant;
use wg_proto::Peer;
use wg_proto::PeerConfig;
use wg_proto::PublicKey;
use wg_proto::Tunnel;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SelfNode<const MAX_ADDRS: usize = 4> {
    pub id: u64,
    pub addresses: Vec<AllowedIp, MAX_ADDRS>,
    pub home_derp: u16,
}

impl<const MAX_ADDRS: usize> SelfNode<MAX_ADDRS> {
    pub fn ipv4(&self) -> Option<Ipv4Addr> {
        self.addresses.iter().find_map(|a| match a.addr() {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerInfo<const MAX_IPS: usize = 8, const MAX_EPS: usize = 8> {
    pub id: u64,
    pub key: NodePublic,
    pub disco_key: Option<DiscoPublic>,
    pub allowed_ips: Vec<AllowedIp, MAX_IPS>,
    pub endpoints: Vec<Endpoint, MAX_EPS>,
    pub home_derp: u16,
}

impl<const MAX_IPS: usize, const MAX_EPS: usize> Default for PeerInfo<MAX_IPS, MAX_EPS> {
    fn default() -> Self {
        Self {
            id: 0,
            key: NodePublic::default(),
            disco_key: None,
            allowed_ips: Vec::new(),
            endpoints: Vec::new(),
            home_derp: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PeerPatch<const MAX_EPS: usize = 8> {
    pub node_id: u64,
    pub derp_region: Option<u16>,
    pub endpoints: Option<Vec<Endpoint, MAX_EPS>>,
    pub disco_key: Option<DiscoPublic>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DerpNode {
    pub host_name: String<64>,
    pub ipv4: Option<Ipv4Addr>,
    pub derp_port: u16,
    pub stun_port: i32,
    pub stun_only: bool,
    pub insecure_for_tests: bool,
    pub can_port_80: bool,
}

impl DerpNode {
    pub fn effective_derp_port(&self) -> u16 {
        if self.derp_port == 0 { 443 } else { self.derp_port }
    }

    pub fn effective_stun_port(&self) -> Option<u16> {
        if self.stun_port < 0 {
            None
        } else if self.stun_port == 0 {
            Some(3478)
        } else {
            Some(self.stun_port as u16)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DerpRegion {
    pub region_id: u16,
    pub node: DerpNode,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DerpMap<const MAX_REGIONS: usize = 16> {
    pub regions: Vec<DerpRegion, MAX_REGIONS>,
}

impl<const MAX_REGIONS: usize> DerpMap<MAX_REGIONS> {
    pub fn find_region(&self, region_id: u16) -> Option<&DerpRegion> {
        self.regions.iter().find(|r| r.region_id == region_id)
    }

    pub fn first_derp_region(&self) -> Option<&DerpRegion> {
        self.regions.iter().find(|r| !r.node.stun_only && !r.node.host_name.is_empty())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapUpdate<
    const MAX_PEERS: usize = 16,
    const MAX_IPS: usize = 8,
    const MAX_EPS: usize = 8,
    const MAX_REGIONS: usize = 16,
> {
    pub keep_alive: bool,
    pub self_node: Option<SelfNode>,
    pub has_full_peers: bool,
    pub peers: Vec<PeerInfo<MAX_IPS, MAX_EPS>, MAX_PEERS>,
    pub peers_changed: Vec<PeerInfo<MAX_IPS, MAX_EPS>, MAX_PEERS>,
    pub peers_removed: Vec<u64, MAX_PEERS>,
    pub peers_changed_patch: Vec<PeerPatch<MAX_EPS>, MAX_PEERS>,
    pub derp_map: Option<DerpMap<MAX_REGIONS>>,
}

impl<const MAX_PEERS: usize, const MAX_IPS: usize, const MAX_EPS: usize, const MAX_REGIONS: usize>
    Default for MapUpdate<MAX_PEERS, MAX_IPS, MAX_EPS, MAX_REGIONS>
{
    fn default() -> Self {
        Self {
            keep_alive: false,
            self_node: None,
            has_full_peers: false,
            peers: Vec::new(),
            peers_changed: Vec::new(),
            peers_removed: Vec::new(),
            peers_changed_patch: Vec::new(),
            derp_map: None,
        }
    }
}

#[derive(Clone)]
pub struct PeerEntry<const MAX_EPS: usize = 8> {
    pub id: u64,
    pub key: NodePublic,
    pub disco_key: Option<DiscoPublic>,
    pub disco_shared: Option<SharedKey>,
    pub home_derp: u16,
    pub endpoints: Vec<Endpoint, MAX_EPS>,
    pub best_direct: Option<Endpoint>,
    pub direct_last_seen: Option<Instant>,
    pub last_disco_probe: Option<Instant>,
}

const DIRECT_STALE_MS: u64 = 15_000;

impl<const MAX_EPS: usize> PeerEntry<MAX_EPS> {
    pub fn active_direct(&self, now: Instant) -> Option<SocketAddr> {
        let ep = self.best_direct?;
        let seen = self.direct_last_seen?;
        if now.saturating_duration_since(seen).as_millis() <= DIRECT_STALE_MS {
            Some(ep.to_socket_addr())
        } else {
            None
        }
    }

    pub fn note_direct(&mut self, addr: SocketAddr, now: Instant) {
        let ep = Endpoint::from(addr);
        self.best_direct = Some(ep);
        self.direct_last_seen = Some(now);
        if !self.endpoints.contains(&ep) {
            let _ = self.endpoints.push(ep);
        }
    }
}

/// Manages Tailscale peer metadata and keeps `wg_proto::Tunnel` peer slots in sync
/// without tearing down active WireGuard sessions for unchanged peers.
pub struct PeerTable<'a, const MAX_PEERS: usize = 16, const MAX_EPS: usize = 8> {
    entries: [Option<PeerEntry<MAX_EPS>>; MAX_PEERS],
    parked_allowed: [Option<ManagedSlice<'a, AllowedIp>>; MAX_PEERS],
    slot_generation: [u32; MAX_PEERS],
    generation: u32,
    full_peers_pending: bool,
    persistent_keepalive: Option<Duration>,
}

impl<'a, const MAX_PEERS: usize, const MAX_EPS: usize> PeerTable<'a, MAX_PEERS, MAX_EPS> {
    /// Initializes inactive `wg_proto::Peer` slots for a `no_std` fixed-capacity `Tunnel`.
    pub fn init_borrowed<C: Crypto, const MAX_IPS: usize, const REPLAY_WORDS: usize>(
        crypto: &mut C,
        node_priv: &NodePrivate,
        allowed_pool: &'a mut [[AllowedIp; MAX_IPS]; MAX_PEERS],
        persistent_keepalive: Option<Duration>,
    ) -> Result<(Self, [Peer<'a, REPLAY_WORDS>; MAX_PEERS]), CryptoError> {
        let local_pub = node_priv.public(crypto).0;
        let _ = crypto.dh(node_priv.as_bytes(), local_pub.as_bytes())?;
        let peers = core::array::from_fn(|_| {
            make_inactive_peer(crypto, node_priv, local_pub).expect("validated local key")
        });
        let mut parked: [Option<ManagedSlice<'a, AllowedIp>>; MAX_PEERS] =
            core::array::from_fn(|_| None);
        for (slot, buf) in parked.iter_mut().zip(allowed_pool.iter_mut()) {
            *slot = Some(ManagedSlice::Borrowed(buf.as_mut_slice()));
        }
        Ok((
            Self {
                entries: core::array::from_fn(|_| None),
                parked_allowed: parked,
                slot_generation: [0; MAX_PEERS],
                generation: 1,
                full_peers_pending: false,
                persistent_keepalive,
            },
            peers,
        ))
    }

    #[cfg(feature = "alloc")]
    pub fn init_owned<C: Crypto, const REPLAY_WORDS: usize>(
        crypto: &mut C,
        node_priv: &NodePrivate,
        persistent_keepalive: Option<Duration>,
    ) -> Result<(Self, alloc::vec::Vec<Peer<'a, REPLAY_WORDS>>), CryptoError> {
        let local_pub = node_priv.public(crypto).0;
        let mut peers = alloc::vec::Vec::with_capacity(MAX_PEERS);
        for _ in 0..MAX_PEERS {
            peers.push(make_inactive_peer(crypto, node_priv, local_pub)?);
        }
        let parked = core::array::from_fn(|_| Some(ManagedSlice::Owned(alloc::vec::Vec::new())));
        Ok((
            Self {
                entries: core::array::from_fn(|_| None),
                parked_allowed: parked,
                slot_generation: [0; MAX_PEERS],
                generation: 1,
                full_peers_pending: false,
                persistent_keepalive,
            },
            peers,
        ))
    }

    pub fn get(&self, peer_idx: usize) -> Option<&PeerEntry<MAX_EPS>> {
        self.entries.get(peer_idx)?.as_ref()
    }

    pub fn get_mut(&mut self, peer_idx: usize) -> Option<&mut PeerEntry<MAX_EPS>> {
        self.entries.get_mut(peer_idx)?.as_mut()
    }

    pub fn iter(&self) -> impl Iterator<Item = (usize, &PeerEntry<MAX_EPS>)> {
        self.entries.iter().enumerate().filter_map(|(i, e)| e.as_ref().map(|p| (i, p)))
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = (usize, &mut PeerEntry<MAX_EPS>)> {
        self.entries.iter_mut().enumerate().filter_map(|(i, e)| e.as_mut().map(|p| (i, p)))
    }

    pub fn find_by_node_key(&self, key: &NodePublic) -> Option<usize> {
        self.entries.iter().position(|e| e.as_ref().is_some_and(|p| p.key == *key))
    }

    pub fn find_by_disco_key(&self, key: &DiscoPublic) -> Option<usize> {
        self.entries.iter().position(|e| e.as_ref().is_some_and(|p| p.disco_key == Some(*key)))
    }

    pub fn find_by_id(&self, id: u64) -> Option<usize> {
        self.entries.iter().position(|e| e.as_ref().is_some_and(|p| p.id == id))
    }

    pub fn apply_update<
        C: Crypto,
        const MAX_IPS: usize,
        const MAX_REGIONS: usize,
        const REPLAY_WORDS: usize,
    >(
        &mut self,
        tunnel: &mut Tunnel<'a, C, REPLAY_WORDS>,
        node_priv: &NodePrivate,
        disco_priv: &DiscoPrivate,
        update: &MapUpdate<MAX_PEERS, MAX_IPS, MAX_EPS, MAX_REGIONS>,
    ) {
        self.begin_message();
        if update.has_full_peers {
            self.begin_full_peers();
            for peer in &update.peers {
                self.apply_peer(tunnel, node_priv, disco_priv, peer);
            }
        }

        for peer in &update.peers_changed {
            self.apply_peer(tunnel, node_priv, disco_priv, peer);
        }

        for &removed_id in &update.peers_removed {
            self.remove_by_id(tunnel, node_priv, removed_id);
        }

        for patch in &update.peers_changed_patch {
            self.apply_patch(tunnel, disco_priv, patch);
        }

        if update.has_full_peers {
            self.finish_update(tunnel, node_priv);
        }
    }

    /// Starts a new map update message, discarding any stale in-progress full
    /// peer sweep left behind by an aborted previous message.
    pub fn begin_message(&mut self) {
        self.full_peers_pending = false;
    }

    /// Marks the start of a full `Peers` array. Entries upserted afterwards are
    /// stamped with the new generation; [`Self::finish_update`] removes entries
    /// that still carry an older generation.
    pub fn begin_full_peers(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        if self.generation == 0 {
            self.generation = 1;
        }
        self.full_peers_pending = true;
    }

    /// Finishes a map update message. If a full peer list was seen, removes
    /// peers that were not present in it.
    pub fn finish_update<C: Crypto, const REPLAY_WORDS: usize>(
        &mut self,
        tunnel: &mut Tunnel<'a, C, REPLAY_WORDS>,
        node_priv: &NodePrivate,
    ) {
        if !self.full_peers_pending {
            return;
        }
        let generation = self.generation;
        for slot in 0..self.entries.len() {
            if self.entries[slot].is_some() && self.slot_generation[slot] != generation {
                self.remove_slot(tunnel, node_priv, slot);
            }
        }
        self.full_peers_pending = false;
    }

    pub fn apply_peer<C: Crypto, const MAX_IPS: usize, const REPLAY_WORDS: usize>(
        &mut self,
        tunnel: &mut Tunnel<'a, C, REPLAY_WORDS>,
        node_priv: &NodePrivate,
        disco_priv: &DiscoPrivate,
        info: &PeerInfo<MAX_IPS, MAX_EPS>,
    ) {
        if info.key == NodePublic::default() || info.key.0 == tunnel.local_public_key() {
            return;
        }
        let existing = self.find_by_node_key(&info.key).or_else(|| self.find_by_id(info.id));
        let slot = match existing {
            Some(s) => s,
            None => {
                let limit = self.entries.len().min(tunnel.peers().len());
                match self.entries[..limit].iter().position(|e| e.is_none()) {
                    Some(free) => free,
                    None if self.full_peers_pending => {
                        let stale = (0..limit).find(|&i| {
                            self.entries[i].is_some() && self.slot_generation[i] != self.generation
                        });
                        match stale {
                            Some(stale) => {
                                self.remove_slot(tunnel, node_priv, stale);
                                stale
                            }
                            None => return,
                        }
                    }
                    None => return,
                }
            }
        };

        let same_key = self.entries[slot].as_ref().is_some_and(|e| e.key == info.key);

        if same_key {
            // Update AllowedIPs in place without dropping the active WireGuard session.
            let mut slice = core::mem::replace(
                &mut tunnel.peers_mut()[slot].allowed_ips,
                ManagedSlice::Borrowed(&mut []),
            );
            if slice.is_empty()
                && let Some(parked) = self.parked_allowed[slot].take()
            {
                slice = parked;
            }
            if info.allowed_ips.is_empty() {
                if !slice.is_empty() {
                    self.parked_allowed[slot] = Some(slice);
                }
            } else {
                fill_allowed_slice(&mut slice, &info.allowed_ips);
                tunnel.peers_mut()[slot].allowed_ips = slice;
            }

            let entry = self.entries[slot].as_mut().unwrap();
            entry.id = info.id;
            if info.home_derp != 0 {
                entry.home_derp = info.home_derp;
            }
            if !info.endpoints.is_empty() {
                entry.endpoints = info.endpoints.clone();
            }
            if info.disco_key.is_some() && entry.disco_key != info.disco_key {
                entry.disco_key = info.disco_key;
                entry.disco_shared = info.disco_key.and_then(|dk| {
                    SharedKey::precompute(tunnel.crypto_mut(), disco_priv.as_bytes(), dk.as_bytes())
                        .ok()
                });
            }
            self.slot_generation[slot] = self.generation;
            return;
        }

        // New or replaced peer key: reclaim old allowed_ips slice first.
        if self.entries[slot].is_some() {
            self.remove_slot(tunnel, node_priv, slot);
        }

        let mut slice = self.parked_allowed[slot].take().unwrap_or(ManagedSlice::Borrowed(&mut []));
        let peer_allowed = if info.allowed_ips.is_empty() {
            self.parked_allowed[slot] = Some(slice);
            ManagedSlice::Borrowed(&mut [])
        } else {
            fill_allowed_slice(&mut slice, &info.allowed_ips);
            slice
        };

        let Ok(new_peer) = Peer::new(
            tunnel.crypto_mut(),
            &node_priv.0,
            PeerConfig {
                public_key: info.key.0,
                preshared_key: None,
                allowed_ips: peer_allowed,
                persistent_keepalive: self.persistent_keepalive,
            },
        ) else {
            return;
        };
        tunnel.peers_mut()[slot] = new_peer;

        let disco_shared = info.disco_key.and_then(|dk| {
            SharedKey::precompute(tunnel.crypto_mut(), disco_priv.as_bytes(), dk.as_bytes()).ok()
        });
        self.entries[slot] = Some(PeerEntry {
            id: info.id,
            key: info.key,
            disco_key: info.disco_key,
            disco_shared,
            home_derp: info.home_derp,
            endpoints: info.endpoints.clone(),
            best_direct: None,
            direct_last_seen: None,
            last_disco_probe: None,
        });
        self.slot_generation[slot] = self.generation;
    }

    pub fn remove_by_id<C: Crypto, const REPLAY_WORDS: usize>(
        &mut self,
        tunnel: &mut Tunnel<'a, C, REPLAY_WORDS>,
        node_priv: &NodePrivate,
        id: u64,
    ) {
        if let Some(slot) = self.find_by_id(id) {
            self.remove_slot(tunnel, node_priv, slot);
        }
    }

    pub fn apply_patch<C: Crypto, const REPLAY_WORDS: usize>(
        &mut self,
        tunnel: &mut Tunnel<'a, C, REPLAY_WORDS>,
        disco_priv: &DiscoPrivate,
        patch: &PeerPatch<MAX_EPS>,
    ) {
        let Some(slot) = self.find_by_id(patch.node_id) else {
            return;
        };
        let Some(entry) = self.entries[slot].as_mut() else {
            return;
        };
        if let Some(derp) = patch.derp_region {
            entry.home_derp = derp;
        }
        if let Some(ref eps) = patch.endpoints {
            entry.endpoints.clear();
            for &ep in eps {
                let _ = entry.endpoints.push(ep);
            }
        }
        if let Some(dk) = patch.disco_key
            && entry.disco_key != Some(dk)
        {
            entry.disco_key = Some(dk);
            entry.disco_shared =
                SharedKey::precompute(tunnel.crypto_mut(), disco_priv.as_bytes(), dk.as_bytes())
                    .ok();
        }
    }

    fn remove_slot<C: Crypto, const REPLAY_WORDS: usize>(
        &mut self,
        tunnel: &mut Tunnel<'a, C, REPLAY_WORDS>,
        node_priv: &NodePrivate,
        slot: usize,
    ) {
        let local_pub = tunnel.local_public_key();
        let old_slice = core::mem::replace(
            &mut tunnel.peers_mut()[slot].allowed_ips,
            ManagedSlice::Borrowed(&mut []),
        );
        if self.parked_allowed[slot].is_none() && !old_slice.is_empty() {
            self.parked_allowed[slot] = Some(old_slice);
        }
        if let Ok(inactive) = make_inactive_peer(tunnel.crypto_mut(), node_priv, local_pub) {
            tunnel.peers_mut()[slot] = inactive;
        }
        self.entries[slot] = None;
        self.slot_generation[slot] = 0;
    }
}

fn fill_allowed_slice(target: &mut ManagedSlice<'_, AllowedIp>, src: &[AllowedIp]) {
    match target {
        ManagedSlice::Borrowed(buf) => {
            if buf.is_empty() || src.is_empty() {
                return;
            }
            let n = src.len().min(buf.len());
            buf[..n].copy_from_slice(&src[..n]);
            let pad = src[n - 1];
            for slot in &mut buf[n..] {
                *slot = pad;
            }
        }
        #[cfg(feature = "alloc")]
        ManagedSlice::Owned(vec) => {
            vec.clear();
            vec.extend_from_slice(src);
        }
    }
}

fn make_inactive_peer<'a, C: Crypto, const REPLAY_WORDS: usize>(
    crypto: &mut C,
    node_priv: &NodePrivate,
    local_pub: PublicKey,
) -> Result<Peer<'a, REPLAY_WORDS>, CryptoError> {
    Peer::new(
        crypto,
        &node_priv.0,
        PeerConfig {
            public_key: local_pub,
            preshared_key: None,
            allowed_ips: ManagedSlice::Borrowed(&mut []),
            persistent_keepalive: None,
        },
    )
}

#[cfg(all(test, feature = "software-crypto"))]
mod tests {
    use super::*;
    use wg_proto::SoftwareCrypto;

    #[test]
    fn peer_table_syncs_and_preserves_slots_without_alloc() {
        let mut crypto = SoftwareCrypto;
        let local_priv = NodePrivate::from_bytes([0x11; 32]);
        let disco_priv = DiscoPrivate::from_bytes([0x22; 32]);
        let peer_a_priv = NodePrivate::from_bytes([0x33; 32]);
        let peer_a_pub = peer_a_priv.public(&mut crypto);

        let mut allowed_pool = [[AllowedIp::v4(Ipv4Addr::UNSPECIFIED, 32); 4]; 4];
        let (mut table, mut peers) = PeerTable::<4, 4>::init_borrowed::<_, 4, 4>(
            &mut crypto,
            &local_priv,
            &mut allowed_pool,
            None,
        )
        .unwrap();
        let mut tunnel: Tunnel<'_, SoftwareCrypto, 4> =
            Tunnel::new(SoftwareCrypto, local_priv.0.clone(), ManagedSlice::Borrowed(&mut peers));

        let mut update: MapUpdate<4, 4, 4, 4> =
            MapUpdate { has_full_peers: true, ..Default::default() };
        let mut info: PeerInfo<4, 4> =
            PeerInfo { id: 10, key: peer_a_pub, home_derp: 999, ..Default::default() };
        info.allowed_ips.push(AllowedIp::v4(Ipv4Addr::new(100, 64, 0, 2), 32)).unwrap();
        update.peers.push(info).unwrap();

        table.apply_update(&mut tunnel, &local_priv, &disco_priv, &update);
        assert_eq!(tunnel.route_peer(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2))), Some(0));
        assert_eq!(tunnel.route_peer(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 3))), None);

        // Remove peer and confirm route disappears.
        let mut rem: MapUpdate<4, 4, 4, 4> = MapUpdate::default();
        rem.peers_removed.push(10).unwrap();
        table.apply_update(&mut tunnel, &local_priv, &disco_priv, &rem);
        assert_eq!(tunnel.route_peer(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2))), None);
    }

    #[test]
    fn peer_table_streaming_full_update_sweeps_stale_peers() {
        let mut crypto = SoftwareCrypto;
        let local_priv = NodePrivate::from_bytes([0x11; 32]);
        let disco_priv = DiscoPrivate::from_bytes([0x22; 32]);
        let key_a = NodePrivate::from_bytes([0x33; 32]).public(&mut crypto);
        let key_b = NodePrivate::from_bytes([0x44; 32]).public(&mut crypto);

        let mut allowed_pool = [[AllowedIp::v4(Ipv4Addr::UNSPECIFIED, 32); 4]; 4];
        let (mut table, mut peers) = PeerTable::<4, 4>::init_borrowed::<_, 4, 4>(
            &mut crypto,
            &local_priv,
            &mut allowed_pool,
            None,
        )
        .unwrap();
        let mut tunnel: Tunnel<'_, SoftwareCrypto, 4> =
            Tunnel::new(SoftwareCrypto, local_priv.0.clone(), ManagedSlice::Borrowed(&mut peers));

        let info_a: PeerInfo<4, 4> = PeerInfo { id: 10, key: key_a, ..Default::default() };
        let info_b: PeerInfo<4, 4> = PeerInfo { id: 11, key: key_b, ..Default::default() };

        table.begin_message();
        table.apply_peer(&mut tunnel, &local_priv, &disco_priv, &info_a);
        table.apply_peer(&mut tunnel, &local_priv, &disco_priv, &info_b);
        let slot_b = table.find_by_node_key(&key_b).unwrap();

        // A full list containing only B sweeps A and keeps B's slot.
        table.begin_message();
        table.begin_full_peers();
        table.apply_peer(&mut tunnel, &local_priv, &disco_priv, &info_b);
        table.finish_update(&mut tunnel, &local_priv);
        assert_eq!(table.find_by_node_key(&key_a), None);
        assert_eq!(table.find_by_node_key(&key_b), Some(slot_b));

        // An aborted full list does not sweep peers when the next message begins.
        table.begin_message();
        table.begin_full_peers();
        table.apply_peer(&mut tunnel, &local_priv, &disco_priv, &info_b);
        table.begin_message();
        table.apply_peer(&mut tunnel, &local_priv, &disco_priv, &info_a);
        table.finish_update(&mut tunnel, &local_priv);
        assert!(table.find_by_node_key(&key_a).is_some());
        assert!(table.find_by_node_key(&key_b).is_some());

        // An empty full list removes everything.
        table.begin_message();
        table.begin_full_peers();
        table.finish_update(&mut tunnel, &local_priv);
        assert_eq!(table.iter().count(), 0);
    }
}
