//! Incremental (push-based) parser for Tailscale `MapResponse` JSON.
//!
//! Unlike [`tailbone_json::JsonReader`], which needs the entire document in a
//! slice, this parser is fed arbitrary byte chunks and keeps all state
//! internally. That lets a caller stream a map response straight from the
//! transport without buffering the whole JSON document first.

use crate::control::parse_cidr;
use crate::control::parse_legacy_derp_region;
use crate::endpoint::Endpoint;
use crate::key::DiscoPublic;
use crate::key::NodePublic;
use crate::netmap::DerpMap;
use crate::netmap::DerpNode;
use crate::netmap::DerpRegion;
use crate::netmap::MapUpdate;
use crate::netmap::PeerInfo;
use crate::netmap::PeerPatch;
use crate::netmap::SelfNode;
use core::net::SocketAddr;
use heapless::Vec;
use tailbone_json::JsonError;

const MAX_DEPTH: usize = 16;
/// Capacity for decoded keys and string values. Known fields (keys, CIDRs,
/// endpoints, hostnames) all fit; longer strings belong to skipped fields.
const STR_CAP: usize = 96;
/// Capacity for number tokens. Bounded fields are 64-bit; skipped numbers are
/// allowed to truncate.
const NUM_CAP: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tok {
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Colon,
    Comma,
    Str,
    Num,
    Bool(bool),
    Null,
}

#[derive(Clone, Copy)]
enum LitKind {
    True,
    False,
    Null,
}

impl LitKind {
    const fn bytes(self) -> &'static [u8] {
        match self {
            Self::True => b"true",
            Self::False => b"false",
            Self::Null => b"null",
        }
    }

    fn token(self) -> Tok {
        match self {
            Self::True => Tok::Bool(true),
            Self::False => Tok::Bool(false),
            Self::Null => Tok::Null,
        }
    }
}

#[derive(Clone, Copy)]
enum LexState {
    Normal,
    Str,
    StrEsc,
    StrUni,
    Num,
    Lit { kind: LitKind, idx: u8 },
}

#[derive(Default)]
struct TokOut {
    a: Option<Tok>,
    b: Option<Tok>,
}

impl TokOut {
    fn push(&mut self, t: Tok) -> Result<(), JsonError> {
        if self.a.is_none() {
            self.a = Some(t);
            Ok(())
        } else if self.b.is_none() {
            self.b = Some(t);
            Ok(())
        } else {
            Err(JsonError::UnexpectedToken)
        }
    }

    fn iter(&self) -> impl Iterator<Item = Tok> + '_ {
        self.a.into_iter().chain(self.b)
    }
}

struct Lexer {
    state: LexState,
    str_buf: Vec<u8, STR_CAP>,
    str_trunc: bool,
    num_buf: Vec<u8, NUM_CAP>,
    num_trunc: bool,
    uni_acc: u32,
    uni_digits: u8,
}

impl Lexer {
    fn new() -> Self {
        Self {
            state: LexState::Normal,
            str_buf: Vec::new(),
            str_trunc: false,
            num_buf: Vec::new(),
            num_trunc: false,
            uni_acc: 0,
            uni_digits: 0,
        }
    }

    fn reset(&mut self) {
        self.state = LexState::Normal;
        self.str_buf.clear();
        self.str_trunc = false;
        self.num_buf.clear();
        self.num_trunc = false;
        self.uni_acc = 0;
        self.uni_digits = 0;
    }

    fn push_str_byte(&mut self, b: u8) {
        if self.str_trunc {
            return;
        }
        if self.str_buf.len() >= STR_CAP {
            self.str_trunc = true;
        } else {
            let _ = self.str_buf.push(b);
        }
    }

    fn push_str_bytes(&mut self, bytes: &[u8]) {
        if self.str_trunc {
            return;
        }
        if self.str_buf.len() + bytes.len() > STR_CAP {
            self.str_trunc = true;
        } else {
            let _ = self.str_buf.extend_from_slice(bytes);
        }
    }

    fn push_char(&mut self, ch: char) {
        let mut buf = [0u8; 4];
        let s = ch.encode_utf8(&mut buf);
        self.push_str_bytes(s.as_bytes());
    }

    fn push_num_byte(&mut self, b: u8) {
        if self.num_trunc {
            return;
        }
        if self.num_buf.len() >= NUM_CAP {
            self.num_trunc = true;
        } else {
            let _ = self.num_buf.push(b);
        }
    }

    fn str_str(&self) -> Result<&str, JsonError> {
        if self.str_trunc {
            return Err(JsonError::BufferTooSmall);
        }
        core::str::from_utf8(&self.str_buf).map_err(|_| JsonError::InvalidUtf8)
    }

    fn num_str(&self) -> Result<&str, JsonError> {
        if self.num_trunc {
            return Err(JsonError::InvalidNumber);
        }
        core::str::from_utf8(&self.num_buf).map_err(|_| JsonError::InvalidNumber)
    }

    fn push(&mut self, byte: u8, out: &mut TokOut) -> Result<(), JsonError> {
        loop {
            match self.state {
                LexState::Normal => match byte {
                    b' ' | b'\t' | b'\r' | b'\n' => return Ok(()),
                    b'{' => return out.push(Tok::LBrace),
                    b'}' => return out.push(Tok::RBrace),
                    b'[' => return out.push(Tok::LBracket),
                    b']' => return out.push(Tok::RBracket),
                    b':' => return out.push(Tok::Colon),
                    b',' => return out.push(Tok::Comma),
                    b'"' => {
                        self.str_buf.clear();
                        self.str_trunc = false;
                        self.state = LexState::Str;
                        return Ok(());
                    }
                    b't' => {
                        self.state = LexState::Lit { kind: LitKind::True, idx: 1 };
                        return Ok(());
                    }
                    b'f' => {
                        self.state = LexState::Lit { kind: LitKind::False, idx: 1 };
                        return Ok(());
                    }
                    b'n' => {
                        self.state = LexState::Lit { kind: LitKind::Null, idx: 1 };
                        return Ok(());
                    }
                    b'-' | b'0'..=b'9' => {
                        self.num_buf.clear();
                        self.num_trunc = false;
                        self.push_num_byte(byte);
                        self.state = LexState::Num;
                        return Ok(());
                    }
                    _ => return Err(JsonError::UnexpectedToken),
                },
                LexState::Str => match byte {
                    b'"' => {
                        if !self.str_trunc {
                            core::str::from_utf8(&self.str_buf)
                                .map_err(|_| JsonError::InvalidUtf8)?;
                        }
                        self.state = LexState::Normal;
                        return out.push(Tok::Str);
                    }
                    b'\\' => {
                        self.state = LexState::StrEsc;
                        return Ok(());
                    }
                    _ => {
                        self.push_str_byte(byte);
                        return Ok(());
                    }
                },
                LexState::StrEsc => {
                    match byte {
                        b'"' => self.push_str_byte(b'"'),
                        b'\\' => self.push_str_byte(b'\\'),
                        b'/' => self.push_str_byte(b'/'),
                        b'n' => self.push_str_byte(b'\n'),
                        b'r' => self.push_str_byte(b'\r'),
                        b't' => self.push_str_byte(b'\t'),
                        b'b' => self.push_str_byte(0x08),
                        b'f' => self.push_str_byte(0x0c),
                        b'u' => {
                            self.uni_acc = 0;
                            self.uni_digits = 0;
                            self.state = LexState::StrUni;
                            return Ok(());
                        }
                        _ => return Err(JsonError::InvalidEscape),
                    }
                    self.state = LexState::Str;
                    return Ok(());
                }
                LexState::StrUni => {
                    let v = match byte {
                        b'0'..=b'9' => (byte - b'0') as u32,
                        b'a'..=b'f' => (byte - b'a' + 10) as u32,
                        b'A'..=b'F' => (byte - b'A' + 10) as u32,
                        _ => return Err(JsonError::InvalidEscape),
                    };
                    self.uni_acc = (self.uni_acc << 4) | v;
                    self.uni_digits += 1;
                    if self.uni_digits == 4 {
                        let ch = char::from_u32(self.uni_acc).unwrap_or('\u{FFFD}');
                        self.push_char(ch);
                        self.state = LexState::Str;
                    }
                    return Ok(());
                }
                LexState::Num => {
                    if is_num_byte(byte) {
                        self.push_num_byte(byte);
                        return Ok(());
                    }
                    self.state = LexState::Normal;
                    out.push(Tok::Num)?;
                    // Re-process the delimiter byte in the normal state.
                }
                LexState::Lit { kind, idx } => {
                    let bytes = kind.bytes();
                    if bytes.get(idx as usize) == Some(&byte) {
                        let next = idx + 1;
                        if next as usize == bytes.len() {
                            self.state = LexState::Normal;
                            return out.push(kind.token());
                        }
                        self.state = LexState::Lit { kind, idx: next };
                        return Ok(());
                    }
                    return Err(JsonError::UnexpectedToken);
                }
            }
        }
    }
}

fn is_num_byte(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')
}

/// Receives parsed map-response events. Implemented by [`CollectSink`] for the
/// buffered [`MapUpdate`] API and by transport/runtime layers to apply updates
/// directly as they stream in.
pub trait MapSink<const MAX_IPS: usize, const MAX_EPS: usize, const MAX_REGIONS: usize> {
    fn begin_message(&mut self) {}
    fn on_keep_alive(&mut self, keep_alive: bool);
    fn on_self_node(&mut self, node: &SelfNode);
    fn begin_full_peers(&mut self) {}
    fn on_peer(&mut self, peer: &PeerInfo<MAX_IPS, MAX_EPS>, full: bool);
    fn on_peer_removed(&mut self, id: u64);
    fn on_peer_patch(&mut self, patch: &PeerPatch<MAX_EPS>);
    fn on_derp_map(&mut self, map: &DerpMap<MAX_REGIONS>);
    fn end_message(&mut self) {}
}

/// Sink that accumulates events into a [`MapUpdate`].
pub struct CollectSink<
    const MAX_PEERS: usize = 16,
    const MAX_IPS: usize = 8,
    const MAX_EPS: usize = 8,
    const MAX_REGIONS: usize = 16,
> {
    pub update: MapUpdate<MAX_PEERS, MAX_IPS, MAX_EPS, MAX_REGIONS>,
}

impl<const MAX_PEERS: usize, const MAX_IPS: usize, const MAX_EPS: usize, const MAX_REGIONS: usize>
    Default for CollectSink<MAX_PEERS, MAX_IPS, MAX_EPS, MAX_REGIONS>
{
    fn default() -> Self {
        Self { update: MapUpdate::default() }
    }
}

impl<const MAX_PEERS: usize, const MAX_IPS: usize, const MAX_EPS: usize, const MAX_REGIONS: usize>
    MapSink<MAX_IPS, MAX_EPS, MAX_REGIONS>
    for CollectSink<MAX_PEERS, MAX_IPS, MAX_EPS, MAX_REGIONS>
{
    fn begin_message(&mut self) {
        self.update = MapUpdate::default();
    }

    fn on_keep_alive(&mut self, keep_alive: bool) {
        self.update.keep_alive = keep_alive;
    }

    fn on_self_node(&mut self, node: &SelfNode) {
        self.update.self_node = Some(node.clone());
    }

    fn begin_full_peers(&mut self) {
        self.update.has_full_peers = true;
    }

    fn on_peer(&mut self, peer: &PeerInfo<MAX_IPS, MAX_EPS>, full: bool) {
        let peers = if full { &mut self.update.peers } else { &mut self.update.peers_changed };
        let _ = peers.push(peer.clone());
    }

    fn on_peer_removed(&mut self, id: u64) {
        let _ = self.update.peers_removed.push(id);
    }

    fn on_peer_patch(&mut self, patch: &PeerPatch<MAX_EPS>) {
        let _ = self.update.peers_changed_patch.push(patch.clone());
    }

    fn on_derp_map(&mut self, map: &DerpMap<MAX_REGIONS>) {
        self.update.derp_map = Some(map.clone());
    }

    fn end_message(&mut self) {}
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FrameKind {
    MapObject,
    NodeObject,
    NodeAddressesArray,
    PeersArray { full: bool },
    PeerObject,
    PeerAllowedIpsArray,
    PeerAddressesArray,
    PeerEndpointsArray,
    PeersRemovedArray,
    PatchesArray,
    PatchObject,
    PatchEndpointsArray,
    DerpMapObject,
    RegionsObject,
    RegionObject,
    RegionNodesArray,
    DerpNodeObject,
    SkipObject,
    SkipArray,
}

impl FrameKind {
    fn is_object(self) -> bool {
        matches!(
            self,
            Self::MapObject
                | Self::NodeObject
                | Self::PeerObject
                | Self::PatchObject
                | Self::DerpMapObject
                | Self::RegionsObject
                | Self::RegionObject
                | Self::DerpNodeObject
                | Self::SkipObject
        )
    }

    fn is_skip(self) -> bool {
        matches!(self, Self::SkipObject | Self::SkipArray)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Target {
    Skip,
    // top-level fields
    KeepAlive,
    Node,
    Peers,
    PeersChanged,
    PeersRemoved,
    PeersChangedPatch,
    DerpMap,
    Regions,
    // Node fields
    NodeId,
    NodeAddresses,
    NodeHomeDerp,
    NodeLegacyDerp,
    // Peer fields
    PeerId,
    PeerKey,
    PeerDiscoKey,
    PeerAllowedIps,
    PeerAddresses,
    PeerEndpoints,
    PeerHomeDerp,
    PeerLegacyDerp,
    // PeerChangedPatch fields
    PatchNodeId,
    PatchDerpRegion,
    PatchEndpoints,
    PatchDiscoKey,
    // DERPMap structure
    RegionKey,
    RegionId,
    RegionNodes,
    DerpHostName,
    DerpIpv4,
    DerpPort,
    StunPort,
    StunOnly,
    InsecureForTests,
    CanPort80,
    // array elements
    NodeAddress,
    PeerAllowedIp,
    PeerAddress,
    PeerEndpoint,
    RemovedId,
    PatchEndpoint,
    PeerElem,
    PatchElem,
    DerpNodeElem,
}

#[derive(Clone, Copy)]
struct Frame {
    kind: FrameKind,
    expect_key: bool,
    target: Target,
}

impl Frame {
    fn object(kind: FrameKind) -> Self {
        Self { kind, expect_key: true, target: Target::Skip }
    }

    fn array(kind: FrameKind) -> Self {
        Self { kind, expect_key: false, target: Target::Skip }
    }
}

struct State<
    const MAX_PEERS: usize,
    const MAX_IPS: usize,
    const MAX_EPS: usize,
    const MAX_REGIONS: usize,
> {
    stack: Vec<Frame, MAX_DEPTH>,
    root_done: bool,
    failed: Option<JsonError>,
    self_node: SelfNode,
    peer: PeerInfo<MAX_IPS, MAX_EPS>,
    peer_has_explicit_allowed: bool,
    patch: PeerPatch<MAX_EPS>,
    region: DerpRegion,
    region_has_node: bool,
    region_fallback_id: u16,
    pending_region_key: u16,
    derp_node: DerpNode,
    derp_scratch: DerpMap<MAX_REGIONS>,
    pending_removed: Vec<u64, MAX_PEERS>,
    pending_patches: Vec<PeerPatch<MAX_EPS>, MAX_PEERS>,
}

impl<const MAX_PEERS: usize, const MAX_IPS: usize, const MAX_EPS: usize, const MAX_REGIONS: usize>
    State<MAX_PEERS, MAX_IPS, MAX_EPS, MAX_REGIONS>
{
    fn new() -> Self {
        Self {
            stack: Vec::new(),
            root_done: false,
            failed: None,
            self_node: SelfNode::default(),
            peer: PeerInfo::default(),
            peer_has_explicit_allowed: false,
            patch: PeerPatch::default(),
            region: DerpRegion::default(),
            region_has_node: false,
            region_fallback_id: 0,
            pending_region_key: 0,
            derp_node: DerpNode::default(),
            derp_scratch: DerpMap::default(),
            pending_removed: Vec::new(),
            pending_patches: Vec::new(),
        }
    }

    fn push_frame(&mut self, frame: Frame) -> Result<(), JsonError> {
        self.stack.push(frame).map_err(|_| JsonError::DepthExceeded)
    }

    fn handle_token(
        &mut self,
        tok: Tok,
        lex: &Lexer,
        sink: &mut impl MapSink<MAX_IPS, MAX_EPS, MAX_REGIONS>,
    ) -> Result<(), JsonError> {
        if matches!(tok, Tok::RBrace | Tok::RBracket) {
            let Some(frame) = self.stack.pop() else {
                return Err(JsonError::UnexpectedToken);
            };
            let ok = match tok {
                Tok::RBrace => frame.kind.is_object(),
                Tok::RBracket => !frame.kind.is_object(),
                _ => false,
            };
            if !ok {
                return Err(JsonError::UnexpectedToken);
            }
            return self.close_frame(frame.kind, sink);
        }
        if matches!(tok, Tok::Colon | Tok::Comma) {
            return Ok(());
        }

        let Some(frame) = self.stack.last().copied() else {
            return match tok {
                Tok::LBrace => {
                    sink.begin_message();
                    self.push_frame(Frame::object(FrameKind::MapObject))
                }
                _ => Err(JsonError::UnexpectedToken),
            };
        };

        if frame.kind.is_skip() {
            return match tok {
                Tok::LBrace => self.push_frame(Frame::object(FrameKind::SkipObject)),
                Tok::LBracket => self.push_frame(Frame::array(FrameKind::SkipArray)),
                _ => Ok(()),
            };
        }

        if frame.kind.is_object() && frame.expect_key {
            return match tok {
                Tok::Str => {
                    let key = lex.str_str()?;
                    if frame.kind == FrameKind::RegionsObject {
                        self.pending_region_key = key.parse::<u16>().unwrap_or(0);
                    }
                    let target = field_target(frame.kind, key);
                    if let Some(top) = self.stack.last_mut() {
                        top.target = target;
                        top.expect_key = false;
                    }
                    Ok(())
                }
                _ => Err(JsonError::UnexpectedToken),
            };
        }

        if frame.kind.is_object()
            && let Some(top) = self.stack.last_mut()
        {
            top.expect_key = true;
        }
        let target =
            if frame.kind.is_object() { frame.target } else { array_elem_target(frame.kind) };

        match tok {
            Tok::LBrace | Tok::LBracket => self.open_container(tok == Tok::LBrace, target, sink),
            Tok::Str => {
                let s = lex.str_str()?;
                self.apply_str(target, s)
            }
            Tok::Num => {
                let n = lex.num_str()?;
                self.apply_num(target, n)
            }
            Tok::Bool(v) => self.apply_bool(target, v, sink),
            Tok::Null => Ok(()),
            _ => unreachable!(),
        }
    }

    fn open_container(
        &mut self,
        is_object: bool,
        target: Target,
        sink: &mut impl MapSink<MAX_IPS, MAX_EPS, MAX_REGIONS>,
    ) -> Result<(), JsonError> {
        let (kind, expect_object) = match target {
            Target::Skip => {
                (if is_object { FrameKind::SkipObject } else { FrameKind::SkipArray }, is_object)
            }
            Target::Node => (FrameKind::NodeObject, true),
            Target::Peers => {
                sink.begin_full_peers();
                (FrameKind::PeersArray { full: true }, false)
            }
            Target::PeersChanged => (FrameKind::PeersArray { full: false }, false),
            Target::PeersRemoved => (FrameKind::PeersRemovedArray, false),
            Target::PeersChangedPatch => (FrameKind::PatchesArray, false),
            Target::DerpMap => {
                self.derp_scratch = DerpMap::default();
                (FrameKind::DerpMapObject, true)
            }
            Target::Regions => (FrameKind::RegionsObject, true),
            Target::NodeAddresses => (FrameKind::NodeAddressesArray, false),
            Target::PeerAllowedIps => {
                if !self.peer_has_explicit_allowed {
                    self.peer.allowed_ips.clear();
                    self.peer_has_explicit_allowed = true;
                }
                (FrameKind::PeerAllowedIpsArray, false)
            }
            Target::PeerAddresses => (FrameKind::PeerAddressesArray, false),
            Target::PeerEndpoints => (FrameKind::PeerEndpointsArray, false),
            Target::PatchEndpoints => {
                self.patch.endpoints = Some(Vec::new());
                (FrameKind::PatchEndpointsArray, false)
            }
            Target::RegionNodes => (FrameKind::RegionNodesArray, false),
            Target::PeerElem => {
                self.peer = PeerInfo::default();
                self.peer_has_explicit_allowed = false;
                (FrameKind::PeerObject, true)
            }
            Target::PatchElem => {
                self.patch = PeerPatch::default();
                (FrameKind::PatchObject, true)
            }
            Target::DerpNodeElem => {
                self.derp_node = DerpNode::default();
                (FrameKind::DerpNodeObject, true)
            }
            Target::RegionKey => {
                self.region = DerpRegion::default();
                self.region_has_node = false;
                self.region_fallback_id = self.pending_region_key;
                (FrameKind::RegionObject, true)
            }
            _ => return Err(JsonError::UnexpectedToken),
        };
        if is_object != expect_object {
            return Err(JsonError::UnexpectedToken);
        }
        if kind.is_object() {
            self.push_frame(Frame::object(kind))
        } else {
            self.push_frame(Frame::array(kind))
        }
    }

    fn close_frame(
        &mut self,
        kind: FrameKind,
        sink: &mut impl MapSink<MAX_IPS, MAX_EPS, MAX_REGIONS>,
    ) -> Result<(), JsonError> {
        match kind {
            FrameKind::PeerObject => {
                let full = matches!(
                    self.stack.last().map(|f| f.kind),
                    Some(FrameKind::PeersArray { full: true })
                );
                sink.on_peer(&self.peer, full);
                self.peer = PeerInfo::default();
                self.peer_has_explicit_allowed = false;
            }
            FrameKind::PatchObject => {
                let patch = core::mem::take(&mut self.patch);
                let _ = self.pending_patches.push(patch);
            }
            FrameKind::RegionObject => {
                let mut region = core::mem::take(&mut self.region);
                if region.region_id == 0 {
                    region.region_id = self.region_fallback_id;
                }
                if region.region_id != 0 {
                    let _ = self.derp_scratch.regions.push(region);
                }
                self.region_has_node = false;
            }
            FrameKind::DerpNodeObject => {
                let node = core::mem::take(&mut self.derp_node);
                if !self.region_has_node || (self.region.node.stun_only && !node.stun_only) {
                    self.region.node = node;
                    self.region_has_node = true;
                }
            }
            FrameKind::NodeObject => {
                sink.on_self_node(&self.self_node);
                self.self_node = SelfNode::default();
            }
            FrameKind::DerpMapObject => {
                sink.on_derp_map(&self.derp_scratch);
                self.derp_scratch = DerpMap::default();
            }
            FrameKind::MapObject => {
                for i in 0..self.pending_removed.len() {
                    let id = self.pending_removed[i];
                    sink.on_peer_removed(id);
                }
                self.pending_removed.clear();
                for i in 0..self.pending_patches.len() {
                    sink.on_peer_patch(&self.pending_patches[i]);
                }
                self.pending_patches.clear();
                sink.end_message();
                self.root_done = true;
            }
            _ => {}
        }
        Ok(())
    }

    fn apply_str(&mut self, target: Target, s: &str) -> Result<(), JsonError> {
        match target {
            Target::Skip => {}
            Target::NodeLegacyDerp => {
                if self.self_node.home_derp == 0
                    && let Some(reg) = parse_legacy_derp_region(s)
                {
                    self.self_node.home_derp = reg;
                }
            }
            Target::PeerKey => {
                if let Ok(nk) = NodePublic::parse_str(s) {
                    self.peer.key = nk;
                }
            }
            Target::PeerDiscoKey => {
                if let Ok(dk) = DiscoPublic::parse_str(s) {
                    self.peer.disco_key = Some(dk);
                }
            }
            Target::PeerLegacyDerp => {
                if self.peer.home_derp == 0
                    && let Some(reg) = parse_legacy_derp_region(s)
                {
                    self.peer.home_derp = reg;
                }
            }
            Target::PatchDiscoKey => {
                if let Ok(dk) = DiscoPublic::parse_str(s) {
                    self.patch.disco_key = Some(dk);
                }
            }
            Target::NodeAddress => {
                if let Some(cidr) = parse_cidr(s) {
                    let _ = self.self_node.addresses.push(cidr);
                }
            }
            Target::PeerAllowedIp => {
                if let Some(cidr) = parse_cidr(s) {
                    let _ = self.peer.allowed_ips.push(cidr);
                }
            }
            Target::PeerAddress => {
                if !self.peer_has_explicit_allowed
                    && let Some(cidr) = parse_cidr(s)
                {
                    let _ = self.peer.allowed_ips.push(cidr);
                }
            }
            Target::PeerEndpoint => {
                if let Ok(ep) = s.parse::<SocketAddr>() {
                    let _ = self.peer.endpoints.push(Endpoint::from(ep));
                }
            }
            Target::PatchEndpoint => {
                if let Ok(ep) = s.parse::<SocketAddr>()
                    && let Some(eps) = self.patch.endpoints.as_mut()
                {
                    let _ = eps.push(Endpoint::from(ep));
                }
            }
            Target::DerpHostName => {
                // Matches `JsonReader::read_string`'s truncation into `String<64>`.
                self.derp_node.host_name.clear();
                let _ = self.derp_node.host_name.push_str(s);
            }
            Target::DerpIpv4 => {
                self.derp_node.ipv4 = s.parse().ok();
            }
            _ => return Err(JsonError::UnexpectedToken),
        }
        Ok(())
    }

    fn apply_num(&mut self, target: Target, n: &str) -> Result<(), JsonError> {
        fn u64_of(s: &str) -> Result<u64, JsonError> {
            s.parse::<u64>().map_err(|_| JsonError::InvalidNumber)
        }
        match target {
            Target::Skip => {}
            Target::NodeId => self.self_node.id = u64_of(n)?,
            Target::NodeHomeDerp => self.self_node.home_derp = u64_of(n)? as u16,
            Target::PeerId => self.peer.id = u64_of(n)?,
            Target::PeerHomeDerp => self.peer.home_derp = u64_of(n)? as u16,
            Target::PatchNodeId => self.patch.node_id = u64_of(n)?,
            Target::PatchDerpRegion => self.patch.derp_region = Some(u64_of(n)? as u16),
            Target::RemovedId => {
                let id = u64_of(n)?;
                let _ = self.pending_removed.push(id);
            }
            Target::RegionId => self.region.region_id = u64_of(n)? as u16,
            Target::DerpPort => self.derp_node.derp_port = u64_of(n)? as u16,
            Target::StunPort => {
                self.derp_node.stun_port =
                    n.parse::<i64>().map_err(|_| JsonError::InvalidNumber)? as i32;
            }
            _ => return Err(JsonError::UnexpectedToken),
        }
        Ok(())
    }

    fn apply_bool(
        &mut self,
        target: Target,
        v: bool,
        sink: &mut impl MapSink<MAX_IPS, MAX_EPS, MAX_REGIONS>,
    ) -> Result<(), JsonError> {
        match target {
            Target::Skip => {}
            Target::KeepAlive => sink.on_keep_alive(v),
            Target::StunOnly => self.derp_node.stun_only = v,
            Target::InsecureForTests => self.derp_node.insecure_for_tests = v,
            Target::CanPort80 => self.derp_node.can_port_80 = v,
            _ => return Err(JsonError::UnexpectedToken),
        }
        Ok(())
    }
}

fn field_target(kind: FrameKind, key: &str) -> Target {
    match (kind, key) {
        (FrameKind::MapObject, "KeepAlive") => Target::KeepAlive,
        (FrameKind::MapObject, "Node") => Target::Node,
        (FrameKind::MapObject, "Peers") => Target::Peers,
        (FrameKind::MapObject, "PeersChanged") => Target::PeersChanged,
        (FrameKind::MapObject, "PeersRemoved") => Target::PeersRemoved,
        (FrameKind::MapObject, "PeersChangedPatch") => Target::PeersChangedPatch,
        (FrameKind::MapObject, "DERPMap") => Target::DerpMap,
        (FrameKind::DerpMapObject, "Regions") => Target::Regions,
        (FrameKind::NodeObject, "ID") => Target::NodeId,
        (FrameKind::NodeObject, "Addresses") => Target::NodeAddresses,
        (FrameKind::NodeObject, "HomeDERP") => Target::NodeHomeDerp,
        (FrameKind::NodeObject, "DERP") => Target::NodeLegacyDerp,
        (FrameKind::PeerObject, "ID") => Target::PeerId,
        (FrameKind::PeerObject, "Key") => Target::PeerKey,
        (FrameKind::PeerObject, "DiscoKey") => Target::PeerDiscoKey,
        (FrameKind::PeerObject, "AllowedIPs") => Target::PeerAllowedIps,
        (FrameKind::PeerObject, "Addresses") => Target::PeerAddresses,
        (FrameKind::PeerObject, "Endpoints") => Target::PeerEndpoints,
        (FrameKind::PeerObject, "HomeDERP") => Target::PeerHomeDerp,
        (FrameKind::PeerObject, "DERP") => Target::PeerLegacyDerp,
        (FrameKind::PatchObject, "NodeID") => Target::PatchNodeId,
        (FrameKind::PatchObject, "DERPRegion") => Target::PatchDerpRegion,
        (FrameKind::PatchObject, "Endpoints") => Target::PatchEndpoints,
        (FrameKind::PatchObject, "DiscoKey") => Target::PatchDiscoKey,
        (FrameKind::RegionsObject, _) => Target::RegionKey,
        (FrameKind::RegionObject, "RegionID") => Target::RegionId,
        (FrameKind::RegionObject, "Nodes") => Target::RegionNodes,
        (FrameKind::DerpNodeObject, "HostName") => Target::DerpHostName,
        (FrameKind::DerpNodeObject, "IPv4") => Target::DerpIpv4,
        (FrameKind::DerpNodeObject, "DERPPort") => Target::DerpPort,
        (FrameKind::DerpNodeObject, "STUNPort") => Target::StunPort,
        (FrameKind::DerpNodeObject, "STUNOnly") => Target::StunOnly,
        (FrameKind::DerpNodeObject, "InsecureForTests") => Target::InsecureForTests,
        (FrameKind::DerpNodeObject, "CanPort80") => Target::CanPort80,
        _ => Target::Skip,
    }
}

fn array_elem_target(kind: FrameKind) -> Target {
    match kind {
        FrameKind::NodeAddressesArray => Target::NodeAddress,
        FrameKind::PeersArray { .. } => Target::PeerElem,
        FrameKind::PeerAllowedIpsArray => Target::PeerAllowedIp,
        FrameKind::PeerAddressesArray => Target::PeerAddress,
        FrameKind::PeerEndpointsArray => Target::PeerEndpoint,
        FrameKind::PeersRemovedArray => Target::RemovedId,
        FrameKind::PatchesArray => Target::PatchElem,
        FrameKind::PatchEndpointsArray => Target::PatchEndpoint,
        FrameKind::RegionNodesArray => Target::DerpNodeElem,
        _ => Target::Skip,
    }
}

/// Push-based incremental parser for a single `MapResponse` JSON object.
///
/// Feed arbitrary chunks with [`feed`](Self::feed); the parser retains partial
/// token/object state between calls, so a cancelled caller can resume exactly
/// where it left off without re-reading bytes. Call
/// [`finish_frame`](Self::finish_frame) once the response body is complete.
pub struct MapStreamParser<
    const MAX_PEERS: usize = 16,
    const MAX_IPS: usize = 8,
    const MAX_EPS: usize = 8,
    const MAX_REGIONS: usize = 16,
> {
    lex: Lexer,
    st: State<MAX_PEERS, MAX_IPS, MAX_EPS, MAX_REGIONS>,
}

impl<const MAX_PEERS: usize, const MAX_IPS: usize, const MAX_EPS: usize, const MAX_REGIONS: usize>
    Default for MapStreamParser<MAX_PEERS, MAX_IPS, MAX_EPS, MAX_REGIONS>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_PEERS: usize, const MAX_IPS: usize, const MAX_EPS: usize, const MAX_REGIONS: usize>
    MapStreamParser<MAX_PEERS, MAX_IPS, MAX_EPS, MAX_REGIONS>
{
    pub fn new() -> Self {
        Self { lex: Lexer::new(), st: State::new() }
    }

    /// Feeds a chunk of the JSON body. All bytes are consumed; a parse error is
    /// latched and reported by [`finish_frame`](Self::finish_frame), after which
    /// remaining input is ignored until the frame ends.
    pub fn feed(&mut self, bytes: &[u8], sink: &mut impl MapSink<MAX_IPS, MAX_EPS, MAX_REGIONS>) {
        let Self { lex, st } = self;
        for &b in bytes {
            if st.failed.is_some() {
                return;
            }
            if st.root_done {
                if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                    continue;
                }
                st.failed = Some(JsonError::UnexpectedToken);
                return;
            }
            let mut out = TokOut::default();
            if let Err(e) = lex.push(b, &mut out) {
                st.failed = Some(e);
                return;
            }
            for tok in out.iter() {
                if let Err(e) = st.handle_token(tok, lex, sink) {
                    st.failed = Some(e);
                    return;
                }
            }
        }
    }

    /// Completes the current frame and resets the parser for the next one.
    /// Returns the first error seen while feeding, or `UnexpectedEof` if the
    /// top-level object never closed.
    pub fn finish_frame(&mut self) -> Result<(), JsonError> {
        let res = if let Some(e) = self.st.failed {
            Err(e)
        } else if !self.st.root_done {
            Err(JsonError::UnexpectedEof)
        } else {
            Ok(())
        };
        self.st = State::new();
        self.lex.reset();
        res
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::control::parse_map_response;

    const SAMPLE: &[u8] = br#"{
        "Node": {"ID": 1, "Addresses": ["100.64.0.1/32", "fd7a:115c:a1e0::1/128"], "DERP": "127.3.3.40:999"},
        "PeersChanged": [
            {
                "ID": 2,
                "Key": "nodekey:0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
                "DiscoKey": "discokey:201f1e1d1c1b1a191817161514131211100f0e0d0c0b0a090807060504030201",
                "AllowedIPs": null,
                "Addresses": ["100.64.0.2/32"],
                "Endpoints": ["192.168.1.20:41641"],
                "DERP": "127.3.3.40:5",
                "Hostinfo": {"Hostname": "peer-b", "SSH": "ssh-rsa AAAA\u00e9/+=="}
            }
        ],
        "PeersRemoved": [7, 8],
        "PeersChangedPatch": [
            {"NodeID": 2, "DERPRegion": 5, "Endpoints": ["10.0.0.1:1234"], "DiscoKey": "discokey:0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"}
        ],
        "DERPMap": {
            "Regions": {"999": {"RegionID": 999, "Nodes": [
                {"Name": "999a", "HostName": "stun.example", "IPv4": "127.0.0.1", "STUNOnly": true},
                {"Name": "999b", "HostName": "127.0.0.1", "IPv4": "127.0.0.1", "DERPPort": 8443, "STUNPort": 3478}
            ]}}
        },
        "DNSConfig": {"Resolvers": [], "Domains": ["example.local"]},
        "PacketFilter": [{"SrcIPs": ["*"], "DstPorts": [{"IP": "*", "Ports": {"First": 0, "Last": 65535}}]}]
    }"#;

    fn feed_chunked(json: &[u8], size: usize) -> Result<MapUpdate<8, 4, 4, 4>, JsonError> {
        let mut parser = MapStreamParser::<8, 4, 4, 4>::new();
        let mut sink = CollectSink::<8, 4, 4, 4>::default();
        for chunk in json.chunks(size) {
            parser.feed(chunk, &mut sink);
        }
        parser.finish_frame()?;
        Ok(sink.update)
    }

    #[test]
    fn chunk_boundaries_match_whole_parse() {
        let expected = parse_map_response::<8, 4, 4, 4>(SAMPLE).unwrap();
        assert_eq!(expected.peers_changed.len(), 1);
        assert_eq!(expected.peers_removed.as_slice(), &[7, 8]);
        assert_eq!(expected.peers_changed_patch.len(), 1);
        assert_eq!(expected.peers_changed_patch[0].derp_region, Some(5));
        // Best node selection prefers the non-STUN-only node.
        let region = expected.derp_map.as_ref().unwrap().find_region(999).unwrap();
        assert_eq!(region.node.host_name.as_str(), "127.0.0.1");
        assert_eq!(region.node.derp_port, 8443);
        assert!(!region.node.stun_only);
        // Addresses populate AllowedIPs when AllowedIPs is null.
        assert_eq!(expected.peers_changed[0].allowed_ips.len(), 1);
        assert_eq!(expected.peers_changed[0].home_derp, 5);

        for size in 1..=33usize {
            let chunked = feed_chunked(SAMPLE, size).unwrap();
            assert_eq!(chunked, expected, "mismatch at chunk size {size}");
        }
    }

    #[test]
    fn parser_recovers_after_error_and_truncation() {
        let mut parser = MapStreamParser::<8, 4, 4, 4>::new();
        let mut sink = CollectSink::<8, 4, 4, 4>::default();

        parser.feed(b"{not json", &mut sink);
        assert_eq!(parser.finish_frame(), Err(JsonError::UnexpectedToken));

        parser.feed(b"{\"KeepAlive\":true}", &mut sink);
        parser.finish_frame().unwrap();
        assert!(sink.update.keep_alive);

        // Truncated body resets cleanly.
        let mut parser = MapStreamParser::<8, 4, 4, 4>::new();
        let mut sink = CollectSink::<8, 4, 4, 4>::default();
        parser.feed(b"{\"Node\":{\"ID\":1", &mut sink);
        assert_eq!(parser.finish_frame(), Err(JsonError::UnexpectedEof));
        parser.feed(b"{\"KeepAlive\":false}", &mut sink);
        parser.finish_frame().unwrap();
        assert!(!sink.update.keep_alive);
    }

    #[test]
    fn parses_real_netmap_example_in_small_chunks() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../netmap-example.json");
        let Ok(json) = std::fs::read(path) else {
            // Local fixture from the memory analysis, absent in a clean checkout.
            return;
        };
        let json = json.as_slice();
        let mut whole_parser = MapStreamParser::<8, 4, 4, 4>::new();
        let mut whole = CollectSink::<8, 4, 4, 4>::default();
        whole_parser.feed(json, &mut whole);
        whole_parser.finish_frame().unwrap();

        let mut chunked_parser = MapStreamParser::<8, 4, 4, 4>::new();
        let mut chunked = CollectSink::<8, 4, 4, 4>::default();
        for chunk in json.chunks(7) {
            chunked_parser.feed(chunk, &mut chunked);
        }
        chunked_parser.finish_frame().unwrap();

        assert_eq!(chunked.update, whole.update);
        assert_eq!(whole.update.peers_changed.len(), 8);
        assert!(!whole.update.derp_map.as_ref().unwrap().regions.is_empty());
    }
}
