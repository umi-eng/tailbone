use crate::json::JsonError;
use crate::json::JsonReader;
use crate::json::JsonWriter;
use crate::key::DiscoPublic;
use crate::key::MachinePublic;
use crate::key::NodePublic;
use crate::netmap::DerpMap;
use crate::netmap::DerpNode;
use crate::netmap::DerpRegion;
use crate::netmap::MapUpdate;
use crate::netmap::PeerInfo;
use crate::netmap::PeerPatch;
use crate::netmap::SelfNode;
use core::fmt::Write as _;
use core::net::IpAddr;
use core::net::Ipv4Addr;
use core::net::SocketAddr;
use heapless::String;
use heapless::Vec;
use wg_proto::AllowedIp;

pub const DEFAULT_CAPABILITY_VERSION: u16 = 130;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlError {
    Json(JsonError),
    MissingField,
    BadKey,
    BadHttp,
    HttpStatus(u16),
    BufferTooSmall,
}

impl From<JsonError> for ControlError {
    fn from(e: JsonError) -> Self {
        Self::Json(e)
    }
}

pub fn parse_server_key_response(json: &[u8]) -> Result<MachinePublic, ControlError> {
    let mut r = JsonReader::new(json);
    r.expect_object()?;
    let mut first = true;
    let mut key = None;
    while let Some(k) = r.next_object_key(&mut first)? {
        match k {
            "publicKey" | "PublicKey" => {
                if !r.is_null() {
                    let s = r.raw_string()?;
                    key = Some(MachinePublic::parse_str(s).map_err(|_| ControlError::BadKey)?);
                }
            }
            _ => r.skip_value()?,
        }
    }
    key.ok_or(ControlError::MissingField)
}

pub struct RegisterParams<'a> {
    pub version: u16,
    pub node_key: NodePublic,
    pub auth_key: Option<&'a str>,
    pub followup: Option<&'a str>,
    pub hostname: &'a str,
    pub os: &'a str,
    pub ephemeral: bool,
}

pub fn encode_register_request(
    params: &RegisterParams<'_>,
    out: &mut [u8],
) -> Result<usize, ControlError> {
    let mut w = JsonWriter::new(out);
    w.begin_object()?;
    w.key("Version")?;
    w.u64_val(params.version as u64)?;

    let mut nk_buf = [0u8; 80];
    let nk_str = params.node_key.format_buf(&mut nk_buf).ok_or(ControlError::BufferTooSmall)?;
    w.key("NodeKey")?;
    w.str_val(nk_str)?;

    if let Some(ak) = params.auth_key {
        w.key("Auth")?;
        w.begin_object()?;
        w.key("AuthKey")?;
        w.str_val(ak)?;
        w.end_object()?;
    }

    if let Some(fu) = params.followup {
        w.key("Followup")?;
        w.str_val(fu)?;
    }

    if params.ephemeral {
        w.key("Ephemeral")?;
        w.bool_val(true)?;
    }

    w.key("Hostinfo")?;
    w.begin_object()?;
    w.key("Hostname")?;
    w.str_val(params.hostname)?;
    w.key("OS")?;
    w.str_val(params.os)?;
    w.end_object()?;

    w.end_object()?;
    Ok(w.finish())
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RegisterResponse {
    pub node_key_expired: bool,
    pub machine_authorized: bool,
    pub auth_url: String<256>,
    pub error: String<128>,
}

pub fn parse_register_response(json: &[u8]) -> Result<RegisterResponse, ControlError> {
    let mut r = JsonReader::new(json);
    r.expect_object()?;
    let mut first = true;
    let mut resp = RegisterResponse::default();
    while let Some(k) = r.next_object_key(&mut first)? {
        match k {
            "NodeKeyExpired" => resp.node_key_expired = r.read_bool()?,
            "MachineAuthorized" => resp.machine_authorized = r.read_bool()?,
            "AuthURL" => {
                if !r.is_null() {
                    resp.auth_url = r.read_string()?;
                }
            }
            "Error" => {
                if !r.is_null() {
                    resp.error = r.read_string()?;
                }
            }
            _ => r.skip_value()?,
        }
    }
    Ok(resp)
}

pub struct MapParams<'a> {
    pub version: u16,
    pub node_key: NodePublic,
    pub disco_key: DiscoPublic,
    pub endpoints: &'a [SocketAddr],
    pub stream: bool,
    pub omit_peers: bool,
    pub read_only: bool,
    pub hostname: &'a str,
    pub os: &'a str,
    pub preferred_derp: u16,
}

pub fn encode_map_request(params: &MapParams<'_>, out: &mut [u8]) -> Result<usize, ControlError> {
    let mut w = JsonWriter::new(out);
    w.begin_object()?;
    w.key("Version")?;
    w.u64_val(params.version as u64)?;
    w.key("Compress")?;
    w.str_val("")?;
    w.key("KeepAlive")?;
    w.bool_val(true)?;

    let mut kb = [0u8; 80];
    let nk = params.node_key.format_buf(&mut kb).ok_or(ControlError::BufferTooSmall)?;
    w.key("NodeKey")?;
    w.str_val(nk)?;

    let dk = params.disco_key.format_buf(&mut kb).ok_or(ControlError::BufferTooSmall)?;
    w.key("DiscoKey")?;
    w.str_val(dk)?;

    w.key("Stream")?;
    w.bool_val(params.stream)?;
    w.key("OmitPeers")?;
    w.bool_val(params.omit_peers)?;
    w.key("ReadOnly")?;
    w.bool_val(params.read_only)?;

    w.key("Endpoints")?;
    w.begin_array()?;
    for ep in params.endpoints {
        let mut s = String::<64>::new();
        let _ = write!(s, "{ep}");
        w.str_val(&s)?;
    }
    w.end_array()?;

    w.key("Hostinfo")?;
    w.begin_object()?;
    w.key("Hostname")?;
    w.str_val(params.hostname)?;
    w.key("OS")?;
    w.str_val(params.os)?;
    if params.preferred_derp != 0 {
        w.key("NetInfo")?;
        w.begin_object()?;
        w.key("PreferredDERP")?;
        w.u64_val(params.preferred_derp as u64)?;
        w.end_object()?;
    }
    w.end_object()?;

    w.end_object()?;
    Ok(w.finish())
}

pub fn parse_map_response<
    const MAX_PEERS: usize,
    const MAX_IPS: usize,
    const MAX_EPS: usize,
    const MAX_REGIONS: usize,
>(
    json: &[u8],
) -> Result<MapUpdate<MAX_PEERS, MAX_IPS, MAX_EPS, MAX_REGIONS>, ControlError> {
    let mut r = JsonReader::new(json);
    r.expect_object()?;
    let mut first = true;
    let mut out = MapUpdate::default();

    while let Some(k) = r.next_object_key(&mut first)? {
        match k {
            "KeepAlive" => {
                if !r.is_null() {
                    out.keep_alive = r.read_bool()?;
                }
            }
            "Node" => {
                if !r.is_null() {
                    out.self_node = Some(parse_self_node(&mut r)?);
                }
            }
            "Peers" => {
                if !r.is_null() {
                    out.has_full_peers = true;
                    parse_peer_array(&mut r, &mut out.peers)?;
                }
            }
            "PeersChanged" => {
                if !r.is_null() {
                    parse_peer_array(&mut r, &mut out.peers_changed)?;
                }
            }
            "PeersRemoved" => {
                if !r.is_null() {
                    r.expect_array()?;
                    let mut af = true;
                    while r.next_array_elem(&mut af)? {
                        let id = r.read_u64()?;
                        let _ = out.peers_removed.push(id);
                    }
                }
            }
            "PeersChangedPatch" => {
                if !r.is_null() {
                    r.expect_array()?;
                    let mut af = true;
                    while r.next_array_elem(&mut af)? {
                        if let Some(patch) = parse_peer_patch(&mut r)? {
                            let _ = out.peers_changed_patch.push(patch);
                        }
                    }
                }
            }
            "DERPMap" => {
                if !r.is_null() {
                    out.derp_map = Some(parse_derp_map(&mut r)?);
                }
            }
            _ => r.skip_value()?,
        }
    }
    Ok(out)
}

fn parse_self_node(r: &mut JsonReader<'_>) -> Result<SelfNode, ControlError> {
    r.expect_object()?;
    let mut first = true;
    let mut node = SelfNode::default();
    while let Some(k) = r.next_object_key(&mut first)? {
        match k {
            "ID" => node.id = r.read_u64()?,
            "Addresses" => {
                if !r.is_null() {
                    r.expect_array()?;
                    let mut af = true;
                    while r.next_array_elem(&mut af)? {
                        let s = r.raw_string()?;
                        if let Some(cidr) = parse_cidr(s) {
                            let _ = node.addresses.push(cidr);
                        }
                    }
                }
            }
            "HomeDERP" => {
                if !r.is_null() {
                    node.home_derp = r.read_u64()? as u16;
                }
            }
            "DERP" => {
                if !r.is_null() {
                    let s = r.raw_string()?;
                    if node.home_derp == 0
                        && let Some(reg) = parse_legacy_derp_region(s)
                    {
                        node.home_derp = reg;
                    }
                }
            }
            _ => r.skip_value()?,
        }
    }
    Ok(node)
}

fn parse_peer_array<const MAX_PEERS: usize, const MAX_IPS: usize, const MAX_EPS: usize>(
    r: &mut JsonReader<'_>,
    out: &mut Vec<PeerInfo<MAX_IPS, MAX_EPS>, MAX_PEERS>,
) -> Result<(), ControlError> {
    r.expect_array()?;
    let mut af = true;
    while r.next_array_elem(&mut af)? {
        let p = parse_peer_node(r)?;
        let _ = out.push(p);
    }
    Ok(())
}

fn parse_peer_node<const MAX_IPS: usize, const MAX_EPS: usize>(
    r: &mut JsonReader<'_>,
) -> Result<PeerInfo<MAX_IPS, MAX_EPS>, ControlError> {
    r.expect_object()?;
    let mut first = true;
    let mut peer = PeerInfo::default();
    let mut has_explicit_allowed = false;
    while let Some(k) = r.next_object_key(&mut first)? {
        match k {
            "ID" => peer.id = r.read_u64()?,
            "Key" => {
                if !r.is_null() {
                    let s = r.raw_string()?;
                    if let Ok(nk) = NodePublic::parse_str(s) {
                        peer.key = nk;
                    }
                }
            }
            "DiscoKey" => {
                if !r.is_null() {
                    let s = r.raw_string()?;
                    if let Ok(dk) = DiscoPublic::parse_str(s) {
                        peer.disco_key = Some(dk);
                    }
                }
            }
            "AllowedIPs" => {
                if !r.is_null() {
                    if !has_explicit_allowed {
                        peer.allowed_ips.clear();
                        has_explicit_allowed = true;
                    }
                    r.expect_array()?;
                    let mut af = true;
                    while r.next_array_elem(&mut af)? {
                        let s = r.raw_string()?;
                        if let Some(cidr) = parse_cidr(s) {
                            let _ = peer.allowed_ips.push(cidr);
                        }
                    }
                }
            }
            "Addresses" => {
                if !r.is_null() {
                    r.expect_array()?;
                    let mut af = true;
                    while r.next_array_elem(&mut af)? {
                        let s = r.raw_string()?;
                        if !has_explicit_allowed && let Some(cidr) = parse_cidr(s) {
                            let _ = peer.allowed_ips.push(cidr);
                        }
                    }
                }
            }
            "Endpoints" => {
                if !r.is_null() {
                    r.expect_array()?;
                    let mut af = true;
                    while r.next_array_elem(&mut af)? {
                        let s = r.raw_string()?;
                        if let Ok(ep) = s.parse::<SocketAddr>() {
                            let _ = peer.endpoints.push(ep);
                        }
                    }
                }
            }
            "HomeDERP" => {
                if !r.is_null() {
                    peer.home_derp = r.read_u64()? as u16;
                }
            }
            "DERP" => {
                if !r.is_null() {
                    let s = r.raw_string()?;
                    if peer.home_derp == 0
                        && let Some(reg) = parse_legacy_derp_region(s)
                    {
                        peer.home_derp = reg;
                    }
                }
            }
            _ => r.skip_value()?,
        }
    }
    Ok(peer)
}

fn parse_peer_patch<const MAX_EPS: usize>(
    r: &mut JsonReader<'_>,
) -> Result<Option<PeerPatch<MAX_EPS>>, ControlError> {
    if r.is_null() {
        return Ok(None);
    }
    r.expect_object()?;
    let mut first = true;
    let mut patch = PeerPatch::default();
    while let Some(k) = r.next_object_key(&mut first)? {
        match k {
            "NodeID" => patch.node_id = r.read_u64()?,
            "DERPRegion" => {
                if !r.is_null() {
                    patch.derp_region = Some(r.read_u64()? as u16);
                }
            }
            "Endpoints" => {
                if !r.is_null() {
                    r.expect_array()?;
                    let mut eps = Vec::new();
                    let mut af = true;
                    while r.next_array_elem(&mut af)? {
                        let s = r.raw_string()?;
                        if let Ok(ep) = s.parse::<SocketAddr>() {
                            let _ = eps.push(ep);
                        }
                    }
                    patch.endpoints = Some(eps);
                }
            }
            "DiscoKey" => {
                if !r.is_null() {
                    let s = r.raw_string()?;
                    if let Ok(dk) = DiscoPublic::parse_str(s) {
                        patch.disco_key = Some(dk);
                    }
                }
            }
            _ => r.skip_value()?,
        }
    }
    Ok(Some(patch))
}

fn parse_derp_map<const MAX_REGIONS: usize>(
    r: &mut JsonReader<'_>,
) -> Result<DerpMap<MAX_REGIONS>, ControlError> {
    r.expect_object()?;
    let mut first = true;
    let mut map = DerpMap::default();
    while let Some(k) = r.next_object_key(&mut first)? {
        if k == "Regions" && !r.is_null() {
            r.expect_object()?;
            let mut rf = true;
            while let Some(reg_key) = r.next_object_key(&mut rf)? {
                if r.is_null() {
                    continue;
                }
                let fallback_id = reg_key.parse::<u16>().unwrap_or(0);
                let mut reg = parse_derp_region(r)?;
                if reg.region_id == 0 {
                    reg.region_id = fallback_id;
                }
                if reg.region_id != 0 {
                    let _ = map.regions.push(reg);
                }
            }
        } else {
            r.skip_value()?;
        }
    }
    Ok(map)
}

fn parse_derp_region(r: &mut JsonReader<'_>) -> Result<DerpRegion, ControlError> {
    r.expect_object()?;
    let mut first = true;
    let mut reg = DerpRegion::default();
    let mut has_node = false;
    while let Some(k) = r.next_object_key(&mut first)? {
        match k {
            "RegionID" => reg.region_id = r.read_u64()? as u16,
            "Nodes" => {
                if !r.is_null() {
                    r.expect_array()?;
                    let mut nf = true;
                    while r.next_array_elem(&mut nf)? {
                        let node = parse_derp_node(r)?;
                        if !has_node || (reg.node.stun_only && !node.stun_only) {
                            reg.node = node;
                            has_node = true;
                        }
                    }
                }
            }
            _ => r.skip_value()?,
        }
    }
    Ok(reg)
}

fn parse_derp_node(r: &mut JsonReader<'_>) -> Result<DerpNode, ControlError> {
    r.expect_object()?;
    let mut first = true;
    let mut node = DerpNode::default();
    while let Some(k) = r.next_object_key(&mut first)? {
        match k {
            "HostName" => {
                if !r.is_null() {
                    node.host_name = r.read_string()?;
                }
            }
            "IPv4" => {
                if !r.is_null() {
                    let s = r.raw_string()?;
                    node.ipv4 = s.parse::<Ipv4Addr>().ok();
                }
            }
            "DERPPort" => {
                if !r.is_null() {
                    node.derp_port = r.read_u64()? as u16;
                }
            }
            "STUNPort" => {
                if !r.is_null() {
                    node.stun_port = r.read_i64()? as i32;
                }
            }
            "STUNOnly" => {
                if !r.is_null() {
                    node.stun_only = r.read_bool()?;
                }
            }
            "InsecureForTests" => {
                if !r.is_null() {
                    node.insecure_for_tests = r.read_bool()?;
                }
            }
            "CanPort80" => {
                if !r.is_null() {
                    node.can_port_80 = r.read_bool()?;
                }
            }
            _ => r.skip_value()?,
        }
    }
    Ok(node)
}

pub fn parse_cidr(s: &str) -> Option<AllowedIp> {
    let (ip_str, prefix_str) = s.split_once('/')?;
    let prefix = prefix_str.parse::<u8>().ok()?;
    match ip_str.parse::<IpAddr>().ok()? {
        IpAddr::V4(v4) => Some(AllowedIp::v4(v4, prefix)),
        IpAddr::V6(v6) => Some(AllowedIp::v6(v6, prefix)),
    }
}

fn parse_legacy_derp_region(s: &str) -> Option<u16> {
    let (_, port_str) = s.rsplit_once(':')?;
    port_str.parse::<u16>().ok()
}

pub fn parse_http_status_line(head: &[u8]) -> Option<u16> {
    let line_end = head.windows(2).position(|w| w == b"\r\n")?;
    let line = core::str::from_utf8(&head[..line_end]).ok()?;
    let mut parts = line.split_ascii_whitespace();
    let proto = parts.next()?;
    if !proto.starts_with("HTTP/1.") {
        return None;
    }
    parts.next()?.parse::<u16>().ok()
}

pub fn find_http_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

pub fn parse_content_length(head: &[u8]) -> Option<usize> {
    let text = core::str::from_utf8(head).ok()?;
    for line in text.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':')
            && k.eq_ignore_ascii_case("content-length")
        {
            return v.trim().parse::<usize>().ok();
        }
    }
    None
}

pub fn is_chunked_encoding(head: &[u8]) -> bool {
    let Ok(text) = core::str::from_utf8(head) else {
        return false;
    };
    for line in text.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':')
            && k.eq_ignore_ascii_case("transfer-encoding")
            && v.as_bytes().windows(7).any(|w| w.eq_ignore_ascii_case(b"chunked"))
        {
            return true;
        }
    }
    false
}

/// Decodes an HTTP/1.1 chunked body in place or into `out`. Returns `Some(written)` when complete.
pub fn decode_chunked(src: &[u8], out: &mut [u8]) -> Option<usize> {
    let mut pos = 0;
    let mut written = 0;
    loop {
        let crlf = src[pos..].windows(2).position(|w| w == b"\r\n")?;
        let size_line = core::str::from_utf8(&src[pos..pos + crlf]).ok()?;
        let hex = size_line.split(';').next()?.trim();
        let chunk_len = usize::from_str_radix(hex, 16).ok()?;
        pos += crlf + 2;
        if chunk_len == 0 {
            return Some(written);
        }
        if pos + chunk_len + 2 > src.len() || written + chunk_len > out.len() {
            return None;
        }
        out[written..written + chunk_len].copy_from_slice(&src[pos..pos + chunk_len]);
        written += chunk_len;
        pos += chunk_len + 2;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_real_headscale_map_response() {
        let json = br#"{
            "Node": {
                "ID": 1,
                "Addresses": ["100.64.0.1/32", "fd7a:115c:a1e0::1/128"],
                "DERP": "127.3.3.40:999"
            },
            "Peers": [
                {
                    "ID": 2,
                    "Key": "nodekey:0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
                    "DiscoKey": "discokey:201f1e1d1c1b1a191817161514131211100f0e0d0c0b0a090807060504030201",
                    "AllowedIPs": ["100.64.0.2/32"],
                    "Endpoints": ["192.168.1.20:41641"],
                    "HomeDERP": 999,
                    "Hostinfo": {"Hostname": "peer-b", "Services": []}
                }
            ],
            "DERPMap": {
                "Regions": {
                    "999": {
                        "RegionID": 999,
                        "RegionCode": "headscale",
                        "Nodes": [{
                            "Name": "999a",
                            "RegionID": 999,
                            "HostName": "127.0.0.1",
                            "IPv4": "127.0.0.1",
                            "DERPPort": 8443,
                            "STUNPort": 3478,
                            "InsecureForTests": true
                        }]
                    }
                }
            },
            "DNSConfig": {"Resolvers": [], "Domains": ["example.local"]},
            "PacketFilter": [{"SrcIPs": ["*"], "DstPorts": [{"IP": "*", "Ports": {"First": 0, "Last": 65535}}]}]
        }"#;

        let u = parse_map_response::<8, 4, 4, 4>(json).unwrap();
        let self_node = u.self_node.unwrap();
        assert_eq!(self_node.id, 1);
        assert_eq!(self_node.ipv4(), Some(Ipv4Addr::new(100, 64, 0, 1)));
        assert_eq!(self_node.home_derp, 999);
        assert!(u.has_full_peers);
        assert_eq!(u.peers.len(), 1);
        assert_eq!(u.peers[0].id, 2);
        assert_eq!(u.peers[0].home_derp, 999);
        assert_eq!(u.peers[0].endpoints[0], "192.168.1.20:41641".parse::<SocketAddr>().unwrap());
        let dm = u.derp_map.unwrap();
        assert_eq!(dm.regions.len(), 1);
        assert_eq!(dm.regions[0].region_id, 999);
        assert_eq!(dm.regions[0].node.derp_port, 8443);
        assert!(dm.regions[0].node.insecure_for_tests);
    }

    #[test]
    fn encodes_register_and_map_requests() {
        let mut buf = [0u8; 512];
        let n = encode_register_request(
            &RegisterParams {
                version: 130,
                node_key: NodePublic::from_bytes([0xab; 32]),
                auth_key: Some("tskey-auth-123"),
                followup: None,
                hostname: "sensor-01",
                os: "embedded",
                ephemeral: true,
            },
            &mut buf,
        )
        .unwrap();
        let s = core::str::from_utf8(&buf[..n]).unwrap();
        assert!(s.contains("\"Version\":130"));
        assert!(s.contains("\"AuthKey\":\"tskey-auth-123\""));
        assert!(s.contains("\"Hostname\":\"sensor-01\""));
    }
}
