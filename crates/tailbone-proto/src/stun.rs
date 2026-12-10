use core::net::IpAddr;
use core::net::Ipv4Addr;
use core::net::Ipv6Addr;
use core::net::SocketAddr;

pub const BINDING_REQUEST_LEN: usize = 20;
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_RESPONSE: u16 = 0x0101;
const MAGIC_COOKIE: u32 = 0x2112_a442;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

pub type TxId = [u8; 12];

pub fn is_stun_packet(buf: &[u8]) -> bool {
    buf.len() >= 20
        && (buf[0] & 0xc0) == 0
        && u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]) == MAGIC_COOKIE
}

pub fn build_binding_request(txid: TxId) -> [u8; BINDING_REQUEST_LEN] {
    let mut buf = [0u8; BINDING_REQUEST_LEN];
    buf[0..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
    buf[2..4].copy_from_slice(&0u16.to_be_bytes());
    buf[4..8].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
    buf[8..20].copy_from_slice(&txid);
    buf
}

pub fn parse_binding_response(buf: &[u8]) -> Option<(TxId, SocketAddr)> {
    if !is_stun_packet(buf) {
        return None;
    }
    let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
    if msg_type != BINDING_RESPONSE {
        return None;
    }
    let msg_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    if 20 + msg_len > buf.len() {
        return None;
    }
    let mut txid = [0u8; 12];
    txid.copy_from_slice(&buf[8..20]);

    let mut pos = 20;
    let end = 20 + msg_len;
    let mut mapped_fallback = None;
    while pos + 4 <= end {
        let attr_type = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let attr_len = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
        pos += 4;
        if pos + attr_len > end {
            break;
        }
        let val = &buf[pos..pos + attr_len];
        match attr_type {
            ATTR_XOR_MAPPED_ADDRESS => {
                if let Some(addr) = parse_addr_attr(val, Some(&txid)) {
                    return Some((txid, addr));
                }
            }
            ATTR_MAPPED_ADDRESS if mapped_fallback.is_none() => {
                mapped_fallback = parse_addr_attr(val, None);
            }
            _ => {}
        }
        let padded = (attr_len + 3) & !3;
        pos = pos.saturating_add(padded);
    }
    mapped_fallback.map(|addr| (txid, addr))
}

fn parse_addr_attr(val: &[u8], xor_txid: Option<&TxId>) -> Option<SocketAddr> {
    if val.len() < 4 {
        return None;
    }
    let family = val[1];
    let mut port = u16::from_be_bytes([val[2], val[3]]);
    if xor_txid.is_some() {
        port ^= (MAGIC_COOKIE >> 16) as u16;
    }
    match family {
        0x01 if val.len() >= 8 => {
            let mut octets = [val[4], val[5], val[6], val[7]];
            if xor_txid.is_some() {
                let cookie = MAGIC_COOKIE.to_be_bytes();
                for i in 0..4 {
                    octets[i] ^= cookie[i];
                }
            }
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), port))
        }
        0x02 if val.len() >= 20 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&val[4..20]);
            if let Some(txid) = xor_txid {
                let cookie = MAGIC_COOKIE.to_be_bytes();
                for i in 0..4 {
                    octets[i] ^= cookie[i];
                }
                for i in 0..12 {
                    octets[4 + i] ^= txid[i];
                }
            }
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stun_request_and_xor_mapped_v4() {
        let txid = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let req = build_binding_request(txid);
        assert!(is_stun_packet(&req));
        assert_eq!(&req[8..20], &txid);

        let ip = [203u8, 0, 113, 42];
        let port = 51820u16;
        let cookie = MAGIC_COOKIE.to_be_bytes();
        let xport = (port ^ (MAGIC_COOKIE >> 16) as u16).to_be_bytes();
        let xip = [ip[0] ^ cookie[0], ip[1] ^ cookie[1], ip[2] ^ cookie[2], ip[3] ^ cookie[3]];

        let mut resp = [0u8; 32];
        resp[0..2].copy_from_slice(&BINDING_RESPONSE.to_be_bytes());
        resp[2..4].copy_from_slice(&12u16.to_be_bytes());
        resp[4..8].copy_from_slice(&cookie);
        resp[8..20].copy_from_slice(&txid);
        resp[20..22].copy_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
        resp[22..24].copy_from_slice(&8u16.to_be_bytes());
        resp[25] = 0x01;
        resp[26..28].copy_from_slice(&xport);
        resp[28..32].copy_from_slice(&xip);

        let (got_tx, got_addr) = parse_binding_response(&resp).unwrap();
        assert_eq!(got_tx, txid);
        assert_eq!(got_addr, SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port));
    }
}
