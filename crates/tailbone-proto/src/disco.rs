use crate::key::DiscoPublic;
use crate::key::NodePublic;
use crate::nacl::NONCE_LEN;
use crate::nacl::SharedKey;
use crate::nacl::TAG_LEN;
use core::net::IpAddr;
use core::net::Ipv4Addr;
use core::net::Ipv6Addr;
use core::net::SocketAddr;
use heapless::Vec;
use wg_proto::Random;

pub const MAGIC: &[u8; 6] = b"TS\xf0\x9f\x92\xac";
pub const HEADER_LEN: usize = MAGIC.len() + 32 + NONCE_LEN;

const TYPE_PING: u8 = 0x01;
const TYPE_PONG: u8 = 0x02;
const TYPE_CALL_ME_MAYBE: u8 = 0x03;
const VERSION: u8 = 0;

pub type TxId = [u8; 12];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message<const MAX_EPS: usize = 8> {
    Ping { txid: TxId, node_key: Option<NodePublic> },
    Pong { txid: TxId, src: SocketAddr },
    CallMeMaybe { endpoints: Vec<SocketAddr, MAX_EPS> },
}

pub fn looks_like_disco(buf: &[u8]) -> bool {
    buf.len() >= HEADER_LEN + TAG_LEN + 2 && &buf[..MAGIC.len()] == MAGIC
}

pub fn sender_key(buf: &[u8]) -> Option<DiscoPublic> {
    if !looks_like_disco(buf) {
        return None;
    }
    let mut k = [0u8; 32];
    k.copy_from_slice(&buf[MAGIC.len()..MAGIC.len() + 32]);
    Some(DiscoPublic::from_bytes(k))
}

pub fn seal<const MAX_EPS: usize>(
    shared: &SharedKey,
    our_disco_pub: &DiscoPublic,
    msg: &Message<MAX_EPS>,
    rng: &mut impl Random,
    out: &mut [u8],
) -> Option<usize> {
    let mut pt = [0u8; 2 + 18 * 16];
    let pt_len = encode_payload(msg, &mut pt)?;
    let total = HEADER_LEN + TAG_LEN + pt_len;
    if out.len() < total {
        return None;
    }
    let mut nonce = [0u8; NONCE_LEN];
    rng.fill_bytes(&mut nonce);

    out[..MAGIC.len()].copy_from_slice(MAGIC);
    out[MAGIC.len()..MAGIC.len() + 32].copy_from_slice(our_disco_pub.as_bytes());
    out[MAGIC.len() + 32..HEADER_LEN].copy_from_slice(&nonce);

    shared.seal(&nonce, &pt[..pt_len], &mut out[HEADER_LEN..])?;
    Some(total)
}

pub fn open<const MAX_EPS: usize>(
    shared: &SharedKey,
    packet: &[u8],
) -> Option<(DiscoPublic, Message<MAX_EPS>)> {
    let sender = sender_key(packet)?;
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&packet[MAGIC.len() + 32..HEADER_LEN]);
    let ct = &packet[HEADER_LEN..];
    let mut pt = [0u8; 512];
    let pt_len = shared.open(&nonce, ct, &mut pt).ok()?;
    let msg = decode_payload(&pt[..pt_len])?;
    Some((sender, msg))
}

fn encode_payload<const MAX_EPS: usize>(msg: &Message<MAX_EPS>, out: &mut [u8]) -> Option<usize> {
    match msg {
        Message::Ping { txid, node_key } => {
            let need = 2 + 12 + if node_key.is_some() { 32 } else { 0 };
            if out.len() < need {
                return None;
            }
            out[0] = TYPE_PING;
            out[1] = VERSION;
            out[2..14].copy_from_slice(txid);
            if let Some(nk) = node_key {
                out[14..46].copy_from_slice(nk.as_bytes());
            }
            Some(need)
        }
        Message::Pong { txid, src } => {
            let need = 2 + 12 + 18;
            if out.len() < need {
                return None;
            }
            out[0] = TYPE_PONG;
            out[1] = VERSION;
            out[2..14].copy_from_slice(txid);
            write_addr(*src, &mut out[14..32]);
            Some(need)
        }
        Message::CallMeMaybe { endpoints } => {
            let need = 2 + endpoints.len() * 18;
            if out.len() < need {
                return None;
            }
            out[0] = TYPE_CALL_ME_MAYBE;
            out[1] = VERSION;
            let mut pos = 2;
            for &ep in endpoints {
                write_addr(ep, &mut out[pos..pos + 18]);
                pos += 18;
            }
            Some(need)
        }
    }
}

fn decode_payload<const MAX_EPS: usize>(p: &[u8]) -> Option<Message<MAX_EPS>> {
    if p.len() < 2 || p[1] != VERSION {
        return None;
    }
    let d = &p[2..];
    match p[0] {
        TYPE_PING => {
            if d.len() < 12 {
                return None;
            }
            let mut txid = [0u8; 12];
            txid.copy_from_slice(&d[..12]);
            let node_key = if d.len() >= 44 {
                let mut k = [0u8; 32];
                k.copy_from_slice(&d[12..44]);
                if k == [0u8; 32] { None } else { Some(NodePublic::from_bytes(k)) }
            } else {
                None
            };
            Some(Message::Ping { txid, node_key })
        }
        TYPE_PONG => {
            if d.len() < 30 {
                return None;
            }
            let mut txid = [0u8; 12];
            txid.copy_from_slice(&d[..12]);
            let src = read_addr(&d[12..30]);
            Some(Message::Pong { txid, src })
        }
        TYPE_CALL_ME_MAYBE => {
            let mut endpoints = Vec::new();
            let mut pos = 0;
            while pos + 18 <= d.len() {
                let _ = endpoints.push(read_addr(&d[pos..pos + 18]));
                pos += 18;
            }
            Some(Message::CallMeMaybe { endpoints })
        }
        _ => None,
    }
}

fn write_addr(addr: SocketAddr, out: &mut [u8]) {
    let ip16 = match addr.ip() {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    };
    out[..16].copy_from_slice(&ip16);
    out[16..18].copy_from_slice(&addr.port().to_be_bytes());
}

fn read_addr(b: &[u8]) -> SocketAddr {
    let mut octets = [0u8; 16];
    octets.copy_from_slice(&b[..16]);
    let port = u16::from_be_bytes([b[16], b[17]]);
    let v6 = Ipv6Addr::from(octets);
    let ip = match v6.to_ipv4_mapped() {
        Some(v4) => IpAddr::V4(v4),
        None => IpAddr::V6(v6),
    };
    SocketAddr::new(ip, port)
}

pub fn v4_addr(a: u8, b: u8, c: u8, d: u8, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(a, b, c, d)), port)
}

#[cfg(all(test, feature = "software-crypto"))]
mod tests {
    use super::*;
    use crate::key::DiscoPrivate;
    use wg_proto::SoftwareCrypto;

    struct DummyRng(u8);
    impl Random for DummyRng {
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), wg_proto::RandomError> {
            for b in dest {
                *b = self.0;
                self.0 = self.0.wrapping_add(1);
            }
            Ok(())
        }
    }

    #[test]
    fn disco_ping_pong_cmm_round_trip() {
        let mut crypto = SoftwareCrypto;
        let mut rng = DummyRng(7);
        let a_priv = DiscoPrivate::from_bytes([0x11; 32]);
        let b_priv = DiscoPrivate::from_bytes([0x22; 32]);
        let a_pub = a_priv.public(&mut crypto);
        let b_pub = b_priv.public(&mut crypto);

        let a_shared =
            SharedKey::precompute(&mut crypto, a_priv.as_bytes(), b_pub.as_bytes()).unwrap();
        let b_shared =
            SharedKey::precompute(&mut crypto, b_priv.as_bytes(), a_pub.as_bytes()).unwrap();

        let mut buf = [0u8; 256];
        let ping: Message<8> =
            Message::Ping { txid: [0xaa; 12], node_key: Some(NodePublic::from_bytes([0x55; 32])) };
        let n = seal(&a_shared, &a_pub, &ping, &mut rng, &mut buf).unwrap();
        let (sender, decoded) = open::<8>(&b_shared, &buf[..n]).unwrap();
        assert_eq!(sender, a_pub);
        assert_eq!(decoded, ping);

        let pong: Message<8> =
            Message::Pong { txid: [0xaa; 12], src: v4_addr(192, 168, 1, 5, 41641) };
        let n = seal(&b_shared, &b_pub, &pong, &mut rng, &mut buf).unwrap();
        let (_, decoded) = open::<8>(&a_shared, &buf[..n]).unwrap();
        assert_eq!(decoded, pong);

        let mut eps = Vec::new();
        eps.push(v4_addr(10, 0, 0, 1, 1234)).unwrap();
        let cmm: Message<8> = Message::CallMeMaybe { endpoints: eps };
        let n = seal(&a_shared, &a_pub, &cmm, &mut rng, &mut buf).unwrap();
        let (_, decoded) = open::<8>(&b_shared, &buf[..n]).unwrap();
        assert_eq!(decoded, cmm);
    }
}
