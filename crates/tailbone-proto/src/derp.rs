use crate::key::NodePrivate;
use crate::key::NodePublic;
use crate::nacl::NONCE_LEN;
use crate::nacl::SharedKey;
use crate::nacl::TAG_LEN;
use core::fmt::Write as _;
use tailbone_json::JsonWriter;
use wg_proto::Crypto;
use wg_proto::CryptoError;
use wg_proto::Random;

pub const MAGIC: &[u8; 8] = b"DERP\xf0\x9f\x94\x91";
pub const PROTOCOL_VERSION: u64 = 2;
pub const FRAME_HEADER_LEN: usize = 5;

pub const FRAME_SERVER_KEY: u8 = 0x01;
pub const FRAME_CLIENT_INFO: u8 = 0x02;
pub const FRAME_SERVER_INFO: u8 = 0x03;
pub const FRAME_SEND_PACKET: u8 = 0x04;
pub const FRAME_RECV_PACKET: u8 = 0x05;
pub const FRAME_KEEP_ALIVE: u8 = 0x06;
pub const FRAME_NOTE_PREFERRED: u8 = 0x07;
pub const FRAME_PEER_GONE: u8 = 0x08;
pub const FRAME_PEER_PRESENT: u8 = 0x09;
pub const FRAME_PING: u8 = 0x12;
pub const FRAME_PONG: u8 = 0x13;
pub const FRAME_HEALTH: u8 = 0x14;
pub const FRAME_RESTARTING: u8 = 0x15;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DerpError {
    BufferTooSmall,
    UpgradeFailed(u16),
    BadHttpResponse,
    BadGreeting,
    BadFrameType(u8),
    FrameTooLarge,
    Crypto(CryptoError),
}

impl From<CryptoError> for DerpError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

pub fn write_upgrade_request(host: &str, out: &mut [u8]) -> Option<usize> {
    let mut s = heapless::String::<256>::new();
    write!(s, "GET /derp HTTP/1.1\r\nHost: {host}\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n")
        .ok()?;
    if out.len() < s.len() {
        return None;
    }
    out[..s.len()].copy_from_slice(s.as_bytes());
    Some(s.len())
}

pub fn encode_frame_header(frame_type: u8, payload_len: u32) -> [u8; FRAME_HEADER_LEN] {
    let mut out = [0u8; FRAME_HEADER_LEN];
    out[0] = frame_type;
    out[1..5].copy_from_slice(&payload_len.to_be_bytes());
    out
}

pub fn decode_frame_header(hdr: &[u8; FRAME_HEADER_LEN]) -> (u8, u32) {
    (hdr[0], u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]))
}

pub fn parse_server_key(payload: &[u8]) -> Result<[u8; 32], DerpError> {
    if payload.len() < MAGIC.len() + 32 || &payload[..MAGIC.len()] != MAGIC {
        return Err(DerpError::BadGreeting);
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&payload[MAGIC.len()..MAGIC.len() + 32]);
    Ok(key)
}

pub fn build_client_info<C: Crypto>(
    crypto: &mut C,
    rng: &mut impl Random,
    node_priv: &NodePrivate,
    server_pub: &[u8; 32],
    out: &mut [u8],
) -> Result<(SharedKey, usize), DerpError> {
    let node_pub = node_priv.public(crypto);
    let shared = SharedKey::precompute(crypto, node_priv.as_bytes(), server_pub)?;

    let mut json_buf = [0u8; 64];
    let mut w = JsonWriter::new(&mut json_buf);
    let _ = w.begin_object();
    let _ = w.key("version");
    let _ = w.u64_val(PROTOCOL_VERSION);
    let _ = w.end_object();
    let json_len = w.finish();

    let payload_len = 32 + NONCE_LEN + TAG_LEN + json_len;
    let total = FRAME_HEADER_LEN + payload_len;
    if out.len() < total {
        return Err(DerpError::BufferTooSmall);
    }

    let mut nonce = [0u8; NONCE_LEN];
    rng.fill_bytes(&mut nonce);

    out[..FRAME_HEADER_LEN]
        .copy_from_slice(&encode_frame_header(FRAME_CLIENT_INFO, payload_len as u32));
    out[FRAME_HEADER_LEN..FRAME_HEADER_LEN + 32].copy_from_slice(node_pub.as_bytes());
    out[FRAME_HEADER_LEN + 32..FRAME_HEADER_LEN + 32 + NONCE_LEN].copy_from_slice(&nonce);
    shared
        .seal(&nonce, &json_buf[..json_len], &mut out[FRAME_HEADER_LEN + 32 + NONCE_LEN..total])
        .ok_or(DerpError::BufferTooSmall)?;

    Ok((shared, total))
}

pub fn verify_server_info(shared: &SharedKey, payload: &[u8]) -> Result<(), DerpError> {
    if payload.len() < NONCE_LEN + TAG_LEN {
        return Err(DerpError::BadGreeting);
    }
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&payload[..NONCE_LEN]);
    let mut pt = [0u8; 512];
    let ct = &payload[NONCE_LEN..];
    if ct.len() - TAG_LEN > pt.len() {
        return Err(DerpError::FrameTooLarge);
    }
    shared.open(&nonce, ct, &mut pt)?;
    Ok(())
}

pub fn encode_note_preferred(preferred: bool) -> [u8; FRAME_HEADER_LEN + 1] {
    let mut out = [0u8; FRAME_HEADER_LEN + 1];
    out[..FRAME_HEADER_LEN].copy_from_slice(&encode_frame_header(FRAME_NOTE_PREFERRED, 1));
    out[FRAME_HEADER_LEN] = u8::from(preferred);
    out
}

pub fn encode_pong(data: &[u8; 8]) -> [u8; FRAME_HEADER_LEN + 8] {
    let mut out = [0u8; FRAME_HEADER_LEN + 8];
    out[..FRAME_HEADER_LEN].copy_from_slice(&encode_frame_header(FRAME_PONG, 8));
    out[FRAME_HEADER_LEN..].copy_from_slice(data);
    out
}

pub fn encode_send_packet_header(dst: &NodePublic, data_len: usize) -> [u8; FRAME_HEADER_LEN + 32] {
    let mut out = [0u8; FRAME_HEADER_LEN + 32];
    let payload_len = (32 + data_len) as u32;
    out[..FRAME_HEADER_LEN].copy_from_slice(&encode_frame_header(FRAME_SEND_PACKET, payload_len));
    out[FRAME_HEADER_LEN..].copy_from_slice(dst.as_bytes());
    out
}

#[cfg(all(test, feature = "software-crypto"))]
mod tests {
    use super::*;
    use wg_proto::SoftwareCrypto;

    struct DummyRng(u8);
    impl Random for DummyRng {
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), wg_proto::RandomError> {
            for b in dest {
                *b = self.0;
                self.0 = self.0.wrapping_add(3);
            }
            Ok(())
        }
    }

    #[test]
    fn client_info_and_server_info_round_trip() {
        let mut crypto = SoftwareCrypto;
        let mut rng = DummyRng(1);
        let srv_priv = NodePrivate::generate(&mut rng);
        let srv_pub = srv_priv.public(&mut crypto);
        let cli_priv = NodePrivate::generate(&mut rng);

        let mut frame = [0u8; 256];
        let (cli_shared, n) =
            build_client_info(&mut crypto, &mut rng, &cli_priv, srv_pub.as_bytes(), &mut frame)
                .unwrap();
        let (ft, len) = decode_frame_header(frame[..5].try_into().unwrap());
        assert_eq!(ft, FRAME_CLIENT_INFO);
        assert_eq!(len as usize + 5, n);

        let mut cli_pub = [0u8; 32];
        cli_pub.copy_from_slice(&frame[5..37]);
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&frame[37..61]);
        let srv_shared = SharedKey::precompute(&mut crypto, srv_priv.as_bytes(), &cli_pub).unwrap();
        let mut pt = [0u8; 64];
        let pt_len = srv_shared.open(&nonce, &frame[61..n], &mut pt).unwrap();
        assert_eq!(&pt[..pt_len], br#"{"version":2}"#);

        let mut sinfo = [0u8; 128];
        let snonce = [0x99u8; 24];
        sinfo[..24].copy_from_slice(&snonce);
        let ct_len = srv_shared.seal(&snonce, br#"{"version":2}"#, &mut sinfo[24..]).unwrap();
        verify_server_info(&cli_shared, &sinfo[..24 + ct_len]).unwrap();
    }
}
