use crate::key::MachinePrivate;
use crate::key::MachinePublic;
use core::fmt::Write as _;
use wg_proto::Crypto;
use wg_proto::CryptoError;
use wg_proto::Random;
use zeroize::Zeroize;

pub const INITIATION_SIZE: usize = 101;
pub const RESPONSE_SIZE: usize = 51;
pub const HEADER_LEN: usize = 3;
pub const INITIATION_HEADER_LEN: usize = 5;
pub const MAX_MESSAGE_SIZE: usize = 4096;
pub const MAX_CIPHERTEXT_SIZE: usize = MAX_MESSAGE_SIZE - HEADER_LEN;
pub const MAX_PLAINTEXT_SIZE: usize = MAX_CIPHERTEXT_SIZE - 16;

pub const MSG_INITIATION: u8 = 1;
pub const MSG_RESPONSE: u8 = 2;
pub const MSG_ERROR: u8 = 3;
pub const MSG_RECORD: u8 = 4;

pub const EARLY_NOISE_MAGIC: &[u8; 5] = b"\xff\xff\xffTS";
pub const UPGRADE_HEADER_VALUE: &str = "tailscale-control-protocol";
pub const HANDSHAKE_HEADER_NAME: &str = "X-Tailscale-Handshake";

const PROTOCOL_NAME: &[u8] = b"Noise_IK_25519_ChaChaPoly_BLAKE2s";
const PROLOGUE_PREFIX: &str = "Tailscale Control Protocol v";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoiseError {
    Crypto(CryptoError),
    BadMessageType(u8),
    BadLength,
    BufferTooSmall,
    CipherExhausted,
    ServerError,
}

impl From<CryptoError> for NoiseError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

struct SymState {
    h: [u8; 32],
    ck: [u8; 32],
}

impl Drop for SymState {
    fn drop(&mut self) {
        self.h.zeroize();
        self.ck.zeroize();
    }
}

impl SymState {
    fn init<C: Crypto>(crypto: &mut C) -> Self {
        let h = crypto.blake2s_256(&[PROTOCOL_NAME]);
        Self { h, ck: h }
    }

    fn mix_hash<C: Crypto>(&mut self, crypto: &mut C, data: &[u8]) {
        self.h = crypto.blake2s_256(&[&self.h, data]);
    }

    fn mix_dh<C: Crypto>(
        &mut self,
        crypto: &mut C,
        priv_key: &[u8; 32],
        pub_key: &[u8; 32],
    ) -> Result<[u8; 32], NoiseError> {
        let mut shared = crypto.dh(priv_key, pub_key)?;
        let (ck, k) = hkdf2(crypto, &self.ck, &shared)?;
        shared.zeroize();
        self.ck = ck;
        Ok(k)
    }

    fn encrypt_and_hash<C: Crypto>(
        &mut self,
        crypto: &mut C,
        key: &[u8; 32],
        plaintext: &[u8],
        out: &mut [u8],
    ) -> Result<(), NoiseError> {
        let pt_len = plaintext.len();
        out[..pt_len].copy_from_slice(plaintext);
        let tag = crypto.aead_encrypt_in_place(key, &[0u8; 12], &self.h, &mut out[..pt_len])?;
        out[pt_len..pt_len + 16].copy_from_slice(&tag);
        self.mix_hash(crypto, &out[..pt_len + 16]);
        Ok(())
    }

    fn decrypt_and_hash<C: Crypto>(
        &mut self,
        crypto: &mut C,
        key: &[u8; 32],
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<(), NoiseError> {
        let pt_len = ciphertext.len().checked_sub(16).ok_or(NoiseError::BadLength)?;
        out[..pt_len].copy_from_slice(&ciphertext[..pt_len]);
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&ciphertext[pt_len..]);
        crypto.aead_decrypt_in_place(key, &[0u8; 12], &self.h, &mut out[..pt_len], &tag)?;
        self.mix_hash(crypto, ciphertext);
        Ok(())
    }

    fn split<C: Crypto>(&self, crypto: &mut C) -> Result<([u8; 32], [u8; 32]), NoiseError> {
        hkdf2(crypto, &self.ck, &[])
    }
}

pub struct HandshakeClient {
    state: SymState,
    machine_priv: MachinePrivate,
    eph_priv: MachinePrivate,
    server_pub: MachinePublic,
    protocol_version: u16,
}

impl HandshakeClient {
    pub fn initiate<C: Crypto>(
        crypto: &mut C,
        rng: &mut impl Random,
        machine_priv: MachinePrivate,
        server_pub: MachinePublic,
        protocol_version: u16,
    ) -> Result<(Self, [u8; INITIATION_SIZE]), NoiseError> {
        let mut state = SymState::init(crypto);
        let mut prologue = heapless::String::<40>::new();
        let _ = write!(prologue, "{PROLOGUE_PREFIX}{protocol_version}");
        state.mix_hash(crypto, prologue.as_bytes());
        state.mix_hash(crypto, server_pub.as_bytes());

        let mut init = [0u8; INITIATION_SIZE];
        init[0..2].copy_from_slice(&protocol_version.to_be_bytes());
        init[2] = MSG_INITIATION;
        init[3..5].copy_from_slice(&96u16.to_be_bytes());

        let eph_priv = MachinePrivate::generate(rng);
        let eph_pub = eph_priv.public(crypto);
        init[5..37].copy_from_slice(eph_pub.as_bytes());
        state.mix_hash(crypto, eph_pub.as_bytes());

        let mut k = state.mix_dh(crypto, eph_priv.as_bytes(), server_pub.as_bytes())?;
        let machine_pub = machine_priv.public(crypto);
        state.encrypt_and_hash(crypto, &k, machine_pub.as_bytes(), &mut init[37..85])?;
        k.zeroize();

        let mut k = state.mix_dh(crypto, machine_priv.as_bytes(), server_pub.as_bytes())?;
        state.encrypt_and_hash(crypto, &k, &[], &mut init[85..101])?;
        k.zeroize();

        Ok((Self { state, machine_priv, eph_priv, server_pub, protocol_version }, init))
    }

    pub fn finish<C: Crypto>(
        mut self,
        crypto: &mut C,
        resp: &[u8; RESPONSE_SIZE],
    ) -> Result<NoiseSession, NoiseError> {
        if resp[0] != MSG_RESPONSE {
            return Err(NoiseError::BadMessageType(resp[0]));
        }
        let len = u16::from_be_bytes([resp[1], resp[2]]) as usize;
        if len != 48 {
            return Err(NoiseError::BadLength);
        }

        let mut server_eph = [0u8; 32];
        server_eph.copy_from_slice(&resp[3..35]);
        self.state.mix_hash(crypto, &server_eph);

        let mut k = self.state.mix_dh(crypto, self.eph_priv.as_bytes(), &server_eph)?;
        k.zeroize();

        let mut k = self.state.mix_dh(crypto, self.machine_priv.as_bytes(), &server_eph)?;
        let mut empty = [];
        let res = self.state.decrypt_and_hash(crypto, &k, &resp[35..51], &mut empty);
        k.zeroize();
        res?;

        let (tx_key, rx_key) = self.state.split(crypto)?;
        Ok(NoiseSession {
            tx_key,
            rx_key,
            tx_nonce: 0,
            rx_nonce: 0,
            handshake_hash: self.state.h,
            peer: self.server_pub,
            protocol_version: self.protocol_version,
        })
    }
}

pub struct NoiseSession {
    tx_key: [u8; 32],
    rx_key: [u8; 32],
    tx_nonce: u64,
    rx_nonce: u64,
    handshake_hash: [u8; 32],
    peer: MachinePublic,
    protocol_version: u16,
}

impl Drop for NoiseSession {
    fn drop(&mut self) {
        self.tx_key.zeroize();
        self.rx_key.zeroize();
    }
}

impl NoiseSession {
    pub fn handshake_hash(&self) -> &[u8; 32] {
        &self.handshake_hash
    }

    pub fn peer(&self) -> MachinePublic {
        self.peer
    }

    pub fn protocol_version(&self) -> u16 {
        self.protocol_version
    }

    /// Encrypts `plaintext` (len <= MAX_PLAINTEXT_SIZE) into `out` as a complete Noise record frame.
    pub fn encrypt_frame<C: Crypto>(
        &mut self,
        crypto: &mut C,
        plaintext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, NoiseError> {
        if plaintext.len() > MAX_PLAINTEXT_SIZE {
            return Err(NoiseError::BadLength);
        }
        let ct_len = plaintext.len() + 16;
        let total = HEADER_LEN + ct_len;
        if out.len() < total {
            return Err(NoiseError::BufferTooSmall);
        }
        if self.tx_nonce == u64::MAX {
            return Err(NoiseError::CipherExhausted);
        }
        let nonce = be_nonce(self.tx_nonce);
        self.tx_nonce += 1;

        out[0] = MSG_RECORD;
        out[1..3].copy_from_slice(&(ct_len as u16).to_be_bytes());
        out[HEADER_LEN..HEADER_LEN + plaintext.len()].copy_from_slice(plaintext);
        let tag = crypto.aead_encrypt_in_place(
            &self.tx_key,
            &nonce,
            &[],
            &mut out[HEADER_LEN..HEADER_LEN + plaintext.len()],
        )?;
        out[HEADER_LEN + plaintext.len()..total].copy_from_slice(&tag);
        Ok(total)
    }

    /// Decrypts a Noise record payload (after the 3-byte header) in place, returning plaintext length.
    pub fn decrypt_payload_in_place<C: Crypto>(
        &mut self,
        crypto: &mut C,
        payload: &mut [u8],
    ) -> Result<usize, NoiseError> {
        if payload.len() < 16 || payload.len() > MAX_CIPHERTEXT_SIZE {
            return Err(NoiseError::BadLength);
        }
        if self.rx_nonce == u64::MAX {
            return Err(NoiseError::CipherExhausted);
        }
        let nonce = be_nonce(self.rx_nonce);
        self.rx_nonce += 1;

        let pt_len = payload.len() - 16;
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&payload[pt_len..]);
        crypto.aead_decrypt_in_place(&self.rx_key, &nonce, &[], &mut payload[..pt_len], &tag)?;
        Ok(pt_len)
    }
}

#[inline]
fn be_nonce(counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..12].copy_from_slice(&counter.to_be_bytes());
    n
}

fn hmac_blake2s<C: Crypto>(
    crypto: &mut C,
    key: &[u8],
    inputs: &[&[u8]],
) -> Result<[u8; 32], NoiseError> {
    const BLOCK: usize = 64;
    const MAX_INPUTS: usize = 8;
    if inputs.len() > MAX_INPUTS {
        return Err(NoiseError::BadLength);
    }
    let mut kb = [0u8; BLOCK];
    if key.len() <= BLOCK {
        kb[..key.len()].copy_from_slice(key);
    } else {
        kb[..32].copy_from_slice(&crypto.blake2s_256(&[key]));
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= kb[i];
        opad[i] ^= kb[i];
    }
    let mut inner: [&[u8]; MAX_INPUTS + 1] = [&[]; MAX_INPUTS + 1];
    inner[0] = &ipad;
    for (i, s) in inputs.iter().enumerate() {
        inner[i + 1] = s;
    }
    let h1 = crypto.blake2s_256(&inner[..inputs.len() + 1]);
    let out = crypto.blake2s_256(&[&opad, &h1]);
    kb.zeroize();
    ipad.zeroize();
    opad.zeroize();
    Ok(out)
}

fn hkdf2<C: Crypto>(
    crypto: &mut C,
    salt: &[u8; 32],
    ikm: &[u8],
) -> Result<([u8; 32], [u8; 32]), NoiseError> {
    let mut prk = hmac_blake2s(crypto, salt, &[ikm])?;
    let t1 = hmac_blake2s(crypto, &prk, &[&[0x01]])?;
    let t2 = hmac_blake2s(crypto, &prk, &[&t1, &[0x02]])?;
    prk.zeroize();
    Ok((t1, t2))
}

pub fn base64_encode<'a>(input: &[u8], out: &'a mut [u8]) -> Option<&'a str> {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let needed = input.len().div_ceil(3) * 4;
    if out.len() < needed {
        return None;
    }
    let mut o = 0;
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let v = (b0 << 16) | (b1 << 8) | b2;
        out[o] = TBL[((v >> 18) & 0x3f) as usize];
        out[o + 1] = TBL[((v >> 12) & 0x3f) as usize];
        out[o + 2] = if chunk.len() > 1 { TBL[((v >> 6) & 0x3f) as usize] } else { b'=' };
        out[o + 3] = if chunk.len() > 2 { TBL[(v & 0x3f) as usize] } else { b'=' };
        o += 4;
    }
    core::str::from_utf8(&out[..o]).ok()
}

#[cfg(all(test, feature = "software-crypto"))]
mod tests {
    use super::*;
    use wg_proto::SoftwareCrypto;

    struct DummyRng(u64);
    impl Random for DummyRng {
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), wg_proto::RandomError> {
            for b in dest {
                self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
                *b = (self.0 >> 32) as u8;
            }
            Ok(())
        }
    }

    fn server_accept<C: Crypto>(
        crypto: &mut C,
        rng: &mut impl Random,
        server_priv: &MachinePrivate,
        init: &[u8; INITIATION_SIZE],
    ) -> Result<(NoiseSession, [u8; RESPONSE_SIZE]), NoiseError> {
        let ver = u16::from_be_bytes([init[0], init[1]]);
        assert_eq!(init[2], MSG_INITIATION);
        assert_eq!(u16::from_be_bytes([init[3], init[4]]), 96);

        let mut state = SymState::init(crypto);
        let mut prologue = heapless::String::<40>::new();
        let _ = write!(prologue, "{PROLOGUE_PREFIX}{ver}");
        state.mix_hash(crypto, prologue.as_bytes());
        let server_pub = server_priv.public(crypto);
        state.mix_hash(crypto, server_pub.as_bytes());

        let mut cli_eph = [0u8; 32];
        cli_eph.copy_from_slice(&init[5..37]);
        state.mix_hash(crypto, &cli_eph);

        let k = state.mix_dh(crypto, server_priv.as_bytes(), &cli_eph)?;
        let mut cli_static = [0u8; 32];
        state.decrypt_and_hash(crypto, &k, &init[37..85], &mut cli_static)?;

        let k = state.mix_dh(crypto, server_priv.as_bytes(), &cli_static)?;
        state.decrypt_and_hash(crypto, &k, &init[85..101], &mut [])?;

        let mut resp = [0u8; RESPONSE_SIZE];
        resp[0] = MSG_RESPONSE;
        resp[1..3].copy_from_slice(&48u16.to_be_bytes());
        let srv_eph = MachinePrivate::generate(rng);
        let srv_eph_pub = srv_eph.public(crypto);
        resp[3..35].copy_from_slice(srv_eph_pub.as_bytes());
        state.mix_hash(crypto, srv_eph_pub.as_bytes());

        let _ = state.mix_dh(crypto, srv_eph.as_bytes(), &cli_eph)?;
        let k = state.mix_dh(crypto, srv_eph.as_bytes(), &cli_static)?;
        state.encrypt_and_hash(crypto, &k, &[], &mut resp[35..51])?;

        let (c1, c2) = state.split(crypto)?;
        Ok((
            NoiseSession {
                tx_key: c2,
                rx_key: c1,
                tx_nonce: 0,
                rx_nonce: 0,
                handshake_hash: state.h,
                peer: MachinePublic::from_bytes(cli_static),
                protocol_version: ver,
            },
            resp,
        ))
    }

    #[test]
    fn ts2021_handshake_and_records_round_trip() {
        let mut crypto = SoftwareCrypto;
        let mut rng = DummyRng(42);
        let srv_priv = MachinePrivate::generate(&mut rng);
        let srv_pub = srv_priv.public(&mut crypto);
        let cli_priv = MachinePrivate::generate(&mut rng);

        let (hs, init) =
            HandshakeClient::initiate(&mut crypto, &mut rng, cli_priv, srv_pub, 130).unwrap();
        let (mut srv, resp) = server_accept(&mut crypto, &mut rng, &srv_priv, &init).unwrap();
        let mut cli = hs.finish(&mut crypto, &resp).unwrap();
        assert_eq!(cli.handshake_hash(), srv.handshake_hash());

        let mut wire = [0u8; 256];
        let n = cli.encrypt_frame(&mut crypto, b"hello ts2021", &mut wire).unwrap();
        assert_eq!(wire[0], MSG_RECORD);
        let pt_len = srv.decrypt_payload_in_place(&mut crypto, &mut wire[3..n]).unwrap();
        assert_eq!(&wire[3..3 + pt_len], b"hello ts2021");

        let n = srv.encrypt_frame(&mut crypto, b"reply from control", &mut wire).unwrap();
        let pt_len = cli.decrypt_payload_in_place(&mut crypto, &mut wire[3..n]).unwrap();
        assert_eq!(&wire[3..3 + pt_len], b"reply from control");
    }

    #[test]
    fn base64_encodes_handshake_size() {
        let mut out = [0u8; 160];
        let s = base64_encode(b"foobar", &mut out).unwrap();
        assert_eq!(s, "Zm9vYmFy");
        let s = base64_encode(&[0u8; INITIATION_SIZE], &mut out).unwrap();
        assert_eq!(s.len(), 136);
    }
}
