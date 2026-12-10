use poly1305::Poly1305;
use poly1305::universal_hash::KeyInit;
use subtle::ConstantTimeEq;
use wg_proto::Crypto;
use wg_proto::CryptoError;
use zeroize::Zeroize;

pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;

const SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

#[derive(Clone)]
pub struct SharedKey([u8; 32]);

impl Drop for SharedKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl SharedKey {
    pub fn precompute<C: Crypto>(
        crypto: &mut C,
        private: &[u8; 32],
        public: &[u8; 32],
    ) -> Result<Self, CryptoError> {
        let mut shared = crypto.dh(private, public)?;
        let key = hsalsa20(&shared, &[0u8; 16]);
        shared.zeroize();
        Ok(Self(key))
    }

    pub const fn from_bytes(key: [u8; 32]) -> Self {
        Self(key)
    }

    pub fn seal(&self, nonce: &[u8; NONCE_LEN], plaintext: &[u8], out: &mut [u8]) -> Option<usize> {
        let total = TAG_LEN + plaintext.len();
        if out.len() < total {
            return None;
        }
        out[TAG_LEN..total].copy_from_slice(plaintext);
        self.seal_in_place(nonce, &mut out[..total]);
        Some(total)
    }

    pub fn seal_in_place(&self, nonce: &[u8; NONCE_LEN], buf: &mut [u8]) {
        assert!(buf.len() >= TAG_LEN);
        let mut subkey = hsalsa20(&self.0, &nonce[..16]);
        let mut otk = [0u8; 32];
        xsalsa20_apply(&subkey, &nonce[16..24], &mut otk, &mut buf[TAG_LEN..]);
        let mac = Poly1305::new((&otk).into()).compute_unpadded(&buf[TAG_LEN..]);
        buf[..TAG_LEN].copy_from_slice(mac.as_slice());
        subkey.zeroize();
        otk.zeroize();
    }

    pub fn open(
        &self,
        nonce: &[u8; NONCE_LEN],
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        if ciphertext.len() < TAG_LEN {
            return Err(CryptoError::DecryptionFailed);
        }
        let pt_len = ciphertext.len() - TAG_LEN;
        if out.len() < pt_len {
            return Err(CryptoError::DecryptionFailed);
        }
        let mut subkey = hsalsa20(&self.0, &nonce[..16]);
        let mut otk = [0u8; 32];
        let mut first_block = salsa20_block(&subkey, &nonce[16..24], 0);
        otk.copy_from_slice(&first_block[..32]);

        let expected = Poly1305::new((&otk).into()).compute_unpadded(&ciphertext[TAG_LEN..]);
        let ok = bool::from(expected.as_slice().ct_eq(&ciphertext[..TAG_LEN]));
        otk.zeroize();
        if !ok {
            subkey.zeroize();
            first_block.zeroize();
            return Err(CryptoError::DecryptionFailed);
        }

        let ct = &ciphertext[TAG_LEN..];
        let first_n = pt_len.min(32);
        for i in 0..first_n {
            out[i] = ct[i] ^ first_block[32 + i];
        }
        first_block.zeroize();
        if pt_len > 32 {
            salsa20_xor_from(&subkey, &nonce[16..24], 1, &ct[32..], &mut out[32..pt_len]);
        }
        subkey.zeroize();
        Ok(pt_len)
    }

    pub fn open_in_place(
        &self,
        nonce: &[u8; NONCE_LEN],
        buf: &mut [u8],
    ) -> Result<usize, CryptoError> {
        if buf.len() < TAG_LEN {
            return Err(CryptoError::DecryptionFailed);
        }
        let pt_len = buf.len() - TAG_LEN;
        let mut subkey = hsalsa20(&self.0, &nonce[..16]);
        let mut first_block = salsa20_block(&subkey, &nonce[16..24], 0);
        let mut otk = [0u8; 32];
        otk.copy_from_slice(&first_block[..32]);

        let expected = Poly1305::new((&otk).into()).compute_unpadded(&buf[TAG_LEN..]);
        let ok = bool::from(expected.as_slice().ct_eq(&buf[..TAG_LEN]));
        otk.zeroize();
        if !ok {
            subkey.zeroize();
            first_block.zeroize();
            return Err(CryptoError::DecryptionFailed);
        }

        let first_n = pt_len.min(32);
        for i in 0..first_n {
            buf[i] = buf[TAG_LEN + i] ^ first_block[32 + i];
        }
        first_block.zeroize();
        if pt_len > 32 {
            let mut counter = 1u64;
            let mut pos = 32usize;
            while pos < pt_len {
                let mut block = salsa20_block(&subkey, &nonce[16..24], counter);
                let chunk = (pt_len - pos).min(64);
                for j in 0..chunk {
                    buf[pos + j] = buf[TAG_LEN + pos + j] ^ block[j];
                }
                block.zeroize();
                pos += chunk;
                counter += 1;
            }
        }
        subkey.zeroize();
        Ok(pt_len)
    }
}

#[inline]
fn quarter_round(a: &mut u32, b: &mut u32, c: &mut u32, d: &mut u32) {
    *b ^= a.wrapping_add(*d).rotate_left(7);
    *c ^= b.wrapping_add(*a).rotate_left(9);
    *d ^= c.wrapping_add(*b).rotate_left(13);
    *a ^= d.wrapping_add(*c).rotate_left(18);
}

fn salsa20_rounds(x: &mut [u32; 16]) {
    for _ in 0..10 {
        // column round
        let (mut x0, mut x4, mut x8, mut x12) = (x[0], x[4], x[8], x[12]);
        quarter_round(&mut x0, &mut x4, &mut x8, &mut x12);
        (x[0], x[4], x[8], x[12]) = (x0, x4, x8, x12);

        let (mut x5, mut x9, mut x13, mut x1) = (x[5], x[9], x[13], x[1]);
        quarter_round(&mut x5, &mut x9, &mut x13, &mut x1);
        (x[5], x[9], x[13], x[1]) = (x5, x9, x13, x1);

        let (mut x10, mut x14, mut x2, mut x6) = (x[10], x[14], x[2], x[6]);
        quarter_round(&mut x10, &mut x14, &mut x2, &mut x6);
        (x[10], x[14], x[2], x[6]) = (x10, x14, x2, x6);

        let (mut x15, mut x3, mut x7, mut x11) = (x[15], x[3], x[7], x[11]);
        quarter_round(&mut x15, &mut x3, &mut x7, &mut x11);
        (x[15], x[3], x[7], x[11]) = (x15, x3, x7, x11);

        // row round
        let (mut x0, mut x1, mut x2, mut x3) = (x[0], x[1], x[2], x[3]);
        quarter_round(&mut x0, &mut x1, &mut x2, &mut x3);
        (x[0], x[1], x[2], x[3]) = (x0, x1, x2, x3);

        let (mut x5, mut x6, mut x7, mut x4) = (x[5], x[6], x[7], x[4]);
        quarter_round(&mut x5, &mut x6, &mut x7, &mut x4);
        (x[5], x[6], x[7], x[4]) = (x5, x6, x7, x4);

        let (mut x10, mut x11, mut x8, mut x9) = (x[10], x[11], x[8], x[9]);
        quarter_round(&mut x10, &mut x11, &mut x8, &mut x9);
        (x[10], x[11], x[8], x[9]) = (x10, x11, x8, x9);

        let (mut x15, mut x12, mut x13, mut x14) = (x[15], x[12], x[13], x[14]);
        quarter_round(&mut x15, &mut x12, &mut x13, &mut x14);
        (x[15], x[12], x[13], x[14]) = (x15, x12, x13, x14);
    }
}

fn load_le(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn hsalsa20(key: &[u8; 32], input: &[u8]) -> [u8; 32] {
    let mut x = [
        SIGMA[0],
        load_le(&key[0..4]),
        load_le(&key[4..8]),
        load_le(&key[8..12]),
        load_le(&key[12..16]),
        SIGMA[1],
        load_le(&input[0..4]),
        load_le(&input[4..8]),
        load_le(&input[8..12]),
        load_le(&input[12..16]),
        SIGMA[2],
        load_le(&key[16..20]),
        load_le(&key[20..24]),
        load_le(&key[24..28]),
        load_le(&key[28..32]),
        SIGMA[3],
    ];
    salsa20_rounds(&mut x);
    let mut out = [0u8; 32];
    let words = [x[0], x[5], x[10], x[15], x[6], x[7], x[8], x[9]];
    for (i, w) in words.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
    }
    x.zeroize();
    out
}

fn salsa20_block(key: &[u8; 32], nonce8: &[u8], counter: u64) -> [u8; 64] {
    let init = [
        SIGMA[0],
        load_le(&key[0..4]),
        load_le(&key[4..8]),
        load_le(&key[8..12]),
        load_le(&key[12..16]),
        SIGMA[1],
        load_le(&nonce8[0..4]),
        load_le(&nonce8[4..8]),
        counter as u32,
        (counter >> 32) as u32,
        SIGMA[2],
        load_le(&key[16..20]),
        load_le(&key[20..24]),
        load_le(&key[24..28]),
        load_le(&key[28..32]),
        SIGMA[3],
    ];
    let mut x = init;
    salsa20_rounds(&mut x);
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[4 * i..4 * i + 4].copy_from_slice(&x[i].wrapping_add(init[i]).to_le_bytes());
    }
    x.zeroize();
    out
}

fn xsalsa20_apply(subkey: &[u8; 32], nonce8: &[u8], otk: &mut [u8; 32], data: &mut [u8]) {
    let mut block0 = salsa20_block(subkey, nonce8, 0);
    otk.copy_from_slice(&block0[..32]);
    let first_n = data.len().min(32);
    for i in 0..first_n {
        data[i] ^= block0[32 + i];
    }
    block0.zeroize();
    let mut counter = 1u64;
    let mut pos = 32usize;
    while pos < data.len() {
        let mut block = salsa20_block(subkey, nonce8, counter);
        let chunk = (data.len() - pos).min(64);
        for j in 0..chunk {
            data[pos + j] ^= block[j];
        }
        block.zeroize();
        pos += chunk;
        counter += 1;
    }
}

fn salsa20_xor_from(
    subkey: &[u8; 32],
    nonce8: &[u8],
    mut counter: u64,
    src: &[u8],
    dst: &mut [u8],
) {
    let mut pos = 0usize;
    while pos < src.len() {
        let mut block = salsa20_block(subkey, nonce8, counter);
        let chunk = (src.len() - pos).min(64);
        for j in 0..chunk {
            dst[pos + j] = src[pos + j] ^ block[j];
        }
        block.zeroize();
        pos += chunk;
        counter += 1;
    }
}

#[cfg(all(test, feature = "software-crypto"))]
mod tests {
    use super::*;
    use wg_proto::SoftwareCrypto;

    // Official NaCl crypto_box test vector (box.c / libsodium).
    #[test]
    fn nacl_box_test_vector() {
        let alice_sk: [u8; 32] = [
            0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2,
            0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5,
            0x1d, 0xb9, 0x2c, 0x2a,
        ];
        let bob_pk: [u8; 32] = [
            0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4, 0xd3, 0x5b, 0x61, 0xc2, 0xec, 0xe4,
            0x35, 0x37, 0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78, 0x67, 0x4d, 0xad, 0xfc, 0x7e, 0x14,
            0x6f, 0x88, 0x2b, 0x4f,
        ];
        let nonce: [u8; 24] = [
            0x69, 0x69, 0x6e, 0xe9, 0x55, 0xb6, 0x2b, 0x73, 0xcd, 0x62, 0xbd, 0xa8, 0x75, 0xfc,
            0x73, 0xd6, 0x82, 0x19, 0xe0, 0x03, 0x6b, 0x7a, 0x0b, 0x37,
        ];
        let msg: [u8; 131] = [
            0xbe, 0x07, 0x5f, 0xc5, 0x3c, 0x81, 0xf2, 0xd5, 0xcf, 0x14, 0x13, 0x16, 0xeb, 0xeb,
            0x0c, 0x7b, 0x52, 0x28, 0xc5, 0x2a, 0x4c, 0x62, 0xcb, 0xd4, 0x4b, 0x66, 0x84, 0x9b,
            0x64, 0x24, 0x4f, 0xfc, 0xe5, 0xec, 0xba, 0xaf, 0x33, 0xbd, 0x75, 0x1a, 0x1a, 0xc7,
            0x28, 0xd4, 0x5e, 0x6c, 0x61, 0x29, 0x6c, 0xdc, 0x3c, 0x01, 0x23, 0x35, 0x61, 0xf4,
            0x1d, 0xb6, 0x6c, 0xce, 0x31, 0x4a, 0xdb, 0x31, 0x0e, 0x3b, 0xe8, 0x25, 0x0c, 0x46,
            0xf0, 0x6d, 0xce, 0xea, 0x3a, 0x7f, 0xa1, 0x34, 0x80, 0x57, 0xe2, 0xf6, 0x55, 0x6a,
            0xd6, 0xb1, 0x31, 0x8a, 0x02, 0x4a, 0x83, 0x8f, 0x21, 0xaf, 0x1f, 0xde, 0x04, 0x89,
            0x77, 0xeb, 0x48, 0xf5, 0x9f, 0xfd, 0x49, 0x24, 0xca, 0x1c, 0x60, 0x90, 0x2e, 0x52,
            0xf0, 0xa0, 0x89, 0xbc, 0x76, 0x89, 0x70, 0x40, 0xe0, 0x82, 0xf9, 0x37, 0x76, 0x38,
            0x48, 0x64, 0x5e, 0x07, 0x05,
        ];
        let expected_ct: [u8; 147] = [
            0xf3, 0xff, 0xc7, 0x70, 0x3f, 0x94, 0x00, 0xe5, 0x2a, 0x7d, 0xfb, 0x4b, 0x3d, 0x33,
            0x05, 0xd9, 0x8e, 0x99, 0x3b, 0x9f, 0x48, 0x68, 0x12, 0x73, 0xc2, 0x96, 0x50, 0xba,
            0x32, 0xfc, 0x76, 0xce, 0x48, 0x33, 0x2e, 0xa7, 0x16, 0x4d, 0x96, 0xa4, 0x47, 0x6f,
            0xb8, 0xc5, 0x31, 0xa1, 0x18, 0x6a, 0xc0, 0xdf, 0xc1, 0x7c, 0x98, 0xdc, 0xe8, 0x7b,
            0x4d, 0xa7, 0xf0, 0x11, 0xec, 0x48, 0xc9, 0x72, 0x71, 0xd2, 0xc2, 0x0f, 0x9b, 0x92,
            0x8f, 0xe2, 0x27, 0x0d, 0x6f, 0xb8, 0x63, 0xd5, 0x17, 0x38, 0xb4, 0x8e, 0xee, 0xe3,
            0x14, 0xa7, 0xcc, 0x8a, 0xb9, 0x32, 0x16, 0x45, 0x48, 0xe5, 0x26, 0xae, 0x90, 0x22,
            0x43, 0x68, 0x51, 0x7a, 0xcf, 0xea, 0xbd, 0x6b, 0xb3, 0x73, 0x2b, 0xc0, 0xe9, 0xda,
            0x99, 0x83, 0x2b, 0x61, 0xca, 0x01, 0xb6, 0xde, 0x56, 0x24, 0x4a, 0x9e, 0x88, 0xd5,
            0xf9, 0xb3, 0x79, 0x73, 0xf6, 0x22, 0xa4, 0x3d, 0x14, 0xa6, 0x59, 0x9b, 0x1f, 0x65,
            0x4c, 0xb4, 0x5a, 0x74, 0xe3, 0x55, 0xa5,
        ];

        let mut crypto = SoftwareCrypto;
        let shared = SharedKey::precompute(&mut crypto, &alice_sk, &bob_pk).unwrap();

        let mut ct = [0u8; 147];
        assert_eq!(shared.seal(&nonce, &msg, &mut ct), Some(147));
        assert_eq!(ct, expected_ct);

        let mut pt = [0u8; 131];
        assert_eq!(shared.open(&nonce, &ct, &mut pt).unwrap(), 131);
        assert_eq!(pt, msg);

        let mut ip = ct;
        assert_eq!(shared.open_in_place(&nonce, &mut ip).unwrap(), 131);
        assert_eq!(&ip[..131], &msg);

        let mut tampered = ct;
        tampered[20] ^= 1;
        assert_eq!(shared.open(&nonce, &tampered, &mut pt), Err(CryptoError::DecryptionFailed));
    }
}
