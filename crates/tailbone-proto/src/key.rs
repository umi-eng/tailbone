use core::fmt;
use wg_proto::Crypto;
use wg_proto::PublicKey;
use wg_proto::Random;
use wg_proto::SecretKey;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyError {
    BadPrefix,
    BadLength,
    BadHex,
}

macro_rules! define_key_pair {
    ($priv_name:ident, $pub_name:ident, $prefix:literal) => {
        #[derive(Clone)]
        pub struct $priv_name(pub SecretKey);

        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
        pub struct $pub_name(pub PublicKey);

        impl $priv_name {
            pub fn generate(rng: &mut impl Random) -> Self {
                let mut bytes = [0u8; 32];
                rng.fill_bytes(&mut bytes);
                bytes[0] &= 248;
                bytes[31] &= 127;
                bytes[31] |= 64;
                Self(SecretKey::from_bytes(bytes))
            }

            pub const fn from_bytes(bytes: [u8; 32]) -> Self {
                Self(SecretKey::from_bytes(bytes))
            }

            pub const fn as_bytes(&self) -> &[u8; 32] {
                self.0.as_bytes()
            }

            pub fn public<C: Crypto>(&self, crypto: &mut C) -> $pub_name {
                $pub_name(PublicKey(crypto.public_key(self.0.as_bytes())))
            }
        }

        impl $pub_name {
            pub const PREFIX: &'static str = $prefix;
            pub const ENCODED_LEN: usize = $prefix.len() + 64;

            pub const fn from_bytes(bytes: [u8; 32]) -> Self {
                Self(PublicKey::from_bytes(bytes))
            }

            pub const fn as_bytes(&self) -> &[u8; 32] {
                self.0.as_bytes()
            }

            pub fn parse_str(s: &str) -> Result<Self, KeyError> {
                parse_prefixed(s, $prefix).map(Self::from_bytes)
            }

            pub fn format_buf<'a>(&self, buf: &'a mut [u8]) -> Option<&'a str> {
                format_prefixed($prefix, self.as_bytes(), buf)
            }
        }

        impl fmt::Display for $pub_name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let mut buf = [0u8; 80];
                let s = self.format_buf(&mut buf).unwrap_or("");
                f.write_str(s)
            }
        }
    };
}

define_key_pair!(MachinePrivate, MachinePublic, "mkey:");
define_key_pair!(NodePrivate, NodePublic, "nodekey:");
define_key_pair!(DiscoPrivate, DiscoPublic, "discokey:");

const HEX: &[u8; 16] = b"0123456789abcdef";

pub fn encode_hex(bytes: &[u8], out: &mut [u8]) -> Option<usize> {
    let needed = bytes.len() * 2;
    if out.len() < needed {
        return None;
    }
    for (i, &b) in bytes.iter().enumerate() {
        out[2 * i] = HEX[(b >> 4) as usize];
        out[2 * i + 1] = HEX[(b & 0x0f) as usize];
    }
    Some(needed)
}

pub fn decode_hex_32(hex: &str) -> Result<[u8; 32], KeyError> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return Err(KeyError::BadLength);
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[2 * i])?;
        let lo = hex_nibble(bytes[2 * i + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, KeyError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(KeyError::BadHex),
    }
}

fn parse_prefixed(s: &str, prefix: &str) -> Result<[u8; 32], KeyError> {
    let rest = s.strip_prefix(prefix).ok_or(KeyError::BadPrefix)?;
    decode_hex_32(rest)
}

fn format_prefixed<'a>(prefix: &str, key: &[u8; 32], buf: &'a mut [u8]) -> Option<&'a str> {
    let p = prefix.as_bytes();
    let total = p.len() + 64;
    if buf.len() < total {
        return None;
    }
    buf[..p.len()].copy_from_slice(p);
    encode_hex(key, &mut buf[p.len()..total])?;
    core::str::from_utf8(&buf[..total]).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_prefix_round_trip() {
        let mut raw = [0u8; 32];
        for (i, b) in raw.iter_mut().enumerate() {
            *b = i as u8;
        }
        let m = MachinePublic::from_bytes(raw);
        let mut buf = [0u8; 80];
        let s = m.format_buf(&mut buf).unwrap();
        assert!(s.starts_with("mkey:"));
        assert_eq!(MachinePublic::parse_str(s).unwrap(), m);

        let n = NodePublic::from_bytes(raw);
        let s = n.format_buf(&mut buf).unwrap();
        assert!(s.starts_with("nodekey:"));
        assert_eq!(NodePublic::parse_str(s).unwrap(), n);
        assert_eq!(MachinePublic::parse_str(s), Err(KeyError::BadPrefix));

        let d = DiscoPublic::from_bytes(raw);
        let s = d.format_buf(&mut buf).unwrap();
        assert!(s.starts_with("discokey:"));
        assert_eq!(DiscoPublic::parse_str(s).unwrap(), d);
    }
}
