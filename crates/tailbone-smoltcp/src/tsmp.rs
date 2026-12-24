//! TSMP ("Tailscale Message Protocol") ping responder.
//!
//! TSMP uses IP protocol 99 and is handled by Tailscale nodes before packets
//! reach the host network stack. `tailscale ping --tsmp` sends a TSMP ping
//! (`'p'` followed by 8 opaque bytes) and expects a TSMP pong (`'o'` followed
//! by the same 8 bytes and a 2-byte peer API port). smoltcp has no notion of
//! protocol 99, so this device wrapper intercepts TSMP pings on ingress and
//! answers them directly.

use smoltcp::phy::ChecksumCapabilities;
use smoltcp::phy::Device;
use smoltcp::phy::DeviceCapabilities;
use smoltcp::phy::RxToken;
use smoltcp::phy::TxToken;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::IpProtocol;
use smoltcp::wire::Ipv4Packet;
use smoltcp::wire::Ipv4Repr;
#[cfg(feature = "proto-ipv6")]
use smoltcp::wire::Ipv6Packet;
#[cfg(feature = "proto-ipv6")]
use smoltcp::wire::Ipv6Repr;
use wg_proto::Crypto;
use wg_smoltcp::WgDevice;
use wg_smoltcp::WgTxToken;

/// IANA protocol number reserved for "any private encryption scheme".
const TSMP_IP_PROTO: u8 = 99;
const TSMP_TYPE_PING: u8 = b'p';
const TSMP_TYPE_PONG: u8 = b'o';

/// Length of a TSMP pong payload: type byte + 8 echoed bytes + 2 port bytes.
const TSMP_PONG_PAYLOAD_LEN: usize = 11;

/// Wraps a [`WgDevice`] and answers TSMP ping packets before smoltcp sees them.
pub struct TsmpDevice<
    'a,
    't,
    C: Crypto,
    const MTU: usize,
    const BUF_SIZE: usize,
    const REPLAY_WORDS: usize,
> {
    inner: &'a mut WgDevice<'t, C, MTU, BUF_SIZE, REPLAY_WORDS>,
    rx_buf: [u8; MTU],
}

impl<'a, 't, C: Crypto, const MTU: usize, const BUF_SIZE: usize, const REPLAY_WORDS: usize>
    TsmpDevice<'a, 't, C, MTU, BUF_SIZE, REPLAY_WORDS>
{
    pub fn new(inner: &'a mut WgDevice<'t, C, MTU, BUF_SIZE, REPLAY_WORDS>) -> Self {
        Self { inner, rx_buf: [0u8; MTU] }
    }
}

pub struct TsmpRxToken<'a> {
    buf: &'a mut [u8],
}

impl RxToken for TsmpRxToken<'_> {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(self.buf)
    }
}

pub struct TsmpTxToken<'a, 't, C: Crypto, const BUF_SIZE: usize, const REPLAY_WORDS: usize> {
    inner: WgTxToken<'a, 't, C, BUF_SIZE, REPLAY_WORDS>,
}

impl<C: Crypto, const BUF_SIZE: usize, const REPLAY_WORDS: usize> TxToken
    for TsmpTxToken<'_, '_, C, BUF_SIZE, REPLAY_WORDS>
{
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        self.inner.consume(len, f)
    }
}

impl<'a, 't, C: Crypto, const MTU: usize, const BUF_SIZE: usize, const REPLAY_WORDS: usize> Device
    for TsmpDevice<'a, 't, C, MTU, BUF_SIZE, REPLAY_WORDS>
{
    type RxToken<'b>
        = TsmpRxToken<'b>
    where
        Self: 'b;
    type TxToken<'b>
        = TsmpTxToken<'b, 't, C, BUF_SIZE, REPLAY_WORDS>
    where
        Self: 'b;

    fn receive(
        &mut self,
        timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let Self { inner, rx_buf } = self;
        let (rx, tx) = inner.receive(timestamp)?;
        let mut len = 0usize;
        rx.consume(|buf| {
            let n = buf.len().min(rx_buf.len());
            rx_buf[..n].copy_from_slice(&buf[..n]);
            len = n;
        });

        if let Some((pong, pong_len)) = tsmp_pong(&rx_buf[..len]) {
            tx.consume(pong_len, |dst| dst.copy_from_slice(&pong[..pong_len]));
            return None;
        }

        Some((TsmpRxToken { buf: &mut rx_buf[..len] }, TsmpTxToken { inner: tx }))
    }

    fn transmit(&mut self, timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        self.inner.transmit(timestamp).map(|inner| TsmpTxToken { inner })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        self.inner.capabilities()
    }
}

/// Builds a TSMP pong for `pkt` if it is a TSMP ping, returning the packet and its length.
fn tsmp_pong(pkt: &[u8]) -> Option<([u8; 64], usize)> {
    match pkt.first()? >> 4 {
        4 => {
            let ip = Ipv4Packet::new_checked(pkt).ok()?;
            if ip.next_header() != IpProtocol::Unknown(TSMP_IP_PROTO) {
                return None;
            }
            let payload = ip.payload();
            if payload.len() < 9 || payload[0] != TSMP_TYPE_PING {
                return None;
            }
            let repr = Ipv4Repr {
                src_addr: ip.dst_addr(),
                dst_addr: ip.src_addr(),
                next_header: IpProtocol::Unknown(TSMP_IP_PROTO),
                payload_len: TSMP_PONG_PAYLOAD_LEN,
                hop_limit: 64,
            };
            let mut out = [0u8; 64];
            let total = repr.buffer_len() + TSMP_PONG_PAYLOAD_LEN;
            let mut packet = Ipv4Packet::new_unchecked(&mut out[..total]);
            repr.emit(&mut packet, &ChecksumCapabilities::default());
            write_pong_payload(packet.payload_mut(), &payload[1..9]);
            Some((out, total))
        }
        #[cfg(feature = "proto-ipv6")]
        6 => {
            let ip = Ipv6Packet::new_checked(pkt).ok()?;
            if ip.next_header() != IpProtocol::Unknown(TSMP_IP_PROTO) {
                return None;
            }
            let payload = ip.payload();
            if payload.len() < 9 || payload[0] != TSMP_TYPE_PING {
                return None;
            }
            let repr = Ipv6Repr {
                src_addr: ip.dst_addr(),
                dst_addr: ip.src_addr(),
                next_header: IpProtocol::Unknown(TSMP_IP_PROTO),
                payload_len: TSMP_PONG_PAYLOAD_LEN,
                hop_limit: 64,
            };
            let mut out = [0u8; 64];
            let total = repr.buffer_len() + TSMP_PONG_PAYLOAD_LEN;
            let mut packet = Ipv6Packet::new_unchecked(&mut out[..total]);
            repr.emit(&mut packet);
            write_pong_payload(packet.payload_mut(), &payload[1..9]);
            Some((out, total))
        }
        _ => None,
    }
}

fn write_pong_payload(payload: &mut [u8], data: &[u8]) {
    payload[0] = TSMP_TYPE_PONG;
    payload[1..9].copy_from_slice(data);
    // No peer API server is exposed, so report port 0.
    payload[9..11].copy_from_slice(&0u16.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::wire::Ipv4Address;

    fn ipv4_tsmp_ping(payload: &[u8]) -> [u8; 64] {
        let repr = Ipv4Repr {
            src_addr: Ipv4Address::new(100, 64, 0, 2),
            dst_addr: Ipv4Address::new(100, 64, 0, 1),
            next_header: IpProtocol::Unknown(TSMP_IP_PROTO),
            payload_len: payload.len(),
            hop_limit: 64,
        };
        let mut buf = [0u8; 64];
        let total = repr.buffer_len() + payload.len();
        let mut pkt = Ipv4Packet::new_unchecked(&mut buf[..total]);
        repr.emit(&mut pkt, &ChecksumCapabilities::default());
        pkt.payload_mut().copy_from_slice(payload);
        buf
    }

    #[test]
    fn answers_tsmp_ping_with_swapped_pong() {
        let mut payload = [0u8; 9];
        payload[0] = TSMP_TYPE_PING;
        payload[1..].copy_from_slice(b"12345678");
        let ping = ipv4_tsmp_ping(&payload);

        let (pong, len) = tsmp_pong(&ping[..29]).expect("expected a pong");
        let ip = Ipv4Packet::new_checked(&pong[..len]).unwrap();
        assert_eq!(ip.src_addr(), Ipv4Address::new(100, 64, 0, 1));
        assert_eq!(ip.dst_addr(), Ipv4Address::new(100, 64, 0, 2));
        assert_eq!(ip.next_header(), IpProtocol::Unknown(TSMP_IP_PROTO));
        let body = ip.payload();
        assert_eq!(body[0], TSMP_TYPE_PONG);
        assert_eq!(&body[1..9], b"12345678");
        assert_eq!(&body[9..11], &[0, 0]);
    }

    #[test]
    fn ignores_non_tsmp_packets() {
        let ping = ipv4_tsmp_ping(b"\x08\x00\x00\x00");
        assert!(tsmp_pong(&ping[..24]).is_none());
    }
}
