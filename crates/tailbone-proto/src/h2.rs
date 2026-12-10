pub const CLIENT_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
pub const FRAME_HEADER_LEN: usize = 9;

pub const FRAME_DATA: u8 = 0x0;
pub const FRAME_HEADERS: u8 = 0x1;
pub const FRAME_PRIORITY: u8 = 0x2;
pub const FRAME_RST_STREAM: u8 = 0x3;
pub const FRAME_SETTINGS: u8 = 0x4;
pub const FRAME_PUSH_PROMISE: u8 = 0x5;
pub const FRAME_PING: u8 = 0x6;
pub const FRAME_GOAWAY: u8 = 0x7;
pub const FRAME_WINDOW_UPDATE: u8 = 0x8;
pub const FRAME_CONTINUATION: u8 = 0x9;

pub const FLAG_END_STREAM: u8 = 0x1;
pub const FLAG_ACK: u8 = 0x1;
pub const FLAG_END_HEADERS: u8 = 0x4;
pub const FLAG_PADDED: u8 = 0x8;
pub const FLAG_PRIORITY: u8 = 0x20;

const SETTING_HEADER_TABLE_SIZE: u16 = 0x1;
const SETTING_ENABLE_PUSH: u16 = 0x2;
const SETTING_INITIAL_WINDOW_SIZE: u16 = 0x4;
const SETTING_MAX_FRAME_SIZE: u16 = 0x5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub length: u32,
    pub frame_type: u8,
    pub flags: u8,
    pub stream_id: u32,
}

impl FrameHeader {
    pub fn parse(buf: &[u8; FRAME_HEADER_LEN]) -> Self {
        let length = ((buf[0] as u32) << 16) | ((buf[1] as u32) << 8) | (buf[2] as u32);
        let frame_type = buf[3];
        let flags = buf[4];
        let stream_id = u32::from_be_bytes([buf[5] & 0x7f, buf[6], buf[7], buf[8]]);
        Self { length, frame_type, flags, stream_id }
    }

    pub fn write(&self, out: &mut [u8; FRAME_HEADER_LEN]) {
        out[0] = ((self.length >> 16) & 0xff) as u8;
        out[1] = ((self.length >> 8) & 0xff) as u8;
        out[2] = (self.length & 0xff) as u8;
        out[3] = self.frame_type;
        out[4] = self.flags;
        out[5..9].copy_from_slice(&(self.stream_id & 0x7fff_ffff).to_be_bytes());
    }
}

pub fn encode_client_settings(out: &mut [u8], initial_window: u32, max_frame_size: u32) -> usize {
    let settings: [(u16, u32); 4] = [
        (SETTING_HEADER_TABLE_SIZE, 0),
        (SETTING_ENABLE_PUSH, 0),
        (SETTING_INITIAL_WINDOW_SIZE, initial_window),
        (SETTING_MAX_FRAME_SIZE, max_frame_size),
    ];
    let payload_len = settings.len() * 6;
    let hdr = FrameHeader {
        length: payload_len as u32,
        frame_type: FRAME_SETTINGS,
        flags: 0,
        stream_id: 0,
    };
    let mut hdr_bytes = [0u8; FRAME_HEADER_LEN];
    hdr.write(&mut hdr_bytes);
    out[..FRAME_HEADER_LEN].copy_from_slice(&hdr_bytes);
    let mut pos = FRAME_HEADER_LEN;
    for (id, val) in settings {
        out[pos..pos + 2].copy_from_slice(&id.to_be_bytes());
        out[pos + 2..pos + 6].copy_from_slice(&val.to_be_bytes());
        pos += 6;
    }
    pos
}

pub fn encode_settings_ack() -> [u8; FRAME_HEADER_LEN] {
    let mut out = [0u8; FRAME_HEADER_LEN];
    FrameHeader { length: 0, frame_type: FRAME_SETTINGS, flags: FLAG_ACK, stream_id: 0 }
        .write(&mut out);
    out
}

pub fn encode_ping_ack(opaque: &[u8; 8]) -> [u8; FRAME_HEADER_LEN + 8] {
    let mut out = [0u8; FRAME_HEADER_LEN + 8];
    let mut hdr = [0u8; FRAME_HEADER_LEN];
    FrameHeader { length: 8, frame_type: FRAME_PING, flags: FLAG_ACK, stream_id: 0 }
        .write(&mut hdr);
    out[..FRAME_HEADER_LEN].copy_from_slice(&hdr);
    out[FRAME_HEADER_LEN..].copy_from_slice(opaque);
    out
}

pub fn encode_window_update(stream_id: u32, increment: u32) -> [u8; FRAME_HEADER_LEN + 4] {
    let mut out = [0u8; FRAME_HEADER_LEN + 4];
    let mut hdr = [0u8; FRAME_HEADER_LEN];
    FrameHeader { length: 4, frame_type: FRAME_WINDOW_UPDATE, flags: 0, stream_id }.write(&mut hdr);
    out[..FRAME_HEADER_LEN].copy_from_slice(&hdr);
    out[FRAME_HEADER_LEN..].copy_from_slice(&(increment & 0x7fff_ffff).to_be_bytes());
    out
}

pub fn encode_request_headers(
    stream_id: u32,
    method_post: bool,
    authority: &str,
    path: &str,
    content_type: Option<&str>,
    end_stream: bool,
    out: &mut [u8],
) -> Option<usize> {
    let mut pos = FRAME_HEADER_LEN;
    let push = |out: &mut [u8], pos: &mut usize, b: &[u8]| -> Option<()> {
        if *pos + b.len() > out.len() {
            return None;
        }
        out[*pos..*pos + b.len()].copy_from_slice(b);
        *pos += b.len();
        Some(())
    };

    // :method GET (0x82) or POST (0x83)
    push(out, &mut pos, &[if method_post { 0x83 } else { 0x82 }])?;
    // :scheme http (0x86)
    push(out, &mut pos, &[0x86])?;
    // :path literal without indexing, static index 4
    pos = encode_hpack_literal_indexed_name(4, path.as_bytes(), out, pos)?;
    // :authority literal without indexing, static index 1
    pos = encode_hpack_literal_indexed_name(1, authority.as_bytes(), out, pos)?;
    if let Some(ct) = content_type {
        // content-type static index 31
        pos = encode_hpack_literal_indexed_name(31, ct.as_bytes(), out, pos)?;
    }

    let payload_len = (pos - FRAME_HEADER_LEN) as u32;
    let flags = FLAG_END_HEADERS | if end_stream { FLAG_END_STREAM } else { 0 };
    let mut hdr = [0u8; FRAME_HEADER_LEN];
    FrameHeader { length: payload_len, frame_type: FRAME_HEADERS, flags, stream_id }
        .write(&mut hdr);
    out[..FRAME_HEADER_LEN].copy_from_slice(&hdr);
    Some(pos)
}

fn encode_hpack_int(
    prefix_bits: u8,
    first_mask: u8,
    val: usize,
    out: &mut [u8],
    mut pos: usize,
) -> Option<usize> {
    let max_prefix = (1usize << prefix_bits) - 1;
    if val < max_prefix {
        *out.get_mut(pos)? = first_mask | (val as u8);
        return Some(pos + 1);
    }
    *out.get_mut(pos)? = first_mask | (max_prefix as u8);
    pos += 1;
    let mut rem = val - max_prefix;
    while rem >= 128 {
        *out.get_mut(pos)? = ((rem & 0x7f) as u8) | 0x80;
        pos += 1;
        rem >>= 7;
    }
    *out.get_mut(pos)? = rem as u8;
    Some(pos + 1)
}

fn encode_hpack_literal_indexed_name(
    name_idx: usize,
    value: &[u8],
    out: &mut [u8],
    mut pos: usize,
) -> Option<usize> {
    // 0000xxxx = literal header field without indexing
    pos = encode_hpack_int(4, 0x00, name_idx, out, pos)?;
    // H=0 (raw string)
    pos = encode_hpack_int(7, 0x00, value.len(), out, pos)?;
    if pos + value.len() > out.len() {
        return None;
    }
    out[pos..pos + value.len()].copy_from_slice(value);
    Some(pos + value.len())
}

/// Extracts HTTP `:status` code from an HPACK header block (given `HEADER_TABLE_SIZE = 0`).
pub fn decode_response_status(block: &[u8], flags: u8) -> Option<u16> {
    let mut slice = block;
    if flags & FLAG_PADDED != 0 {
        let pad = *slice.first()? as usize;
        slice = slice.get(1..slice.len().checked_sub(pad)?)?;
    }
    if flags & FLAG_PRIORITY != 0 {
        slice = slice.get(5..)?;
    }

    let mut pos = 0;
    while pos < slice.len() {
        let b = slice[pos];
        if b & 0x80 != 0 {
            // Indexed header field.
            let (idx, next) = decode_hpack_int(slice, pos, 7)?;
            pos = next;
            if let Some(status) = static_status_code(idx) {
                return Some(status);
            }
        } else if b & 0xc0 == 0x40 {
            // Literal with incremental indexing.
            let (name_idx, next) = decode_hpack_int(slice, pos, 6)?;
            pos = next;
            let is_status = match name_idx {
                0 => {
                    let (name, huff, n2) = decode_hpack_str(slice, pos)?;
                    pos = n2;
                    !huff && name == b":status"
                }
                8..=14 => true,
                _ => false,
            };
            let (val, huff, n2) = decode_hpack_str(slice, pos)?;
            pos = n2;
            if is_status {
                return parse_status_value(val, huff);
            }
        } else if b & 0xe0 == 0x20 {
            // Dynamic table size update.
            let (_, next) = decode_hpack_int(slice, pos, 5)?;
            pos = next;
        } else {
            // Literal without indexing (0000xxxx) or never indexed (0001xxxx).
            let (name_idx, next) = decode_hpack_int(slice, pos, 4)?;
            pos = next;
            let is_status = match name_idx {
                0 => {
                    let (name, huff, n2) = decode_hpack_str(slice, pos)?;
                    pos = n2;
                    !huff && name == b":status"
                }
                8..=14 => true,
                _ => false,
            };
            let (val, huff, n2) = decode_hpack_str(slice, pos)?;
            pos = n2;
            if is_status {
                return parse_status_value(val, huff);
            }
        }
    }
    None
}

fn static_status_code(idx: usize) -> Option<u16> {
    match idx {
        8 => Some(200),
        9 => Some(204),
        10 => Some(206),
        11 => Some(304),
        12 => Some(400),
        13 => Some(404),
        14 => Some(500),
        _ => None,
    }
}

fn decode_hpack_int(buf: &[u8], pos: usize, prefix_bits: u8) -> Option<(usize, usize)> {
    let first = *buf.get(pos)?;
    let mask = (1u8 << prefix_bits) - 1;
    let mut val = (first & mask) as usize;
    let mut p = pos + 1;
    if val < mask as usize {
        return Some((val, p));
    }
    let mut shift = 0u32;
    loop {
        let b = *buf.get(p)?;
        p += 1;
        val = val.checked_add(((b & 0x7f) as usize).checked_shl(shift)?)?;
        if b & 0x80 == 0 {
            return Some((val, p));
        }
        shift += 7;
        if shift > 28 {
            return None;
        }
    }
}

fn decode_hpack_str(buf: &[u8], pos: usize) -> Option<(&[u8], bool, usize)> {
    let huff = (*buf.get(pos)? & 0x80) != 0;
    let (len, start) = decode_hpack_int(buf, pos, 7)?;
    let end = start.checked_add(len)?;
    Some((buf.get(start..end)?, huff, end))
}

fn parse_status_value(val: &[u8], huffman: bool) -> Option<u16> {
    if !huffman {
        return core::str::from_utf8(val).ok()?.parse::<u16>().ok();
    }
    // RFC 7541 Appendix B Huffman codes for ASCII digits '0'..'9':
    // '0': 00000 (5), '1': 00001 (5), '2': 00010 (5), '3': 011000 (6),
    // '4': 011001 (6), '5': 011010 (6), '6': 011011 (6), '7': 011100 (6),
    // '8': 011101 (6), '9': 011110 (6)
    let mut bits: u32 = 0;
    let mut nbits: u8 = 0;
    let mut status: u16 = 0;
    let mut digits = 0;
    for &byte in val {
        bits = (bits << 8) | (byte as u32);
        nbits += 8;
        while nbits >= 5 && digits < 3 {
            let top5 = (bits >> (nbits - 5)) & 0x1f;
            if top5 <= 2 {
                status = status * 10 + (top5 as u16);
                nbits -= 5;
                bits &= (1u32 << nbits) - 1;
                digits += 1;
            } else if nbits >= 6 {
                let top6 = (bits >> (nbits - 6)) & 0x3f;
                if (0x18..=0x1e).contains(&top6) {
                    status = status * 10 + ((top6 - 0x18 + 3) as u16);
                    nbits -= 6;
                    bits &= (1u32 << nbits) - 1;
                    digits += 1;
                } else {
                    return None;
                }
            } else {
                break;
            }
        }
    }
    if digits == 3 { Some(status) } else { None }
}

pub fn strip_data_padding(payload: &[u8], flags: u8) -> Option<&[u8]> {
    if flags & FLAG_PADDED != 0 {
        let pad = *payload.first()? as usize;
        payload.get(1..payload.len().checked_sub(pad)?)
    } else {
        Some(payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_header_round_trip() {
        let h = FrameHeader {
            length: 1234,
            frame_type: FRAME_DATA,
            flags: FLAG_END_STREAM,
            stream_id: 5,
        };
        let mut raw = [0u8; 9];
        h.write(&mut raw);
        assert_eq!(FrameHeader::parse(&raw), h);
    }

    #[test]
    fn decode_status_indexed_literal_and_huffman() {
        assert_eq!(decode_response_status(&[0x88], 0), Some(200));
        assert_eq!(decode_response_status(&[0x8d], 0), Some(404));
        // Literal without indexing, index 8 (:status), raw "201"
        assert_eq!(decode_response_status(&[0x08, 0x03, b'2', b'0', b'1'], 0), Some(201));
        // Literal without indexing, index 8 (:status), Huffman "401":
        // '4'=011001 (6), '0'=00000 (5), '1'=00001 (5) => 01100100 00000001 = 0x64 0x01
        assert_eq!(decode_response_status(&[0x08, 0x82, 0x64, 0x01], 0), Some(401));
    }

    #[test]
    fn encode_post_headers_frame() {
        let mut buf = [0u8; 256];
        let n = encode_request_headers(
            1,
            true,
            "unused",
            "/machine/register",
            Some("application/json"),
            false,
            &mut buf,
        )
        .unwrap();
        let hdr = FrameHeader::parse(buf[..9].try_into().unwrap());
        assert_eq!(hdr.frame_type, FRAME_HEADERS);
        assert_eq!(hdr.stream_id, 1);
        assert_eq!(hdr.length as usize + 9, n);
    }
}
