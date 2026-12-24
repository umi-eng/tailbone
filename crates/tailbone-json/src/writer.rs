use core::fmt::Write as _;

use crate::JsonError;

/// Writes JSON into a caller-owned byte buffer.
///
/// The writer tracks whether a comma is required before the next value, so
/// callers can emit object keys and values in sequence without managing
/// separators themselves.
pub struct JsonWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
    need_comma: bool,
}

impl<'a> JsonWriter<'a> {
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0, need_comma: false }
    }

    /// Returns the number of bytes written.
    pub fn finish(self) -> usize {
        self.pos
    }

    /// Returns the bytes written so far.
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.pos]
    }

    fn push_byte(&mut self, b: u8) -> Result<(), JsonError> {
        if self.pos >= self.buf.len() {
            return Err(JsonError::BufferTooSmall);
        }
        self.buf[self.pos] = b;
        self.pos += 1;
        Ok(())
    }

    fn push_bytes(&mut self, s: &[u8]) -> Result<(), JsonError> {
        if self.pos + s.len() > self.buf.len() {
            return Err(JsonError::BufferTooSmall);
        }
        self.buf[self.pos..self.pos + s.len()].copy_from_slice(s);
        self.pos += s.len();
        Ok(())
    }

    fn comma(&mut self) -> Result<(), JsonError> {
        if self.need_comma {
            self.push_byte(b',')?;
        }
        self.need_comma = false;
        Ok(())
    }

    pub fn begin_object(&mut self) -> Result<(), JsonError> {
        self.comma()?;
        self.push_byte(b'{')?;
        self.need_comma = false;
        Ok(())
    }

    pub fn end_object(&mut self) -> Result<(), JsonError> {
        self.push_byte(b'}')?;
        self.need_comma = true;
        Ok(())
    }

    pub fn begin_array(&mut self) -> Result<(), JsonError> {
        self.comma()?;
        self.push_byte(b'[')?;
        self.need_comma = false;
        Ok(())
    }

    pub fn end_array(&mut self) -> Result<(), JsonError> {
        self.push_byte(b']')?;
        self.need_comma = true;
        Ok(())
    }

    pub fn key(&mut self, k: &str) -> Result<(), JsonError> {
        self.comma()?;
        self.write_escaped_str(k)?;
        self.push_byte(b':')?;
        self.need_comma = false;
        Ok(())
    }

    pub fn str_val(&mut self, s: &str) -> Result<(), JsonError> {
        self.comma()?;
        self.write_escaped_str(s)?;
        self.need_comma = true;
        Ok(())
    }

    pub fn bool_val(&mut self, v: bool) -> Result<(), JsonError> {
        self.comma()?;
        self.push_bytes(if v { b"true" } else { b"false" })?;
        self.need_comma = true;
        Ok(())
    }

    pub fn u64_val(&mut self, v: u64) -> Result<(), JsonError> {
        self.comma()?;
        let mut tmp = heapless::String::<24>::new();
        let _ = write!(tmp, "{v}");
        self.push_bytes(tmp.as_bytes())?;
        self.need_comma = true;
        Ok(())
    }

    pub fn i64_val(&mut self, v: i64) -> Result<(), JsonError> {
        self.comma()?;
        let mut tmp = heapless::String::<24>::new();
        let _ = write!(tmp, "{v}");
        self.push_bytes(tmp.as_bytes())?;
        self.need_comma = true;
        Ok(())
    }

    pub fn null_val(&mut self) -> Result<(), JsonError> {
        self.comma()?;
        self.push_bytes(b"null")?;
        self.need_comma = true;
        Ok(())
    }

    fn write_escaped_str(&mut self, s: &str) -> Result<(), JsonError> {
        self.push_byte(b'"')?;
        for &b in s.as_bytes() {
            match b {
                b'"' => self.push_bytes(b"\\\"")?,
                b'\\' => self.push_bytes(b"\\\\")?,
                b'\n' => self.push_bytes(b"\\n")?,
                b'\r' => self.push_bytes(b"\\r")?,
                b'\t' => self.push_bytes(b"\\t")?,
                0..=0x1f => {
                    const HEX: &[u8; 16] = b"0123456789abcdef";
                    self.push_bytes(&[
                        b'\\',
                        b'u',
                        b'0',
                        b'0',
                        HEX[(b >> 4) as usize],
                        HEX[(b & 0x0f) as usize],
                    ])?;
                }
                _ => self.push_byte(b)?,
            }
        }
        self.push_byte(b'"')
    }
}
