use crate::JsonError;
use core::fmt::Write as _;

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_expected_json() {
        let mut buf = [0u8; 256];
        let mut w = JsonWriter::new(&mut buf);
        w.begin_object().unwrap();
        w.key("a").unwrap();
        w.u64_val(42).unwrap();
        w.key("b").unwrap();
        w.str_val("hi \"there\"\n").unwrap();
        w.key("nested").unwrap();
        w.begin_object().unwrap();
        w.key("arr").unwrap();
        w.begin_array().unwrap();
        w.bool_val(true).unwrap();
        w.null_val().unwrap();
        w.end_array().unwrap();
        w.end_object().unwrap();
        w.key("c").unwrap();
        w.bool_val(false).unwrap();
        w.end_object().unwrap();
        let n = w.finish();
        assert_eq!(
            core::str::from_utf8(&buf[..n]).unwrap(),
            r#"{"a":42,"b":"hi \"there\"\n","nested":{"arr":[true,null]},"c":false}"#
        );
    }

    #[test]
    fn writes_negative_and_boundary_numbers() {
        let mut buf = [0u8; 64];
        let mut w = JsonWriter::new(&mut buf);
        w.begin_array().unwrap();
        w.i64_val(-42).unwrap();
        w.i64_val(i64::MIN).unwrap();
        w.u64_val(u64::MAX).unwrap();
        w.end_array().unwrap();
        let n = w.finish();
        assert_eq!(
            core::str::from_utf8(&buf[..n]).unwrap(),
            "[-42,-9223372036854775808,18446744073709551615]"
        );
    }

    #[test]
    fn escapes_control_characters() {
        let mut buf = [0u8; 64];
        let mut w = JsonWriter::new(&mut buf);
        w.str_val("\x00\x01\x1f\r\t\"\\").unwrap();
        let n = w.finish();
        assert_eq!(core::str::from_utf8(&buf[..n]).unwrap(), r#""\u0000\u0001\u001f\r\t\"\\""#);
    }

    #[test]
    fn empty_containers() {
        let mut buf = [0u8; 8];
        let mut w = JsonWriter::new(&mut buf);
        w.begin_object().unwrap();
        w.end_object().unwrap();
        let n = w.finish();
        assert_eq!(&buf[..n], b"{}");

        let mut buf = [0u8; 8];
        let mut w = JsonWriter::new(&mut buf);
        w.begin_array().unwrap();
        w.end_array().unwrap();
        let n = w.finish();
        assert_eq!(&buf[..n], b"[]");
    }

    #[test]
    fn top_level_values() {
        let mut buf = [0u8; 32];
        let mut w = JsonWriter::new(&mut buf);
        w.str_val("x").unwrap();
        let n = w.finish();
        assert_eq!(&buf[..n], b"\"x\"");

        let mut buf = [0u8; 32];
        let mut w = JsonWriter::new(&mut buf);
        w.bool_val(true).unwrap();
        let n = w.finish();
        assert_eq!(&buf[..n], b"true");

        let mut buf = [0u8; 32];
        let mut w = JsonWriter::new(&mut buf);
        w.null_val().unwrap();
        let n = w.finish();
        assert_eq!(&buf[..n], b"null");
    }

    #[test]
    fn reports_buffer_too_small() {
        let mut buf = [0u8; 1];
        let mut w = JsonWriter::new(&mut buf);
        w.begin_object().unwrap();
        assert_eq!(w.key("a"), Err(JsonError::BufferTooSmall));
        assert_eq!(w.as_bytes(), b"{");

        let mut buf = [0u8; 4];
        let mut w = JsonWriter::new(&mut buf);
        assert_eq!(w.str_val("hello"), Err(JsonError::BufferTooSmall));
        // The opening quote and as many bytes as fit were written before the
        // overflow was detected.
        assert_eq!(w.as_bytes(), b"\"hel");
    }
}
