use core::fmt::Write as _;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonError {
    BufferTooSmall,
    UnexpectedEof,
    UnexpectedToken,
    InvalidNumber,
    InvalidUtf8,
    InvalidEscape,
    DepthExceeded,
}

pub struct JsonWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
    need_comma: bool,
}

impl<'a> JsonWriter<'a> {
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0, need_comma: false }
    }

    pub fn finish(self) -> usize {
        self.pos
    }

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

pub struct JsonReader<'a> {
    src: &'a [u8],
    pos: usize,
}

impl<'a> JsonReader<'a> {
    pub const fn new(src: &'a [u8]) -> Self {
        Self { src, pos: 0 }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.src.len()
            && matches!(self.src[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    pub fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.src.get(self.pos).copied()
    }

    fn expect_byte(&mut self, b: u8) -> Result<(), JsonError> {
        self.skip_ws();
        match self.src.get(self.pos) {
            Some(&c) if c == b => {
                self.pos += 1;
                Ok(())
            }
            Some(_) => Err(JsonError::UnexpectedToken),
            None => Err(JsonError::UnexpectedEof),
        }
    }

    pub fn is_null(&mut self) -> bool {
        self.skip_ws();
        if self.src[self.pos..].starts_with(b"null") {
            self.pos += 4;
            true
        } else {
            false
        }
    }

    pub fn expect_object(&mut self) -> Result<(), JsonError> {
        self.expect_byte(b'{')
    }

    pub fn next_object_key(&mut self, first: &mut bool) -> Result<Option<&'a str>, JsonError> {
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(None);
        }
        if !*first {
            self.expect_byte(b',')?;
        }
        *first = false;
        let k = self.raw_string()?;
        self.expect_byte(b':')?;
        Ok(Some(k))
    }

    pub fn expect_array(&mut self) -> Result<(), JsonError> {
        self.expect_byte(b'[')
    }

    pub fn next_array_elem(&mut self, first: &mut bool) -> Result<bool, JsonError> {
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(false);
        }
        if !*first {
            self.expect_byte(b',')?;
        }
        *first = false;
        Ok(true)
    }

    /// Reads a JSON string slice directly (valid when string contains no backslash escapes).
    pub fn raw_string(&mut self) -> Result<&'a str, JsonError> {
        self.expect_byte(b'"')?;
        let start = self.pos;
        while self.pos < self.src.len() {
            match self.src[self.pos] {
                b'"' => {
                    let s = core::str::from_utf8(&self.src[start..self.pos])
                        .map_err(|_| JsonError::InvalidUtf8)?;
                    self.pos += 1;
                    return Ok(s);
                }
                b'\\' => {
                    self.pos += 2;
                }
                _ => self.pos += 1,
            }
        }
        Err(JsonError::UnexpectedEof)
    }

    /// Reads a JSON string, unescaping common sequences into `out`.
    pub fn read_string<const N: usize>(&mut self) -> Result<heapless::String<N>, JsonError> {
        self.expect_byte(b'"')?;
        let mut out = heapless::String::<N>::new();
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = *self.src.get(self.pos).ok_or(JsonError::UnexpectedEof)?;
                    self.pos += 1;
                    let ch = match esc {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'b' => '\x08',
                        b'f' => '\x0c',
                        b'u' => {
                            if self.pos + 4 > self.src.len() {
                                return Err(JsonError::UnexpectedEof);
                            }
                            let hex = core::str::from_utf8(&self.src[self.pos..self.pos + 4])
                                .map_err(|_| JsonError::InvalidEscape)?;
                            self.pos += 4;
                            let code = u32::from_str_radix(hex, 16)
                                .map_err(|_| JsonError::InvalidEscape)?;
                            char::from_u32(code).unwrap_or('\u{FFFD}')
                        }
                        _ => return Err(JsonError::InvalidEscape),
                    };
                    let _ = out.push(ch);
                }
                _ => {
                    // Push UTF-8 character.
                    let start = self.pos - 1;
                    let width = utf8_char_width(b);
                    if start + width > self.src.len() {
                        return Err(JsonError::InvalidUtf8);
                    }
                    let s = core::str::from_utf8(&self.src[start..start + width])
                        .map_err(|_| JsonError::InvalidUtf8)?;
                    self.pos = start + width;
                    let _ = out.push_str(s);
                }
            }
        }
        Err(JsonError::UnexpectedEof)
    }

    pub fn read_bool(&mut self) -> Result<bool, JsonError> {
        self.skip_ws();
        if self.src[self.pos..].starts_with(b"true") {
            self.pos += 4;
            Ok(true)
        } else if self.src[self.pos..].starts_with(b"false") {
            self.pos += 5;
            Ok(false)
        } else {
            Err(JsonError::UnexpectedToken)
        }
    }

    pub fn read_u64(&mut self) -> Result<u64, JsonError> {
        let s = self.read_number_slice()?;
        s.parse::<u64>().map_err(|_| JsonError::InvalidNumber)
    }

    pub fn read_i64(&mut self) -> Result<i64, JsonError> {
        let s = self.read_number_slice()?;
        s.parse::<i64>().map_err(|_| JsonError::InvalidNumber)
    }

    fn read_number_slice(&mut self) -> Result<&'a str, JsonError> {
        self.skip_ws();
        let start = self.pos;
        if self.src.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        let digits_start = self.pos;
        while self.pos < self.src.len() && self.src[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos == digits_start {
            return Err(JsonError::InvalidNumber);
        }
        if self.src.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            while self.pos < self.src.len() && self.src[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        if matches!(self.src.get(self.pos), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.src.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            while self.pos < self.src.len() && self.src[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        core::str::from_utf8(&self.src[start..self.pos]).map_err(|_| JsonError::InvalidNumber)
    }

    pub fn skip_value(&mut self) -> Result<(), JsonError> {
        self.skip_value_depth(0)
    }

    fn skip_value_depth(&mut self, depth: u8) -> Result<(), JsonError> {
        if depth > 32 {
            return Err(JsonError::DepthExceeded);
        }
        match self.peek().ok_or(JsonError::UnexpectedEof)? {
            b'"' => {
                let _ = self.raw_string()?;
                Ok(())
            }
            b'{' => {
                self.expect_object()?;
                let mut first = true;
                while self.next_object_key(&mut first)?.is_some() {
                    self.skip_value_depth(depth + 1)?;
                }
                Ok(())
            }
            b'[' => {
                self.expect_array()?;
                let mut first = true;
                while self.next_array_elem(&mut first)? {
                    self.skip_value_depth(depth + 1)?;
                }
                Ok(())
            }
            b't' | b'f' => {
                let _ = self.read_bool()?;
                Ok(())
            }
            b'n' => {
                if self.is_null() {
                    Ok(())
                } else {
                    Err(JsonError::UnexpectedToken)
                }
            }
            b'-' | b'0'..=b'9' => {
                let _ = self.read_number_slice()?;
                Ok(())
            }
            _ => Err(JsonError::UnexpectedToken),
        }
    }
}

fn utf8_char_width(first: u8) -> usize {
    if first < 0x80 {
        1
    } else if first & 0xe0 == 0xc0 {
        2
    } else if first & 0xf0 == 0xe0 {
        3
    } else {
        4
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writer_and_reader_round_trip() {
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

        let mut r = JsonReader::new(&buf[..n]);
        r.expect_object().unwrap();
        let mut first = true;
        let mut got_a = 0;
        let mut got_b = heapless::String::<32>::new();
        let mut got_c = true;
        while let Some(k) = r.next_object_key(&mut first).unwrap() {
            match k {
                "a" => got_a = r.read_u64().unwrap(),
                "b" => got_b = r.read_string().unwrap(),
                "c" => got_c = r.read_bool().unwrap(),
                _ => r.skip_value().unwrap(),
            }
        }
        assert_eq!(got_a, 42);
        assert_eq!(got_b.as_str(), "hi \"there\"\n");
        assert!(!got_c);
    }
}
