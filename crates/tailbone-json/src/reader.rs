use crate::JsonError;

/// Pull-based JSON reader over an in-memory slice.
///
/// The reader is designed for walking a buffered control response field by
/// field: callers open objects/arrays, iterate keys/elements, and read or skip
/// values as needed. Unknown fields can be skipped without allocating.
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

    /// Peeks at the next non-whitespace byte without consuming it.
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

    /// Consumes a `null` literal if present, returning whether one was found.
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

    /// Advances to the next key in the current object.
    ///
    /// Returns `Ok(None)` after consuming the closing `}`. `first` must start
    /// as `true` for each object.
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

    /// Advances to the next element in the current array.
    ///
    /// Returns `Ok(false)` after consuming the closing `]`. `first` must start
    /// as `true` for each array.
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

    /// Reads a JSON string slice directly.
    ///
    /// The returned slice is only valid when the string contains no backslash
    /// escapes; escaped strings are skipped over but returned verbatim.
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

    /// Reads a JSON string, unescaping common sequences into a fixed-capacity
    /// string.
    ///
    /// Returns [`JsonError::BufferTooSmall`] if the decoded string does not fit
    /// in `N` bytes.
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
                    out.push(ch).map_err(|_| JsonError::BufferTooSmall)?;
                }
                _ => {
                    // Push a UTF-8 character.
                    let start = self.pos - 1;
                    let width = utf8_char_width(b);
                    if start + width > self.src.len() {
                        return Err(JsonError::InvalidUtf8);
                    }
                    let s = core::str::from_utf8(&self.src[start..start + width])
                        .map_err(|_| JsonError::InvalidUtf8)?;
                    self.pos = start + width;
                    out.push_str(s).map_err(|_| JsonError::BufferTooSmall)?;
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

    /// Skips over the next JSON value, including nested objects and arrays.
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
    use crate::JsonWriter;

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

    #[test]
    fn peek_skips_whitespace_and_reports_eof() {
        let mut r = JsonReader::new(b" \t\r\n 42");
        assert_eq!(r.peek(), Some(b'4'));
        // Peeking does not consume the byte.
        assert_eq!(r.peek(), Some(b'4'));

        let mut r = JsonReader::new(b"   ");
        assert_eq!(r.peek(), None);
    }

    #[test]
    fn expect_object_and_array_errors() {
        assert_eq!(JsonReader::new(b"").expect_object(), Err(JsonError::UnexpectedEof));
        assert_eq!(JsonReader::new(b"[").expect_object(), Err(JsonError::UnexpectedToken));
        assert_eq!(JsonReader::new(b"").expect_array(), Err(JsonError::UnexpectedEof));
        assert_eq!(JsonReader::new(b"{").expect_array(), Err(JsonError::UnexpectedToken));

        let mut r = JsonReader::new(b" { } ");
        r.expect_object().unwrap();
        let mut first = true;
        assert_eq!(r.next_object_key(&mut first).unwrap(), None);
    }

    #[test]
    fn object_keys_require_commas_and_colons() {
        let mut r = JsonReader::new(br#"{"a":1,"b":2}"#);
        r.expect_object().unwrap();
        let mut first = true;
        assert_eq!(r.next_object_key(&mut first).unwrap(), Some("a"));
        assert_eq!(r.read_u64().unwrap(), 1);
        assert_eq!(r.next_object_key(&mut first).unwrap(), Some("b"));
        assert_eq!(r.read_u64().unwrap(), 2);
        assert_eq!(r.next_object_key(&mut first).unwrap(), None);

        let mut r = JsonReader::new(br#"{"a":1 "b":2}"#);
        r.expect_object().unwrap();
        let mut first = true;
        assert_eq!(r.next_object_key(&mut first).unwrap(), Some("a"));
        r.read_u64().unwrap();
        assert_eq!(r.next_object_key(&mut first), Err(JsonError::UnexpectedToken));

        let mut r = JsonReader::new(br#"{"a" 1}"#);
        r.expect_object().unwrap();
        let mut first = true;
        assert_eq!(r.next_object_key(&mut first), Err(JsonError::UnexpectedToken));
    }

    #[test]
    fn array_elements_require_commas() {
        let mut r = JsonReader::new(b"[1, 2, 3]");
        r.expect_array().unwrap();
        let mut first = true;
        let mut sum = 0;
        while r.next_array_elem(&mut first).unwrap() {
            sum += r.read_u64().unwrap();
        }
        assert_eq!(sum, 6);

        let mut r = JsonReader::new(b"[]");
        r.expect_array().unwrap();
        let mut first = true;
        assert!(!r.next_array_elem(&mut first).unwrap());

        let mut r = JsonReader::new(b"[1 2]");
        r.expect_array().unwrap();
        let mut first = true;
        assert!(r.next_array_elem(&mut first).unwrap());
        r.read_u64().unwrap();
        assert_eq!(r.next_array_elem(&mut first), Err(JsonError::UnexpectedToken));
    }

    #[test]
    fn raw_string_returns_slice_and_skips_escapes() {
        let mut r = JsonReader::new(br#""plain""#);
        assert_eq!(r.raw_string().unwrap(), "plain");

        // Escaped content is returned verbatim; callers that need unescaping
        // should use `read_string`.
        let mut r = JsonReader::new(br#""a\"b""#);
        assert_eq!(r.raw_string().unwrap(), r#"a\"b"#);

        assert_eq!(JsonReader::new(b"\"unterminated").raw_string(), Err(JsonError::UnexpectedEof));
        assert_eq!(JsonReader::new(b"\"\xff\"").raw_string(), Err(JsonError::InvalidUtf8));
        assert_eq!(JsonReader::new(b"x").raw_string(), Err(JsonError::UnexpectedToken));
    }

    #[test]
    fn read_string_unescapes_sequences() {
        let mut r = JsonReader::new(br#""\"\\\/\n\r\t\b\f\u0041""#);
        let s = r.read_string::<32>().unwrap();
        assert_eq!(s.as_str(), "\"\\/\n\r\t\u{8}\u{c}A");
    }

    #[test]
    fn read_string_handles_utf8_and_invalid_unicode_escape() {
        let mut r = JsonReader::new("\"héllo 🦀\"".as_bytes());
        assert_eq!(r.read_string::<32>().unwrap().as_str(), "héllo 🦀");

        // Lone surrogate escapes become the replacement character.
        let mut r = JsonReader::new(br#""\uD800""#);
        assert_eq!(r.read_string::<8>().unwrap().as_str(), "\u{FFFD}");
    }

    #[test]
    fn read_string_errors_on_overflow() {
        let mut r = JsonReader::new(br#""abcdef""#);
        assert_eq!(r.read_string::<3>(), Err(JsonError::BufferTooSmall));

        // Multi-byte characters that do not fit also error.
        let mut r = JsonReader::new("\"héllo\"".as_bytes());
        assert_eq!(r.read_string::<4>(), Err(JsonError::BufferTooSmall));
    }

    #[test]
    fn read_string_errors() {
        assert_eq!(JsonReader::new(b"\"abc").read_string::<8>(), Err(JsonError::UnexpectedEof));
        assert_eq!(JsonReader::new(b"\"\\").read_string::<8>(), Err(JsonError::UnexpectedEof));
        assert_eq!(JsonReader::new(b"\"\\q\"").read_string::<8>(), Err(JsonError::InvalidEscape));
        assert_eq!(JsonReader::new(b"\"\\u12\"").read_string::<8>(), Err(JsonError::UnexpectedEof));
        assert_eq!(
            JsonReader::new(b"\"\\uZZZZ\"").read_string::<8>(),
            Err(JsonError::InvalidEscape)
        );
        assert_eq!(
            JsonReader::new(b"\"\xc3\x28\"").read_string::<8>(),
            Err(JsonError::InvalidUtf8)
        );
        assert_eq!(JsonReader::new(b"x").read_string::<8>(), Err(JsonError::UnexpectedToken));
    }

    #[test]
    fn read_bool_and_null() {
        let mut r = JsonReader::new(b" true false ");
        assert!(r.read_bool().unwrap());
        assert!(!r.read_bool().unwrap());
        assert_eq!(r.read_bool(), Err(JsonError::UnexpectedToken));

        let mut r = JsonReader::new(b" null 1");
        assert!(r.is_null());
        assert!(!r.is_null());
        assert_eq!(r.read_u64().unwrap(), 1);

        let mut r = JsonReader::new(b"nul");
        assert!(!r.is_null());
    }

    #[test]
    fn read_numbers() {
        let mut r = JsonReader::new(b"42 -7 18446744073709551615");
        assert_eq!(r.read_u64().unwrap(), 42);
        assert_eq!(r.read_i64().unwrap(), -7);
        assert_eq!(r.read_u64().unwrap(), u64::MAX);

        let mut r = JsonReader::new(b"-9223372036854775808");
        assert_eq!(r.read_i64().unwrap(), i64::MIN);
    }

    #[test]
    fn read_number_errors() {
        assert_eq!(JsonReader::new(b"abc").read_u64(), Err(JsonError::InvalidNumber));
        assert_eq!(JsonReader::new(b"-").read_u64(), Err(JsonError::InvalidNumber));
        assert_eq!(JsonReader::new(b"-1").read_u64(), Err(JsonError::InvalidNumber));
        assert_eq!(JsonReader::new(b"1.5").read_u64(), Err(JsonError::InvalidNumber));
        assert_eq!(JsonReader::new(b"1e3").read_u64(), Err(JsonError::InvalidNumber));
        assert_eq!(
            JsonReader::new(b"18446744073709551616").read_u64(),
            Err(JsonError::InvalidNumber)
        );
        assert_eq!(
            JsonReader::new(b"9223372036854775808").read_i64(),
            Err(JsonError::InvalidNumber)
        );
    }

    #[test]
    fn skip_value_handles_all_value_kinds() {
        let mut r = JsonReader::new(
            br#"{"s":"x","n":-1.5e+3,"t":true,"f":false,"z":null,"o":{"a":[1,2,{"b":"c"}]},"arr":[]} 99"#,
        );
        r.skip_value().unwrap();
        assert_eq!(r.read_u64().unwrap(), 99);

        let mut r = JsonReader::new(b"\"str\" 1");
        r.skip_value().unwrap();
        assert_eq!(r.read_u64().unwrap(), 1);
    }

    #[test]
    fn skip_value_errors() {
        assert_eq!(JsonReader::new(b"").skip_value(), Err(JsonError::UnexpectedEof));
        assert_eq!(JsonReader::new(b"@").skip_value(), Err(JsonError::UnexpectedToken));
        assert_eq!(JsonReader::new(b"nul").skip_value(), Err(JsonError::UnexpectedToken));
        assert_eq!(JsonReader::new(b"\"unterminated").skip_value(), Err(JsonError::UnexpectedEof));
        assert_eq!(JsonReader::new(b"[1,]").skip_value(), Err(JsonError::UnexpectedToken));
    }

    #[test]
    fn skip_value_enforces_depth_limit() {
        // 33 nested arrays are accepted; 34 exceed the limit.
        let mut ok = [0u8; 66];
        ok[..33].fill(b'[');
        ok[33..].fill(b']');
        let mut r = JsonReader::new(&ok);
        r.skip_value().unwrap();

        let mut deep = [0u8; 68];
        deep[..34].fill(b'[');
        deep[34..].fill(b']');
        let mut r = JsonReader::new(&deep);
        assert_eq!(r.skip_value(), Err(JsonError::DepthExceeded));
    }
}
