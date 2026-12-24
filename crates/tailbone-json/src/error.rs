use core::fmt;

/// Errors produced while reading or writing JSON.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonError {
    /// The destination buffer (or a fixed-capacity string) was too small.
    BufferTooSmall,
    /// The input ended in the middle of a value or token.
    UnexpectedEof,
    /// A byte was encountered where a different token was expected.
    UnexpectedToken,
    /// A number could not be parsed.
    InvalidNumber,
    /// A string contained invalid UTF-8.
    InvalidUtf8,
    /// A string contained an unsupported or malformed escape sequence.
    InvalidEscape,
    /// Nesting exceeded the parser's recursion limit.
    DepthExceeded,
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::BufferTooSmall => "buffer too small",
            Self::UnexpectedEof => "unexpected end of input",
            Self::UnexpectedToken => "unexpected token",
            Self::InvalidNumber => "invalid number",
            Self::InvalidUtf8 => "invalid UTF-8",
            Self::InvalidEscape => "invalid escape sequence",
            Self::DepthExceeded => "maximum nesting depth exceeded",
        };
        f.write_str(msg)
    }
}

impl core::error::Error for JsonError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn display(e: JsonError) -> heapless::String<64> {
        let mut s = heapless::String::new();
        core::fmt::write(&mut s, format_args!("{e}")).unwrap();
        s
    }

    #[test]
    fn display_messages() {
        assert_eq!(display(JsonError::BufferTooSmall).as_str(), "buffer too small");
        assert_eq!(display(JsonError::UnexpectedEof).as_str(), "unexpected end of input");
        assert_eq!(display(JsonError::UnexpectedToken).as_str(), "unexpected token");
        assert_eq!(display(JsonError::InvalidNumber).as_str(), "invalid number");
        assert_eq!(display(JsonError::InvalidUtf8).as_str(), "invalid UTF-8");
        assert_eq!(display(JsonError::InvalidEscape).as_str(), "invalid escape sequence");
        assert_eq!(display(JsonError::DepthExceeded).as_str(), "maximum nesting depth exceeded");
    }

    #[test]
    fn implements_error_trait() {
        fn assert_error<E: core::error::Error>() {}
        assert_error::<JsonError>();
    }
}
