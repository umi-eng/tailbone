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
