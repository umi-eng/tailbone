//! Minimal `no_std` JSON reader and writer for Tailbone's control protocol.
//!
//! This crate is deliberately small and tailored to streaming deserialization
//! of Tailscale/Headscale control messages. It is not a general-purpose JSON
//! parser; see the crate README for the scope and limitations.

#![no_std]
#![forbid(unsafe_code)]

mod error;
mod reader;
mod writer;

pub use error::JsonError;
pub use reader::JsonReader;
pub use writer::JsonWriter;
