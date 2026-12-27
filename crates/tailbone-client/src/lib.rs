#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod config;
pub mod control;
pub mod derp;
pub mod h2_client;
pub mod noise_stream;
pub mod router;

pub use config::Auth;
pub use config::ClientConfig;
pub use config::ControlUrl;
pub use control::ControlClient;
pub use control::ControlClientError;
pub use derp::DerpClient;
pub use derp::DerpClientError;
pub use derp::DerpEvent;
pub use router::DerpDiscoReply;
pub use router::MagicRouter;
pub use router::SendPath;
