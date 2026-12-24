#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod node;
pub mod smoltcp_net;
#[cfg(feature = "std")]
pub mod std_net;
#[cfg(feature = "tls")]
pub mod std_tls;
mod tsmp;

pub use node::AuthPoll;
pub use node::ControlConnect;
pub use node::NodeError;
pub use node::PendingAuth;
pub use node::TailboneNode;
pub use smoltcp_net::SmoltcpNetError;
pub use smoltcp_net::SmoltcpTcp;
pub use smoltcp_net::SmoltcpUdp;
#[cfg(feature = "std")]
pub use std_net::StdClock;
#[cfg(feature = "std")]
pub use std_net::StdIoError;
#[cfg(feature = "std")]
pub use std_net::StdRng;
#[cfg(feature = "std")]
pub use std_net::StdTcpConnector;
#[cfg(feature = "std")]
pub use std_net::StdTcpStream;
#[cfg(feature = "std")]
pub use std_net::StdUdpTransport;
#[cfg(feature = "tls")]
pub use std_tls::StdTlsConnector;
#[cfg(feature = "tls")]
pub use std_tls::StdTlsStream;
