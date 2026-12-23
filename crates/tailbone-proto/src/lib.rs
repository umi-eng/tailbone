#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod control;
pub mod derp;
pub mod disco;
pub mod endpoint;
pub mod h2;
pub mod json;
pub mod key;
pub mod map_stream;
pub mod nacl;
pub mod net;
pub mod netmap;
pub mod noise;
pub mod stun;

pub use endpoint::Endpoint;
pub use key::DiscoPrivate;
pub use key::DiscoPublic;
pub use key::MachinePrivate;
pub use key::MachinePublic;
pub use key::NodePrivate;
pub use key::NodePublic;
pub use map_stream::CollectSink;
pub use map_stream::MapSink;
pub use map_stream::MapStreamParser;
pub use net::Clock;
pub use net::TcpConnector;
pub use net::TcpStream;
pub use net::UdpTransport;
pub use netmap::DerpMap;
pub use netmap::DerpNode;
pub use netmap::DerpRegion;
pub use netmap::MapUpdate;
pub use netmap::PeerEntry;
pub use netmap::PeerInfo;
pub use netmap::PeerPatch;
pub use netmap::PeerTable;
pub use netmap::SelfNode;
