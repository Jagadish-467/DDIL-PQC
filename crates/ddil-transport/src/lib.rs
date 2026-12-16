//! Binary wire codecs, Reed-Solomon `(n, 10)` FEC, SHA-256 Merkle shard admission,
//! 4-tier EWMA adaptive controller, and 4-flight DDIL-PQC handshake state machine.

pub mod adaptive;
pub mod admission;
pub mod error;
pub mod fec;
pub mod handshake;
pub mod merkle;
pub mod wire;

pub use error::TransportError;
