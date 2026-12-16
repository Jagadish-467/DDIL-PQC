//! DDIL-PQC node runtime: CBOR command envelopes, 5-state SQLite WAL engine,
//! encrypted offline vault with peer-witnessed checkpoint reconciliation,
//! async UDP endpoints, and CSV experimental telemetry.

pub mod command;
pub mod config;
pub mod error;
pub mod metrics;
pub mod session;
pub mod storage;
pub mod vault;

pub use error::NodeError;
