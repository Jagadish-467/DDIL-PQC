use ddil_crypto::CryptoError;
use ddil_transport::TransportError;
use thiserror::Error;

/// Errors raised by `ddil-node` storage, vault, session runtime, or CLI binaries.
#[derive(Debug, Error)]
pub enum NodeError {
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),

    #[error("transport error: {0}")]
    Transport(#[from] TransportError),

    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("cbor codec error: {0}")]
    Cbor(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("config error: {0}")]
    Config(String),

    #[error("invalid command state transition from {from} to {to}")]
    InvalidStateTransition { from: String, to: String },

    #[error("command {0} expired (ttl={1}, now={2})")]
    CommandExpired(String, u64, u64),

    #[error("command authorization failed: {0}")]
    Unauthorized(String),

    #[error("vault rollback or checkpoint divergence detected: {0}")]
    VaultRollbackDetected(String),
}
