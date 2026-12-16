use ddil_crypto::CryptoError;
use thiserror::Error;

/// Errors produced by `ddil-transport` codecs, FEC, Merkle admission, and handshake state machine.
#[derive(Debug, Error)]
pub enum TransportError {
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),

    #[error("invalid packet magic")]
    InvalidMagic,

    #[error("unknown message type: 0x{0:02x}")]
    UnknownMessageType(u8),

    #[error("truncated or malformed packet: {0}")]
    MalformedPacket(String),

    #[error("invalid FEC parameters: k={k}, n={n}")]
    InvalidFecParams { k: u8, n: u8 },

    #[error("insufficient shards to decode: have {have}, need {need}")]
    InsufficientShards { have: usize, need: usize },

    #[error("FEC codec error: {0}")]
    FecError(String),

    #[error("Merkle admission proof verification failed for shard {0}")]
    MerkleAdmissionFailed(u8),

    #[error("manifest expired (expiry={expiry}, now={now})")]
    ManifestExpired { expiry: u64, now: u64 },

    #[error("client hello timestamp outside allowed skew window")]
    ClockSkewExceeded,

    #[error("replayed ClientHello nonce/session rejected")]
    ReplayedClientHello,

    #[error("responder pending handshake capacity ({0}) reached")]
    PendingCapacityReached(usize),

    #[error("source IP rate-limited after repeated invalid manifests")]
    SourceRateLimited,

    #[error("per-session memory cap ({0} bytes) exceeded")]
    SessionMemoryCapExceeded(usize),

    #[error("invalid handshake state transition: {0}")]
    InvalidState(String),

    #[error("handshake timed out")]
    HandshakeTimeout,
}
