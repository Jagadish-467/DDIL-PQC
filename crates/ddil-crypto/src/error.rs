use thiserror::Error;

/// Errors returned by `ddil-crypto` operations.
#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("unsupported protocol version: 0x{0:04x}")]
    UnsupportedProtocolVersion(u16),

    #[error("unsupported cryptographic suite id: 0x{0:04x}")]
    UnsupportedSuiteId(u16),

    #[error("invalid key length: expected {expected} bytes, got {actual}")]
    InvalidKeyLength { expected: usize, actual: usize },

    #[error("invalid signature length: expected {expected} bytes, got {actual}")]
    InvalidSignatureLength { expected: usize, actual: usize },

    #[error("invalid ciphertext length: expected {expected} bytes, got {actual}")]
    InvalidCiphertextLength { expected: usize, actual: usize },

    #[error("invalid X-Wing encapsulation key")]
    InvalidKemPublicKey,

    #[error("non-contributory X25519 shared secret rejected")]
    NonContributoryKeyExchange,

    #[error("invalid ML-DSA-65 public key")]
    InvalidMlDsaPublicKey,

    #[error("invalid ML-DSA-65 signature")]
    InvalidMlDsaSignature,

    #[error("invalid Ed25519 public key")]
    InvalidEd25519PublicKey,

    #[error("invalid Ed25519 admission signature")]
    InvalidEd25519Signature,

    #[error("HKDF expansion failed")]
    KdfFailed,

    #[error("key confirmation MAC verification failed")]
    ConfirmMacMismatch,

    #[error("AEAD encryption failed")]
    AeadEncryptFailed,

    #[error("AEAD decryption/authentication failed")]
    AeadDecryptFailed,

    #[error("AEAD epoch sequence ceiling reached; rekey required")]
    EpochSequenceExhausted,

    #[error("replayed or stale AEAD sequence number: {0}")]
    ReplayedSequence(u64),

    #[error("COSE encoding/decoding failed: {0}")]
    CoseError(String),

    #[error("peer config parse/validation failed: {0}")]
    PeerConfig(String),

    #[error("unknown peer node id: {0}")]
    UnknownPeer(String),
}
