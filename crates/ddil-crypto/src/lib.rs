//! Pinned v1.0 cryptographic primitives for DDIL-PQC.
//!
//! - Hybrid KEM: `X-Wing` (draft-11, ML-KEM-768 + X25519 + SHA3-256 combiner)
//! - PQ Identity Auth: `ML-DSA-65` (FIPS 204)
//! - Shard Admission Filter: `Ed25519` (classical DoS pre-filter only)
//! - Key Schedule / Confirm MAC: `HKDF-SHA-256` / `HMAC-SHA-256`
//! - AEAD: `AES-256-GCM` with deterministic 12-byte nonces (`epoch || seq_num`)

pub mod aead;
pub mod cose;
pub mod error;
pub mod kdf;
pub mod peers;
pub mod sig;
pub mod suite;
pub mod xwing;

pub use error::CryptoError;
pub use suite::{PROTOCOL_VERSION_V1, SUITE_ID_V1, SuitePolicy};
