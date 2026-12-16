use crate::error::CryptoError;
use zeroize::Zeroizing;

/// Fill a fixed-size buffer with OS CSPRNG bytes.
pub fn random_bytes<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|e| CryptoError::PeerConfig(format!("rng failed: {e}")))?;
    Ok(buf)
}

/// Pinned v1.0 wire protocol version (`0x0100` = v1.0).
pub const PROTOCOL_VERSION_V1: u16 = 0x0100;

/// Pinned v1.0 cryptographic suite identifier:
/// `X-Wing (draft-11) + ML-DSA-65 + Ed25519 admission + HKDF-SHA-256 + AES-256-GCM`.
pub const SUITE_ID_V1: u16 = 0x0001;

/// Validates protocol version and suite identifier without silent downgrade.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SuitePolicy;

impl SuitePolicy {
    /// Enforce exact v1.0 version and suite match.
    pub fn validate(protocol_ver: u16, suite_id: u16) -> Result<(), CryptoError> {
        if protocol_ver != PROTOCOL_VERSION_V1 {
            return Err(CryptoError::UnsupportedProtocolVersion(protocol_ver));
        }
        if suite_id != SUITE_ID_V1 {
            return Err(CryptoError::UnsupportedSuiteId(suite_id));
        }
        Ok(())
    }
}

/// Abstract KEM provider trait (fixed to `X-Wing` in v1.0).
pub trait KemProvider {
    type PublicKey: Clone;
    type SecretKey;
    type Ciphertext: Clone;

    fn generate_ephemeral() -> (Self::SecretKey, Self::PublicKey);
    fn encapsulate(pk: &Self::PublicKey) -> (Self::Ciphertext, Zeroizing<[u8; 32]>);
    fn decapsulate(
        sk: &Self::SecretKey,
        ct: &Self::Ciphertext,
    ) -> Result<Zeroizing<[u8; 32]>, CryptoError>;
}

/// Post-quantum signature generation trait (fixed to `ML-DSA-65` in v1.0).
pub trait PqSigner {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, CryptoError>;
}

/// Post-quantum signature verification trait (fixed to `ML-DSA-65` in v1.0).
pub trait PqVerifier {
    fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<(), CryptoError>;
}

/// Classical DoS-admission signature trait (strictly non-PQ filter, fixed to `Ed25519` in v1.0).
pub trait AdmissionSigner {
    fn sign_admission(&self, msg: &[u8]) -> [u8; 64];
}

/// Classical DoS-admission verification trait (strictly non-PQ filter, fixed to `Ed25519` in v1.0).
pub trait AdmissionVerifier {
    fn verify_admission(&self, msg: &[u8], sig: &[u8; 64]) -> Result<(), CryptoError>;
}
