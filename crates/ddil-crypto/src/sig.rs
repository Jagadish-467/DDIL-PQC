use crate::error::CryptoError;
use crate::suite::{AdmissionSigner, AdmissionVerifier, PqSigner, PqVerifier};
use ed25519_dalek::{
    Signature as EdSignature, Signer as EdSignerTrait, SigningKey as EdSigningKey,
    Verifier as EdVerifierTrait, VerifyingKey as EdVerifyingKey,
};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, KeyInit, Keypair as MlKeypair, MlDsa65,
    Signature as MlDsaSig, SigningKey as MlSigningKey, VerifyingKey as MlVerifyingKey,
};
use rand_core::{CryptoRng, TryRng};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// ML-DSA-65 verifying key length in bytes (FIPS 204).
pub const ML_DSA_65_PK_LEN: usize = 1952;
/// ML-DSA-65 signature length in bytes (FIPS 204).
pub const ML_DSA_65_SIG_LEN: usize = 3309;
/// ML-DSA-65 seed length in bytes.
pub const ML_DSA_65_SEED_LEN: usize = 32;

/// Ed25519 verifying key length in bytes.
pub const ED25519_PK_LEN: usize = 32;
/// Ed25519 signature length in bytes.
pub const ED25519_SIG_LEN: usize = 64;
/// Ed25519 secret seed length in bytes.
pub const ED25519_SEED_LEN: usize = 32;

/// Compute domain-separated SHA-256 transcript digest used for Flight 2 / Flight 3 ML-DSA-65 signing.
#[must_use]
pub fn transcript_digest(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// ML-DSA-65 private signing keypair stored by 32-byte FIPS 204 seed.
#[derive(Clone)]
pub struct MlDsa65Keypair {
    seed: [u8; ML_DSA_65_SEED_LEN],
    signing_key: MlSigningKey<MlDsa65>,
    verifying_key: MlDsa65PublicKey,
}

impl Drop for MlDsa65Keypair {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl ZeroizeOnDrop for MlDsa65Keypair {}

impl MlDsa65Keypair {
    /// Generate a fresh ML-DSA-65 keypair using OS randomness.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut seed = Zeroizing::new([0u8; ML_DSA_65_SEED_LEN]);
        getrandom::fill(&mut *seed).map_err(|e| CryptoError::PeerConfig(e.to_string()))?;
        Ok(Self::from_seed(*seed))
    }

    /// Generate from a caller-provided CSPRNG.
    pub fn generate_with_rng<R: CryptoRng + ?Sized>(rng: &mut R) -> Result<Self, CryptoError> {
        let mut seed = Zeroizing::new([0u8; ML_DSA_65_SEED_LEN]);
        TryRng::try_fill_bytes(rng, &mut *seed)
            .map_err(|e| CryptoError::PeerConfig(format!("rng failed: {e:?}")))?;
        Ok(Self::from_seed(*seed))
    }

    /// Construct an ML-DSA-65 keypair from a 32-byte seed.
    #[must_use]
    pub fn from_seed(seed: [u8; ML_DSA_65_SEED_LEN]) -> Self {
        let signing_key = MlSigningKey::<MlDsa65>::new(&seed.into());
        let vk = MlKeypair::verifying_key(&signing_key);
        let vk_raw = vk.encode();
        let mut pk_bytes = [0u8; ML_DSA_65_PK_LEN];
        pk_bytes.copy_from_slice(&vk_raw);
        let verifying_key = MlDsa65PublicKey {
            inner: vk,
            bytes: pk_bytes,
        };
        Self {
            seed,
            signing_key,
            verifying_key,
        }
    }

    /// Borrow the 32-byte secret seed (for provisioning serialization).
    #[must_use]
    pub fn seed_bytes(&self) -> &[u8; ML_DSA_65_SEED_LEN] {
        &self.seed
    }

    /// Borrow the corresponding ML-DSA-65 public key.
    #[must_use]
    pub fn public_key(&self) -> &MlDsa65PublicKey {
        &self.verifying_key
    }

    /// Sign a message with ML-DSA-65 and return the 3,309-byte encoded signature.
    #[must_use]
    pub fn sign_bytes(&self, msg: &[u8]) -> [u8; ML_DSA_65_SIG_LEN] {
        let sig: MlDsaSig<MlDsa65> = self.signing_key.sign(msg);
        let enc: EncodedSignature<MlDsa65> = sig.encode();
        let mut out = [0u8; ML_DSA_65_SIG_LEN];
        out.copy_from_slice(&enc);
        out
    }
}

impl PqSigner for MlDsa65Keypair {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, CryptoError> {
        Ok(self.sign_bytes(msg).to_vec())
    }
}

/// ML-DSA-65 public verifying key (1,952 bytes).
#[derive(Clone, Debug)]
pub struct MlDsa65PublicKey {
    inner: MlVerifyingKey<MlDsa65>,
    bytes: [u8; ML_DSA_65_PK_LEN],
}

impl PartialEq for MlDsa65PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for MlDsa65PublicKey {}

impl MlDsa65PublicKey {
    /// Parse a 1,952-byte FIPS 204 ML-DSA-65 public key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != ML_DSA_65_PK_LEN {
            return Err(CryptoError::InvalidKeyLength {
                expected: ML_DSA_65_PK_LEN,
                actual: bytes.len(),
            });
        }
        let mut raw = [0u8; ML_DSA_65_PK_LEN];
        raw.copy_from_slice(bytes);
        let enc = EncodedVerifyingKey::<MlDsa65>::try_from(raw.as_slice())
            .map_err(|_| CryptoError::InvalidMlDsaPublicKey)?;
        let inner = MlVerifyingKey::<MlDsa65>::decode(&enc);
        Ok(Self { inner, bytes: raw })
    }

    /// Borrow the 1,952-byte serialized public key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; ML_DSA_65_PK_LEN] {
        &self.bytes
    }

    /// Verify a 3,309-byte ML-DSA-65 signature over `msg`.
    pub fn verify_bytes(&self, msg: &[u8], sig_bytes: &[u8]) -> Result<(), CryptoError> {
        if sig_bytes.len() != ML_DSA_65_SIG_LEN {
            return Err(CryptoError::InvalidSignatureLength {
                expected: ML_DSA_65_SIG_LEN,
                actual: sig_bytes.len(),
            });
        }
        let enc = EncodedSignature::<MlDsa65>::try_from(sig_bytes)
            .map_err(|_| CryptoError::InvalidMlDsaSignature)?;
        let sig = MlDsaSig::<MlDsa65>::decode(&enc).ok_or(CryptoError::InvalidMlDsaSignature)?;
        self.inner
            .verify(msg, &sig)
            .map_err(|_| CryptoError::InvalidMlDsaSignature)
    }
}

impl PqVerifier for MlDsa65PublicKey {
    fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<(), CryptoError> {
        self.verify_bytes(msg, sig)
    }
}

/// Classical Ed25519 keypair used **strictly** for pre-decoding DoS admission filtering.
#[derive(Clone)]
pub struct Ed25519AdmissionKeypair {
    seed: [u8; ED25519_SEED_LEN],
    signing_key: EdSigningKey,
    public_key: Ed25519AdmissionPublicKey,
}

impl Drop for Ed25519AdmissionKeypair {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl ZeroizeOnDrop for Ed25519AdmissionKeypair {}

impl Ed25519AdmissionKeypair {
    /// Generate a fresh Ed25519 admission keypair using OS randomness.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut seed = Zeroizing::new([0u8; ED25519_SEED_LEN]);
        getrandom::fill(&mut *seed).map_err(|e| CryptoError::PeerConfig(e.to_string()))?;
        Ok(Self::from_seed(*seed))
    }

    /// Construct from a 32-byte secret seed.
    #[must_use]
    pub fn from_seed(seed: [u8; ED25519_SEED_LEN]) -> Self {
        let signing_key = EdSigningKey::from_bytes(&seed);
        let verifying_key = signing_key.verifying_key();
        let public_key = Ed25519AdmissionPublicKey {
            inner: verifying_key,
            bytes: verifying_key.to_bytes(),
        };
        Self {
            seed,
            signing_key,
            public_key,
        }
    }

    /// Borrow the 32-byte secret seed.
    #[must_use]
    pub fn seed_bytes(&self) -> &[u8; ED25519_SEED_LEN] {
        &self.seed
    }

    /// Borrow the 32-byte Ed25519 public key.
    #[must_use]
    pub fn public_key(&self) -> &Ed25519AdmissionPublicKey {
        &self.public_key
    }

    /// Sign an admission header (`ClientHello` or `ManifestPacket`).
    #[must_use]
    pub fn sign(&self, msg: &[u8]) -> [u8; ED25519_SIG_LEN] {
        self.signing_key.sign(msg).to_bytes()
    }
}

impl AdmissionSigner for Ed25519AdmissionKeypair {
    fn sign_admission(&self, msg: &[u8]) -> [u8; 64] {
        self.sign(msg)
    }
}

/// Classical Ed25519 public key strictly typed for DoS admission verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ed25519AdmissionPublicKey {
    inner: EdVerifyingKey,
    bytes: [u8; ED25519_PK_LEN],
}

impl Ed25519AdmissionPublicKey {
    /// Parse a 32-byte Ed25519 public key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != ED25519_PK_LEN {
            return Err(CryptoError::InvalidKeyLength {
                expected: ED25519_PK_LEN,
                actual: bytes.len(),
            });
        }
        let mut raw = [0u8; ED25519_PK_LEN];
        raw.copy_from_slice(bytes);
        let inner =
            EdVerifyingKey::from_bytes(&raw).map_err(|_| CryptoError::InvalidEd25519PublicKey)?;
        Ok(Self { inner, bytes: raw })
    }

    /// Borrow the 32-byte public key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; ED25519_PK_LEN] {
        &self.bytes
    }

    /// Verify a 64-byte Ed25519 admission signature.
    pub fn verify(&self, msg: &[u8], sig_bytes: &[u8; ED25519_SIG_LEN]) -> Result<(), CryptoError> {
        let sig = EdSignature::from_bytes(sig_bytes);
        self.inner
            .verify(msg, &sig)
            .map_err(|_| CryptoError::InvalidEd25519Signature)
    }
}

impl AdmissionVerifier for Ed25519AdmissionPublicKey {
    fn verify_admission(&self, msg: &[u8], sig: &[u8; 64]) -> Result<(), CryptoError> {
        self.verify(msg, sig)
    }
}
