use crate::error::CryptoError;
use crate::suite::KemProvider;
use rand_core::{CryptoRng, TryCryptoRng};
use x_wing::{
    DecapsulationKeyRejectNonContrib, Encapsulate, EncapsulationKey, Kem, KeyExport,
    TryDecapsulate, XWingKem,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// X-Wing (draft-11) encapsulation public key size in bytes (`1184 + 32`).
pub const XWING_PK_LEN: usize = x_wing::ENCAPSULATION_KEY_SIZE;
/// X-Wing (draft-11) ciphertext size in bytes (`1088 + 32`).
pub const XWING_CT_LEN: usize = x_wing::CIPHERTEXT_SIZE;
/// X-Wing shared secret size in bytes.
pub const XWING_SS_LEN: usize = 32;
/// X-Wing secret seed size in bytes.
pub const XWING_SEED_LEN: usize = x_wing::DECAPSULATION_KEY_SIZE;

/// X-Wing encapsulation (public) key wrapper.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XWingPublicKey {
    inner: EncapsulationKey,
    bytes: [u8; XWING_PK_LEN],
}

impl XWingPublicKey {
    /// Parse a 1,216-byte X-Wing encapsulation key (validates ML-KEM-768 modulus encoding).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != XWING_PK_LEN {
            return Err(CryptoError::InvalidKeyLength {
                expected: XWING_PK_LEN,
                actual: bytes.len(),
            });
        }
        let inner =
            EncapsulationKey::try_from(bytes).map_err(|_| CryptoError::InvalidKemPublicKey)?;
        let mut raw = [0u8; XWING_PK_LEN];
        raw.copy_from_slice(bytes);
        Ok(Self { inner, bytes: raw })
    }

    /// Borrow the 1,216-byte serialized public key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; XWING_PK_LEN] {
        &self.bytes
    }

    /// Encapsulate using system CSPRNG (`getrandom`).
    #[must_use]
    pub fn encapsulate(&self) -> (XWingCiphertext, Zeroizing<[u8; XWING_SS_LEN]>) {
        let (ct, ss) = self.inner.encapsulate();
        let mut ct_bytes = [0u8; XWING_CT_LEN];
        ct_bytes.copy_from_slice(&ct);
        let mut ss_bytes = Zeroizing::new([0u8; XWING_SS_LEN]);
        ss_bytes.copy_from_slice(&ss);
        (XWingCiphertext(ct_bytes), ss_bytes)
    }

    /// Encapsulate using a caller-supplied CSPRNG.
    pub fn encapsulate_with_rng<R: CryptoRng + ?Sized>(
        &self,
        rng: &mut R,
    ) -> (XWingCiphertext, Zeroizing<[u8; XWING_SS_LEN]>) {
        let (ct, ss) = self.inner.encapsulate_with_rng(rng);
        let mut ct_bytes = [0u8; XWING_CT_LEN];
        ct_bytes.copy_from_slice(&ct);
        let mut ss_bytes = Zeroizing::new([0u8; XWING_SS_LEN]);
        ss_bytes.copy_from_slice(&ss);
        (XWingCiphertext(ct_bytes), ss_bytes)
    }

    /// Deterministic encapsulation from 64 bytes of randomness (`ml_kem || x25519`) for KAT verification.
    #[must_use]
    pub fn encapsulate_deterministic(
        &self,
        eseed: &[u8; 64],
    ) -> (XWingCiphertext, Zeroizing<[u8; XWING_SS_LEN]>) {
        let (ct, ss) = self.inner.encapsulate_deterministic(eseed.into());
        let mut ct_bytes = [0u8; XWING_CT_LEN];
        ct_bytes.copy_from_slice(&ct);
        let mut ss_bytes = Zeroizing::new([0u8; XWING_SS_LEN]);
        ss_bytes.copy_from_slice(&ss);
        (XWingCiphertext(ct_bytes), ss_bytes)
    }
}

/// X-Wing ciphertext wrapper (`1,120` bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XWingCiphertext([u8; XWING_CT_LEN]);

impl XWingCiphertext {
    /// Parse a 1,120-byte X-Wing ciphertext.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != XWING_CT_LEN {
            return Err(CryptoError::InvalidCiphertextLength {
                expected: XWING_CT_LEN,
                actual: bytes.len(),
            });
        }
        let mut raw = [0u8; XWING_CT_LEN];
        raw.copy_from_slice(bytes);
        Ok(Self(raw))
    }

    /// Borrow the 1,120-byte ciphertext.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; XWING_CT_LEN] {
        &self.0
    }
}

/// X-Wing decapsulation secret key enforcing non-contributory X25519 rejection and drop zeroization.
pub struct XWingSecretKey {
    inner: DecapsulationKeyRejectNonContrib,
    seed_bytes: [u8; XWING_SEED_LEN],
}

impl Drop for XWingSecretKey {
    fn drop(&mut self) {
        self.seed_bytes.zeroize();
    }
}

impl ZeroizeOnDrop for XWingSecretKey {}

impl XWingSecretKey {
    /// Generate a fresh ephemeral X-Wing keypair from OS randomness.
    #[must_use]
    pub fn generate() -> (Self, XWingPublicKey) {
        let (sk, pk) = XWingKem::generate_keypair();
        let seed_arr = sk.to_bytes();
        let mut seed_bytes = [0u8; XWING_SEED_LEN];
        seed_bytes.copy_from_slice(&seed_arr);
        let sk_reject = DecapsulationKeyRejectNonContrib::from(seed_bytes);
        let pk_bytes_arr = pk.to_bytes();
        let mut pk_bytes = [0u8; XWING_PK_LEN];
        pk_bytes.copy_from_slice(&pk_bytes_arr);
        (
            Self {
                inner: sk_reject,
                seed_bytes,
            },
            XWingPublicKey {
                inner: pk,
                bytes: pk_bytes,
            },
        )
    }

    /// Construct keypair deterministically from a 32-byte seed (used in KATs).
    #[must_use]
    pub fn from_seed(seed: [u8; XWING_SEED_LEN]) -> (Self, XWingPublicKey) {
        let sk_reject = DecapsulationKeyRejectNonContrib::from(seed);
        let pk = x_wing::Decapsulator::encapsulation_key(&sk_reject).clone();
        let pk_bytes_arr = pk.to_bytes();
        let mut pk_bytes = [0u8; XWING_PK_LEN];
        pk_bytes.copy_from_slice(&pk_bytes_arr);
        (
            Self {
                inner: sk_reject,
                seed_bytes: seed,
            },
            XWingPublicKey {
                inner: pk,
                bytes: pk_bytes,
            },
        )
    }

    /// Generate a keypair from a caller-provided RNG (used in KATs).
    pub fn generate_from_rng<R: TryCryptoRng + ?Sized>(rng: &mut R) -> Result<(Self, XWingPublicKey), R::Error> {
        let mut seed = [0u8; XWING_SEED_LEN];
        rng.try_fill_bytes(&mut seed)?;
        let res = Self::from_seed(seed);
        seed.zeroize();
        Ok(res)
    }

    /// Borrow seed bytes (for KAT assertions only).
    #[must_use]
    pub fn seed_bytes(&self) -> &[u8; XWING_SEED_LEN] {
        &self.seed_bytes
    }

    /// Decapsulate ciphertext and reject non-contributory X25519 ephemeral keys.
    pub fn decapsulate(&self, ct: &XWingCiphertext) -> Result<Zeroizing<[u8; XWING_SS_LEN]>, CryptoError> {
        let ct_arr = x_wing::Ciphertext::from(ct.0);
        let ss = self
            .inner
            .try_decapsulate(&ct_arr)
            .map_err(|_| CryptoError::NonContributoryKeyExchange)?;
        let mut ss_bytes = Zeroizing::new([0u8; XWING_SS_LEN]);
        ss_bytes.copy_from_slice(&ss);
        Ok(ss_bytes)
    }
}

/// Pinned X-Wing (draft-11) KEM provider implementation.
pub struct XWingProvider;

impl KemProvider for XWingProvider {
    type PublicKey = XWingPublicKey;
    type SecretKey = XWingSecretKey;
    type Ciphertext = XWingCiphertext;

    fn generate_ephemeral() -> (Self::SecretKey, Self::PublicKey) {
        XWingSecretKey::generate()
    }

    fn encapsulate(pk: &Self::PublicKey) -> (Self::Ciphertext, Zeroizing<[u8; 32]>) {
        pk.encapsulate()
    }

    fn decapsulate(
        sk: &Self::SecretKey,
        ct: &Self::Ciphertext,
    ) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        sk.decapsulate(ct)
    }
}
