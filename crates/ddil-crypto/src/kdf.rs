use crate::error::CryptoError;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const INFO_C2S_KEY: &[u8] = b"ddil-pqc v1 c2s";
pub const INFO_S2C_KEY: &[u8] = b"ddil-pqc v1 s2c";
pub const INFO_C2S_MAC: &[u8] = b"ddil-pqc v1 c2s-mac";
pub const INFO_S2C_MAC: &[u8] = b"ddil-pqc v1 s2c-mac";
pub const INFO_VAULT_KEK: &[u8] = b"ddil-pqc v1 vault-kek";

type HmacSha256 = Hmac<Sha256>;

/// Session keys derived via HKDF-SHA-256 from `prk = HKDF-Extract(th, ss_xwing)`.
#[derive(Clone)]
pub struct SessionKeys {
    pub c2s_key: Zeroizing<[u8; 32]>,
    pub s2c_key: Zeroizing<[u8; 32]>,
    pub s2c_confirm: Zeroizing<[u8; 32]>,
    pub vault_kek: Zeroizing<[u8; 32]>,
}

impl Drop for SessionKeys {
    fn drop(&mut self) {
        self.c2s_key.zeroize();
        self.s2c_key.zeroize();
        self.s2c_confirm.zeroize();
        self.vault_kek.zeroize();
    }
}

impl ZeroizeOnDrop for SessionKeys {}

/// Compute `SHA-256` over concatenated byte slices.
#[must_use]
pub fn sha256_concat(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// Stage 1 key confirmation key (`c2s_confirm`) from preliminary transcript `th_f3`
/// (`SHA-256(Flight1_bytes || Flight2_logical || xwing_ct)`), resolving circularity with
/// `client_confirm_mac` inside Flight 3.
pub fn derive_client_confirm_key(
    th_f3: &[u8; 32],
    ss_xwing: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let (_, hk) = Hkdf::<Sha256>::extract(Some(th_f3.as_slice()), ss_xwing.as_slice());
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(INFO_C2S_MAC, &mut *out)
        .map_err(|_| CryptoError::KdfFailed)?;
    Ok(out)
}

/// Stage 2 full session key schedule from `th = SHA-256(Flight1_bytes || Flight2_logical || Flight3_logical)`.
pub fn derive_session_keys(
    th: &[u8; 32],
    ss_xwing: &[u8; 32],
) -> Result<SessionKeys, CryptoError> {
    let (_, hk) = Hkdf::<Sha256>::extract(Some(th.as_slice()), ss_xwing.as_slice());
    Ok(SessionKeys {
        c2s_key: expand_32(&hk, INFO_C2S_KEY)?,
        s2c_key: expand_32(&hk, INFO_S2C_KEY)?,
        s2c_confirm: expand_32(&hk, INFO_S2C_MAC)?,
        vault_kek: expand_32(&hk, INFO_VAULT_KEK)?,
    })
}

fn expand_32(hk: &Hkdf<Sha256>, info: &[u8]) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(info, &mut *out)
        .map_err(|_| CryptoError::KdfFailed)?;
    Ok(out)
}

/// Compute `HMAC-SHA-256(confirm_key, transcript_hash)`.
#[must_use]
pub fn compute_confirm_mac(key: &[u8; 32], transcript_hash: &[u8; 32]) -> [u8; 32] {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(key).expect("32-byte HMAC key");
    mac.update(transcript_hash);
    mac.finalize().into_bytes().into()
}

/// Verify `HMAC-SHA-256(confirm_key, transcript_hash)` in constant time.
pub fn verify_confirm_mac(
    key: &[u8; 32],
    transcript_hash: &[u8; 32],
    expected_mac: &[u8; 32],
) -> Result<(), CryptoError> {
    let computed = compute_confirm_mac(key, transcript_hash);
    if computed.ct_eq(expected_mac).into() {
        Ok(())
    } else {
        Err(CryptoError::ConfirmMacMismatch)
    }
}
