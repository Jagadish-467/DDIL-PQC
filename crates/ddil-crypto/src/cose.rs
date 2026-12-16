use crate::error::CryptoError;
use crate::sig::{MlDsa65Keypair, MlDsa65PublicKey};
use coset::{CborSerializable, CoseSign1, CoseSign1Builder, HeaderBuilder, iana};

/// Create an RFC 9964 `COSE_Sign1` envelope signed with `ML-DSA-65`.
pub fn sign_cose_mldsa65(
    signer: &MlDsa65Keypair,
    key_id: &[u8],
    payload: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let protected = HeaderBuilder::new()
        .algorithm(iana::Algorithm::ML_DSA_65)
        .key_id(key_id.to_vec())
        .build();

    let sign1 = CoseSign1Builder::new()
        .protected(protected)
        .payload(payload.to_vec())
        .create_signature(aad, |tbs| signer.sign_bytes(tbs).to_vec())
        .build();

    sign1
        .to_vec()
        .map_err(|e| CryptoError::CoseError(e.to_string()))
}

/// Verify an RFC 9964 `COSE_Sign1` envelope (`ML-DSA-65`) and return its inner payload.
pub fn verify_cose_mldsa65(
    verifier: &MlDsa65PublicKey,
    cose_bytes: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let sign1 =
        CoseSign1::from_slice(cose_bytes).map_err(|e| CryptoError::CoseError(e.to_string()))?;

    let alg = sign1
        .protected
        .header
        .alg
        .as_ref()
        .ok_or_else(|| CryptoError::CoseError("missing COSE algorithm header".to_string()))?;
    if *alg != coset::RegisteredLabelWithPrivate::Assigned(iana::Algorithm::ML_DSA_65) {
        return Err(CryptoError::CoseError(format!(
            "unexpected COSE algorithm (expected ML-DSA-65, got {alg:?})"
        )));
    }

    sign1
        .verify_signature(aad, |sig, tbs| verifier.verify_bytes(tbs, sig))
        .map_err(|e| CryptoError::CoseError(e.to_string()))?;

    sign1
        .payload
        .ok_or_else(|| CryptoError::CoseError("missing COSE payload".to_string()))
}
