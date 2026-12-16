use core::convert::Infallible;
use ddil_crypto::xwing::{
    XWING_CT_LEN, XWING_PK_LEN, XWingCiphertext, XWingPublicKey, XWingSecretKey,
};
use rand_core::{TryCryptoRng, TryRng, utils};
use serde::Deserialize;

#[derive(Deserialize)]
struct XWingVector {
    #[serde(with = "hex::serde")]
    seed: Vec<u8>,
    #[serde(with = "hex::serde")]
    eseed: Vec<u8>,
    #[serde(with = "hex::serde")]
    ss: [u8; 32],
    #[serde(with = "hex::serde")]
    sk: [u8; 32],
    #[serde(with = "hex::serde")]
    pk: Vec<u8>,
    #[serde(with = "hex::serde")]
    ct: Vec<u8>,
}

struct SeedRng(Vec<u8>);

impl TryRng for SeedRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        utils::next_word_via_fill(self)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        utils::next_word_via_fill(self)
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        dest.copy_from_slice(&self.0[..dest.len()]);
        self.0.drain(..dest.len());
        Ok(())
    }
}

impl TryCryptoRng for SeedRng {}

#[test]
fn xwing_official_test_vectors() {
    let raw = include_str!("vectors/xwing_test_vectors.json");
    let vectors: Vec<XWingVector> = serde_json::from_str(raw).expect("valid X-Wing vector JSON");
    assert!(!vectors.is_empty());

    for vec in vectors {
        let mut rng = SeedRng(vec.seed);
        let (sk, pk) = XWingSecretKey::generate_from_rng(&mut rng).expect("infallible seed rng");
        assert_eq!(sk.seed_bytes(), &vec.sk);
        assert_eq!(pk.as_bytes().len(), XWING_PK_LEN);
        assert_eq!(pk.as_bytes().as_slice(), vec.pk.as_slice());

        let eseed: [u8; 64] = vec.eseed.try_into().expect("64-byte eseed");
        let (ct, ss_enc) = pk.encapsulate_deterministic(&eseed);
        assert_eq!(ct.as_bytes().len(), XWING_CT_LEN);
        assert_eq!(ct.as_bytes().as_slice(), vec.ct.as_slice());
        assert_eq!(&*ss_enc, &vec.ss);

        let pk_parsed = XWingPublicKey::from_bytes(&vec.pk).expect("valid X-Wing pk");
        let ct_parsed = XWingCiphertext::from_bytes(&vec.ct).expect("valid X-Wing ct");
        let ss_dec = sk.decapsulate(&ct_parsed).expect("contributory decaps");
        assert_eq!(&*ss_dec, &vec.ss);
        assert_eq!(pk_parsed.as_bytes(), pk.as_bytes());
    }
}

#[test]
fn xwing_rejects_non_contributory_x25519_ciphertext() {
    let (sk, pk) = XWingSecretKey::generate();
    let (valid_ct, _) = pk.encapsulate();
    let mut poisoned = *valid_ct.as_bytes();
    // Overwrite X25519 ct_x [1088..1120] with all-zero low-order point
    poisoned[1088..].fill(0);
    let ct = XWingCiphertext::from_bytes(&poisoned).unwrap();
    let res = sk.decapsulate(&ct);
    assert!(res.is_err(), "non-contributory X25519 point must be rejected");
}
