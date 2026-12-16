use ddil_crypto::aead::DirectionalCipher;
use ddil_crypto::cose::{sign_cose_mldsa65, verify_cose_mldsa65};
use ddil_crypto::kdf::{
    compute_confirm_mac, derive_client_confirm_key, derive_session_keys, sha256_concat,
    verify_confirm_mac,
};
use ddil_crypto::peers::{LocalNodeSecrets, PeerRegistry, PeerRole};
use ddil_crypto::sig::{
    ED25519_PK_LEN, ED25519_SIG_LEN, Ed25519AdmissionKeypair, ML_DSA_65_PK_LEN,
    ML_DSA_65_SIG_LEN, MlDsa65Keypair, transcript_digest,
};
use ddil_crypto::{CryptoError, PROTOCOL_VERSION_V1, SUITE_ID_V1, SuitePolicy};
use uuid::Uuid;
use zeroize::Zeroizing;

#[test]
fn suite_policy_rejects_downgrade() {
    assert!(SuitePolicy::validate(PROTOCOL_VERSION_V1, SUITE_ID_V1).is_ok());
    assert!(matches!(
        SuitePolicy::validate(0x0099, SUITE_ID_V1),
        Err(CryptoError::UnsupportedProtocolVersion(0x0099))
    ));
    assert!(matches!(
        SuitePolicy::validate(PROTOCOL_VERSION_V1, 0x0002),
        Err(CryptoError::UnsupportedSuiteId(0x0002))
    ));
}

#[test]
fn mldsa65_and_ed25519_exact_wire_sizes() {
    let ml = MlDsa65Keypair::generate().unwrap();
    assert_eq!(ml.public_key().as_bytes().len(), ML_DSA_65_PK_LEN);
    assert_eq!(ML_DSA_65_PK_LEN, 1952);
    let digest = transcript_digest(b"DDIL-F2", &[b"flight1", b"flight2"]);
    let sig = ml.sign_bytes(&digest);
    assert_eq!(sig.len(), ML_DSA_65_SIG_LEN);
    assert_eq!(ML_DSA_65_SIG_LEN, 3309);
    ml.public_key().verify_bytes(&digest, &sig).unwrap();

    let mut bad_sig = sig;
    bad_sig[10] ^= 0xff;
    assert!(ml.public_key().verify_bytes(&digest, &bad_sig).is_err());

    let ed = Ed25519AdmissionKeypair::generate().unwrap();
    assert_eq!(ed.public_key().as_bytes().len(), ED25519_PK_LEN);
    let ed_sig = ed.sign(b"manifest");
    assert_eq!(ed_sig.len(), ED25519_SIG_LEN);
    ed.public_key().verify(b"manifest", &ed_sig).unwrap();
    assert!(ed.public_key().verify(b"tampered", &ed_sig).is_err());
}

#[test]
fn two_stage_key_schedule_and_aead_replay_window() {
    let ss = [0x42u8; 32];
    let th_f3 = sha256_concat(&[b"f1", b"f2", b"xwing_ct"]);
    let c2s_confirm = derive_client_confirm_key(&th_f3, &ss).unwrap();
    let mac_c = compute_confirm_mac(&c2s_confirm, &th_f3);
    verify_confirm_mac(&c2s_confirm, &th_f3, &mac_c).unwrap();

    let mut bad_mac = mac_c;
    bad_mac[0] ^= 1;
    assert!(verify_confirm_mac(&c2s_confirm, &th_f3, &bad_mac).is_err());

    let th = sha256_concat(&[b"f1", b"f2", b"f3_full"]);
    let keys = derive_session_keys(&th, &ss).unwrap();
    assert_ne!(&*keys.c2s_key, &*keys.s2c_key);
    assert_ne!(&*keys.c2s_key, &*keys.vault_kek);

    let mut tx = DirectionalCipher::new(Zeroizing::new(*keys.c2s_key), 1, 0);
    let mut rx = DirectionalCipher::new(Zeroizing::new(*keys.c2s_key), 1, 0);

    let aad_fn = |epoch: u32, seq: u64| {
        let mut aad = Vec::with_capacity(12);
        aad.extend_from_slice(&epoch.to_be_bytes());
        aad.extend_from_slice(&seq.to_be_bytes());
        aad
    };

    let (s0, ct0) = tx.seal_next(aad_fn, b"cmd-0").unwrap();
    let (s1, ct1) = tx.seal_next(aad_fn, b"cmd-1").unwrap();
    assert_eq!((s0, s1), (0, 1));

    // Deliver out of order: seq 1 then seq 0
    assert_eq!(rx.open_at(1, 1, &aad_fn(1, 1), &ct1).unwrap(), b"cmd-1");
    assert_eq!(rx.open_at(1, 0, &aad_fn(1, 0), &ct0).unwrap(), b"cmd-0");
    // Replay must fail
    assert!(matches!(
        rx.open_at(1, 1, &aad_fn(1, 1), &ct1),
        Err(CryptoError::ReplayedSequence(1))
    ));
    // Epoch ceiling must trigger rekey error
    tx.set_max_seq_per_epoch(2);
    assert!(matches!(
        tx.seal_next(aad_fn, b"cmd-2"),
        Err(CryptoError::EpochSequenceExhausted)
    ));
}

#[test]
fn peers_toml_and_cose_mldsa65_roundtrip() {
    let id1 = *Uuid::new_v4().as_bytes();
    let id2 = *Uuid::new_v4().as_bytes();
    let sec1 = LocalNodeSecrets::generate(id1, PeerRole::CommandCenter, "hq").unwrap();
    let sec2 = LocalNodeSecrets::generate(id2, PeerRole::FieldNode, "uav-1").unwrap();

    let sec1_toml = sec1.to_toml_string().unwrap();
    let sec1_reloaded = LocalNodeSecrets::from_toml_str(&sec1_toml).unwrap();
    assert_eq!(
        sec1_reloaded.ml_dsa_65.public_key().as_bytes(),
        sec1.ml_dsa_65.public_key().as_bytes()
    );

    let mut reg = PeerRegistry::default();
    reg.insert(sec1.public_identity()).unwrap();
    reg.insert(sec2.public_identity()).unwrap();
    let peers_toml = reg.to_toml_string().unwrap();
    let reg_reloaded = PeerRegistry::from_toml_str(&peers_toml).unwrap();
    assert_eq!(
        reg_reloaded.get(&id2).unwrap().ed25519_pk.as_bytes(),
        sec2.ed25519_admission.public_key().as_bytes()
    );

    let cose = sign_cose_mldsa65(&sec1.ml_dsa_65, &id1, b"launch-recon", b"aad-v1").unwrap();
    let pt = verify_cose_mldsa65(sec1.ml_dsa_65.public_key(), &cose, b"aad-v1").unwrap();
    assert_eq!(pt, b"launch-recon");
    assert!(verify_cose_mldsa65(sec1.ml_dsa_65.public_key(), &cose, b"wrong-aad").is_err());
}
