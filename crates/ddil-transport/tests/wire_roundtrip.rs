use ddil_crypto::peers::LocalNodeSecrets;
use ddil_crypto::peers::PeerRole;
use ddil_crypto::{PROTOCOL_VERSION_V1, SUITE_ID_V1};
use ddil_transport::wire::{
    AeadFrame, CLIENT_HELLO_LEN, ClientHello, ControlKind, ControlPing, FLIGHT2_LOGICAL_LEN,
    FLIGHT3_LOGICAL_LEN, Flight2Logical, Flight3Logical, MANIFEST_PACKET_LEN, ManifestPacket,
    MsgType, SERVER_CONFIRM_PLAINTEXT_LEN, ServerConfirmPayload, ShardPacket, peek_header,
};
use uuid::Uuid;

#[test]
fn all_wire_packets_roundtrip_and_fit_mtu() {
    let id = *Uuid::new_v4().as_bytes();
    let secrets = LocalNodeSecrets::generate(id, PeerRole::CommandCenter, "cc").unwrap();
    let sid = [1, 2, 3, 4, 5, 6, 7, 8];

    // 1. ClientHello (137B)
    let mut ch = ClientHello {
        session_id: sid,
        protocol_ver: PROTOCOL_VERSION_V1,
        client_id: id,
        client_nonce: [0xaa; 32],
        suite_id: SUITE_ID_V1,
        timestamp_unix: 1_790_000_000,
        ed25519_sig: [0u8; 64],
    };
    ch.ed25519_sig = secrets.ed25519_admission.sign(&ch.unsigned_bytes());
    let ch_bytes = ch.to_bytes();
    assert_eq!(ch_bytes.len(), CLIENT_HELLO_LEN);
    assert_eq!(peek_header(&ch_bytes).unwrap(), (MsgType::ClientHello, sid));
    assert_eq!(ClientHello::from_bytes(&ch_bytes).unwrap(), ch);

    // 2. ManifestPacket (138B)
    let mut m = ManifestPacket {
        session_id: sid,
        flight_id: 2,
        sender_id: id,
        k: 10,
        n: 20,
        shard_len: 458,
        expiry_unix: 1_790_000_030,
        merkle_root: [0x11; 32],
        ed_sig: [0u8; 64],
    };
    m.ed_sig = secrets.ed25519_admission.sign(&m.unsigned_bytes());
    let m_bytes = m.to_bytes();
    assert_eq!(m_bytes.len(), MANIFEST_PACKET_LEN);
    assert_eq!(ManifestPacket::from_bytes(&m_bytes).unwrap(), m);

    // 3. ShardPacket (max depth 5, shard_len 458 -> 634B << 1200B MTU)
    let shard = ShardPacket {
        session_id: sid,
        flight_id: 2,
        shard_idx: 19,
        proof_depth: 5,
        merkle_proof: vec![[0x22; 32]; 5],
        shard_bytes: vec![0x33; 458],
    };
    let shard_bytes = shard.to_bytes().unwrap();
    assert_eq!(shard_bytes.len(), 16 + 5 * 32 + 458);
    assert!(shard_bytes.len() < 1200);
    assert_eq!(ShardPacket::from_bytes(&shard_bytes).unwrap(), shard);

    // 4. Flight2Logical (4,575B) & Flight3Logical (4,461B)
    let f2 = Flight2Logical {
        server_id: id,
        server_nonce: [0x55; 32],
        suite_id: SUITE_ID_V1,
        xwing_pk: [0x66; 1216],
        ml_dsa_65_sig: [0x77; 3309],
    };
    let f2_bytes = f2.to_bytes();
    assert_eq!(f2_bytes.len(), FLIGHT2_LOGICAL_LEN);
    assert_eq!(Flight2Logical::from_bytes(&f2_bytes).unwrap(), f2);

    let f3 = Flight3Logical {
        xwing_ct: [0x88; 1120],
        client_confirm_mac: [0x99; 32],
        ml_dsa_65_sig: [0xab; 3309],
    };
    let f3_bytes = f3.to_bytes();
    assert_eq!(f3_bytes.len(), FLIGHT3_LOGICAL_LEN);
    assert_eq!(Flight3Logical::from_bytes(&f3_bytes).unwrap(), f3);

    // 5. ServerConfirmPayload (64B) & AeadFrame
    let sc = ServerConfirmPayload {
        server_confirm_mac: [0xcd; 32],
        last_vault_checkpoint_hash: [0xef; 32],
    };
    let sc_bytes = sc.to_bytes();
    assert_eq!(sc_bytes.len(), SERVER_CONFIRM_PLAINTEXT_LEN);
    assert_eq!(ServerConfirmPayload::from_bytes(&sc_bytes).unwrap(), sc);

    let frame = AeadFrame {
        msg_type: MsgType::CommandFrame,
        session_id: sid,
        epoch: 3,
        seq_num: 42,
        ciphertext: vec![0x01; 64],
    };
    let frame_bytes = frame.to_bytes();
    assert_eq!(AeadFrame::from_bytes(&frame_bytes).unwrap(), frame);

    // 6. ControlPing (94B)
    let ping = ControlPing {
        session_id: sid,
        kind: ControlKind::AckServerConfirm,
        sender_id: id,
        ed_sig: [0xee; 64],
    };
    let ping_bytes = ping.to_bytes();
    assert_eq!(ControlPing::from_bytes(&ping_bytes).unwrap(), ping);
}

#[test]
fn rejects_malformed_magic_and_invalid_kn() {
    assert!(peek_header(b"NOPE123456789").is_err());
    let mut bad_m = [0u8; MANIFEST_PACKET_LEN];
    bad_m[0..4].copy_from_slice(b"DPQC");
    bad_m[4] = MsgType::Manifest as u8;
    bad_m[13] = 2;
    bad_m[30] = 10;
    bad_m[31] = 11; // unsupported n=11
    bad_m[32..34].copy_from_slice(&100u16.to_be_bytes());
    assert!(ManifestPacket::from_bytes(&bad_m).is_err());
}
