use ddil_crypto::peers::{LocalNodeSecrets, PeerRegistry, PeerRole};
use ddil_transport::adaptive::{AdaptiveFecController, FecMode};
use ddil_transport::admission::{AdmissionPolicy, MAX_PENDING_HANDSHAKES};
use ddil_transport::error::TransportError;
use ddil_transport::handshake::{CommandCenterHandshake, FieldNodeHandshakeCoordinator};
use ddil_transport::wire::{MsgType, ShardPacket, peek_header};
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};
use uuid::Uuid;

fn setup_nodes() -> (LocalNodeSecrets, LocalNodeSecrets, PeerRegistry) {
    let cc_id = *Uuid::new_v4().as_bytes();
    let fn_id = *Uuid::new_v4().as_bytes();
    let cc = LocalNodeSecrets::generate(cc_id, PeerRole::CommandCenter, "hq").unwrap();
    let fn_node = LocalNodeSecrets::generate(fn_id, PeerRole::FieldNode, "uav-1").unwrap();
    let mut reg = PeerRegistry::default();
    reg.insert(cc.public_identity()).unwrap();
    reg.insert(fn_node.public_identity()).unwrap();
    (cc, fn_node, reg)
}

#[test]
fn full_4_flight_handshake_with_out_of_order_and_50_percent_shard_loss() {
    let (cc_sec, fn_sec, reg) = setup_nodes();
    let fn_pub = fn_sec.public_identity();
    let src_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 10, 2));
    let now = Instant::now();
    let now_unix = 1_790_000_000u64;

    let ctrl = AdaptiveFecController::new(FecMode::FixedRs20, 0.25, 0.25, 2);
    let mut coordinator = FieldNodeHandshakeCoordinator::new(
        fn_sec,
        reg,
        AdmissionPolicy::Ed25519Merkle,
        Some(300),
        [0x42; 32],
    );

    let (mut client, f1) = CommandCenterHandshake::start(
        [1, 1, 2, 2, 3, 3, 4, 4],
        [0xaa; 32],
        cc_sec,
        fn_pub,
        AdmissionPolicy::Ed25519Merkle,
        &ctrl,
        now_unix,
        now,
    );

    // Server handles Flight 1 -> produces Flight 2 (4 manifests + 20 shards)
    let (f2_pkts, est) = coordinator
        .handle_packet(src_ip, &f1, &ctrl, now_unix, now)
        .unwrap();
    assert!(est.is_none());

    // Simulate out-of-order delivery + 10/20 shard erasure on Flight 2:
    // Deliver 10 valid shards BEFORE any ManifestPacket arrives!
    let mut f2_manifests = Vec::new();
    let mut f2_shards = Vec::new();
    for pkt in f2_pkts {
        match peek_header(&pkt).unwrap().0 {
            MsgType::Manifest => f2_manifests.push(pkt),
            MsgType::Shard => f2_shards.push(pkt),
            _ => {}
        }
    }
    assert_eq!(f2_shards.len(), 20);

    // Deliver shards 10..20 (parity shards!) first, drop shards 0..10 (all data shards!)
    for pkt in &f2_shards[10..20] {
        let (out, done) = client.handle_packet(pkt, now_unix, now).unwrap();
        assert!(out.is_empty());
        assert!(done.is_none());
    }
    // Now deliver 1 surviving ManifestPacket -> pre-manifest shards flush, decode, produce Flight 3!
    let (f3_pkts, done) = client
        .handle_packet(&f2_manifests[0], now_unix, now)
        .unwrap();
    assert!(done.is_none());
    assert!(!f3_pkts.is_empty());

    // Drop 10 out of 20 Flight 3 shards and deliver manifest + remaining 10 shards
    let mut f3_manifests = Vec::new();
    let mut f3_shards = Vec::new();
    for pkt in f3_pkts {
        match peek_header(&pkt).unwrap().0 {
            MsgType::Manifest => f3_manifests.push(pkt),
            MsgType::Shard => f3_shards.push(pkt),
            _ => {}
        }
    }

    let mut f4_pkts = Vec::new();
    let mut server_est = None;
    let (out, est) = coordinator
        .handle_packet(src_ip, &f3_manifests[0], &ctrl, now_unix, now)
        .unwrap();
    assert!(out.is_empty() && est.is_none());

    for pkt in &f3_shards[5..15] {
        let (out, est) = coordinator
            .handle_packet(src_ip, pkt, &ctrl, now_unix, now)
            .unwrap();
        if !out.is_empty() {
            f4_pkts = out;
        }
        if est.is_some() {
            server_est = est;
        }
    }
    let mut server_session = server_est.expect("server completed handshake");
    assert_eq!(f4_pkts.len(), 1);

    // Client receives Flight 4 ServerConfirm
    let (ack_pkts, client_est) = client
        .handle_packet(&f4_pkts[0], now_unix, now)
        .unwrap();
    let mut client_session = client_est.expect("client completed handshake");
    assert_eq!(ack_pkts.len(), 1);
    assert_eq!(client_session.peer_vault_checkpoint_hash, [0x42; 32]);
    assert!(client_session.stats.fec_recovery_used);

    // Verify derived AEAD channels work bidirectionally!
    let (seq, ct) = client_session
        .c2s_cipher
        .seal_next(|_, _| b"aad".to_vec(), b"ping-command")
        .unwrap();
    let pt = server_session
        .c2s_cipher
        .open_at(0, seq, b"aad", &ct)
        .unwrap();
    assert_eq!(pt, b"ping-command");

    // Client ACK clears pending entry on server
    let _ = coordinator
        .handle_packet(src_ip, &ack_pkts[0], &ctrl, now_unix, now)
        .unwrap();
    assert_eq!(coordinator.pending_count(), 0);
}

#[test]
fn e2_shard_injection_blocked_by_merkle_vs_pollutes_post_decode() {
    for policy in [AdmissionPolicy::Ed25519Merkle, AdmissionPolicy::PostDecodeAuth] {
        let (cc_sec, fn_sec, reg) = setup_nodes();
        let fn_pub = fn_sec.public_identity();
        let src_ip = IpAddr::V4(Ipv4Addr::new(10, 1, 1, 5));
        let now = Instant::now();
        let now_unix = 1_790_000_000u64;
        let ctrl = AdaptiveFecController::new(FecMode::FixedRs15, 0.25, 0.15, 1);
        let mut coordinator =
            FieldNodeHandshakeCoordinator::new(fn_sec, reg, policy, Some(300), [0; 32]);

        let (mut client, f1) = CommandCenterHandshake::start(
            [7; 8],
            [0x11; 32],
            cc_sec,
            fn_pub,
            policy,
            &ctrl,
            now_unix,
            now,
        );
        let (f2_pkts, _) = coordinator
            .handle_packet(src_ip, &f1, &ctrl, now_unix, now)
            .unwrap();

        let manifest = f2_pkts
            .iter()
            .find(|p| peek_header(p).unwrap().0 == MsgType::Manifest)
            .unwrap()
            .clone();
        client.handle_packet(&manifest, now_unix, now).unwrap();

        let shards: Vec<Vec<u8>> = f2_pkts
            .into_iter()
            .filter(|p| peek_header(p).unwrap().0 == MsgType::Shard)
            .collect();

        // Attacker injects 3 forged shards for indices 0, 1, 2 BEFORE genuine shards arrive
        for idx in 0..3u8 {
            let mut forged = ShardPacket::from_bytes(&shards[idx as usize]).unwrap();
            forged.shard_bytes[0] ^= 0xff;
            forged.shard_bytes[17] ^= 0xaa;
            let res = client.handle_packet(&forged.to_bytes().unwrap(), now_unix, now);
            match policy {
                AdmissionPolicy::Ed25519Merkle => {
                    assert!(matches!(res, Err(TransportError::MerkleAdmissionFailed(_))));
                }
                AdmissionPolicy::PostDecodeAuth => {
                    // Baseline admits poisoned shard into slot without error!
                    assert!(res.is_ok());
                }
            }
        }

        // Now deliver all genuine shards 0..10
        let mut produced_f3 = false;
        let mut decode_or_auth_err = false;
        for pkt in &shards[0..10] {
            match client.handle_packet(pkt, now_unix, now) {
                Ok((out, _)) => {
                    if !out.is_empty() {
                        produced_f3 = true;
                    }
                }
                Err(_) => decode_or_auth_err = true,
            }
        }

        match policy {
            AdmissionPolicy::Ed25519Merkle => {
                assert!(produced_f3, "Merkle admission must recover cleanly");
                assert!(!decode_or_auth_err);
                assert_eq!(client.telemetry().admission.shards_rejected_merkle, 3);
            }
            AdmissionPolicy::PostDecodeAuth => {
                assert!(
                    decode_or_auth_err,
                    "PostDecodeAuth baseline must suffer RS/ML-DSA pollution failure"
                );
                assert!(!produced_f3);
            }
        }
    }
}

#[test]
fn pending_capacity_cap_and_replay_protection() {
    let (cc_sec, fn_sec, reg) = setup_nodes();
    let fn_pub = fn_sec.public_identity();
    let src_ip = IpAddr::V4(Ipv4Addr::new(10, 2, 2, 2));
    let now = Instant::now();
    let now_unix = 1_790_000_000u64;
    let ctrl = AdaptiveFecController::new(FecMode::NoFec, 0.25, 0.0, 1);
    let mut coordinator = FieldNodeHandshakeCoordinator::new(
        fn_sec,
        reg,
        AdmissionPolicy::Ed25519Merkle,
        Some(300),
        [0; 32],
    );

    let mut first_f1 = Vec::new();
    for i in 0..MAX_PENDING_HANDSHAKES {
        let (_, f1) = CommandCenterHandshake::start(
            [i as u8; 8],
            [i as u8; 32],
            cc_sec.clone(),
            fn_pub.clone(),
            AdmissionPolicy::Ed25519Merkle,
            &ctrl,
            now_unix,
            now,
        );
        if i == 0 {
            first_f1 = f1.clone();
        }
        assert!(coordinator.handle_packet(src_ip, &f1, &ctrl, now_unix, now).is_ok());
    }

    // Idempotent retry of pending ClientHello 0 succeeds (resends Flight 2)
    assert!(coordinator.handle_packet(src_ip, &first_f1, &ctrl, now_unix, now).is_ok());

    // 17th distinct pending handshake must be rejected
    let (_, extra_f1) = CommandCenterHandshake::start(
        [99; 8],
        [99; 32],
        cc_sec.clone(),
        fn_pub.clone(),
        AdmissionPolicy::Ed25519Merkle,
        &ctrl,
        now_unix,
        now,
    );
    assert!(matches!(
        coordinator.handle_packet(src_ip, &extra_f1, &ctrl, now_unix, now),
        Err(TransportError::PendingCapacityReached(16))
    ));

    // After 12s timeout, stale pending entries expire and replay cache still blocks first_f1
    let t_expired = now + Duration::from_secs(13);
    coordinator.poll_tick(t_expired);
    assert_eq!(coordinator.pending_count(), 0);
    assert!(matches!(
        coordinator.handle_packet(src_ip, &first_f1, &ctrl, now_unix, t_expired),
        Err(TransportError::ReplayedClientHello)
    ));
}
