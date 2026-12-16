use ddil_crypto::peers::{LocalNodeSecrets, PeerRole};
use ddil_transport::adaptive::{AdaptiveFecController, FecMode};
use ddil_transport::admission::{
    AdmissionPolicy, FlightCollector, INVALID_MANIFEST_THRESHOLD, MAX_PRE_MANIFEST_SHARDS,
    PRE_MANIFEST_HOLD_TTL, SourceRateLimiter,
};
use ddil_transport::fec::RsCodec;
use ddil_transport::merkle::{ShardMerkleTree, verify_shard_proof};
use ddil_transport::wire::{FLIGHT2_LOGICAL_LEN, ManifestPacket, ShardPacket};
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};
use uuid::Uuid;

#[test]
fn rs_recovers_all_tiers_up_to_n_minus_k_erasures() {
    let payload: Vec<u8> = (0..FLIGHT2_LOGICAL_LEN).map(|i| (i % 251) as u8).collect();
    for &n in &[10u8, 13, 15, 20] {
        let rs = RsCodec::new(n).unwrap();
        let (shard_len, shards) = rs.encode(&payload).unwrap();
        let max_drop = (n - 10) as usize;

        // Drop first max_drop data shards (worst-case burst at start of flight)
        let mut slots: Vec<Option<Vec<u8>>> = shards.into_iter().map(Some).collect();
        for slot in slots.iter_mut().take(max_drop) {
            *slot = None;
        }
        let recovered = rs
            .decode(&mut slots, shard_len, payload.len(), true)
            .unwrap();
        assert_eq!(recovered, payload, "failed recovery for RS({n}, 10)");

        // Dropping max_drop + 1 on fresh encoded shards must fail
        if max_drop > 0 {
            for slot in slots.iter_mut().take(max_drop + 1) {
                *slot = None;
            }
            assert!(rs.decode(&mut slots, shard_len, payload.len(), true).is_err());
        }
    }
}

#[test]
fn merkle_proof_and_pre_manifest_holding_ring_bounds() {
    let peer_sec =
        LocalNodeSecrets::generate(*Uuid::new_v4().as_bytes(), PeerRole::FieldNode, "fn").unwrap();
    let peer_pub = peer_sec.public_identity();
    let payload = vec![0x7au8; FLIGHT2_LOGICAL_LEN];

    let rs = RsCodec::new(15).unwrap();
    let (shard_len, shards) = rs.encode(&payload).unwrap();
    let tree = ShardMerkleTree::build(&shards).unwrap();
    assert_eq!(tree.depth(), 4);

    let sid = [9u8; 8];
    let now = Instant::now();
    let now_unix = 1_790_000_000;

    let mut manifest = ManifestPacket {
        session_id: sid,
        flight_id: 2,
        sender_id: peer_pub.node_id,
        k: 10,
        n: 15,
        shard_len: shard_len as u16,
        expiry_unix: now_unix + 30,
        merkle_root: tree.root(),
        ed_sig: [0u8; 64],
    };
    manifest.ed_sig = peer_sec
        .ed25519_admission
        .sign(&manifest.unsigned_bytes());

    // Tampered shard fails Merkle verification
    let bad_shard = vec![0x99u8; shard_len];
    let proof0 = tree.proof(0).unwrap();
    assert!(verify_shard_proof(&tree.root(), 15, 0, &proof0, &bad_shard).is_err());
    assert!(verify_shard_proof(&tree.root(), 15, 0, &proof0, &shards[0]).is_ok());

    // Pre-manifest holding ring buffers up to 16 out-of-order shards, expires stale (>500ms),
    // and flushes + Merkle-verifies fresh shards when manifest arrives
    let mut collector = FlightCollector::new(sid, 2, AdmissionPolicy::Ed25519Merkle);

    // Insert shard 0 at t=0 (will expire at t=600ms)
    let pkt0 = ShardPacket {
        session_id: sid,
        flight_id: 2,
        shard_idx: 0,
        proof_depth: tree.depth(),
        merkle_proof: tree.proof(0).unwrap(),
        shard_bytes: shards[0].clone(),
    };
    assert!(!collector.ingest_shard(pkt0, now).unwrap());

    // Insert shards 1..=10 at t=400ms (still fresh at t=600ms)
    let t_fresh = now + Duration::from_millis(400);
    for idx in 1..=10u8 {
        let pkt = ShardPacket {
            session_id: sid,
            flight_id: 2,
            shard_idx: idx,
            proof_depth: tree.depth(),
            merkle_proof: tree.proof(idx).unwrap(),
            shard_bytes: shards[idx as usize].clone(),
        };
        assert!(!collector.ingest_shard(pkt, t_fresh).unwrap());
    }

    // Ring cap 16 check
    for idx in 11..15u8 {
        let pkt = ShardPacket {
            session_id: sid,
            flight_id: 2,
            shard_idx: idx,
            proof_depth: tree.depth(),
            merkle_proof: tree.proof(idx).unwrap(),
            shard_bytes: shards[idx as usize].clone(),
        };
        let _ = collector.ingest_shard(pkt, t_fresh).unwrap();
    }
    assert_eq!(collector.stats.shards_buffered_pre_manifest, 15);

    // At t=600ms (>500ms after t=0, <=500ms after t=400ms), shard 0 expires while 1..=10 flush
    let t_manifest = now + PRE_MANIFEST_HOLD_TTL + Duration::from_millis(100);
    collector
        .ingest_manifest(manifest, &peer_pub, now_unix, t_manifest)
        .unwrap();
    assert_eq!(collector.stats.shards_expired_pre_manifest, 1);
    assert!(collector.ready_to_decode());
    assert_eq!(collector.admitted_count(), 14);
}

#[test]
fn adaptive_controller_tiers_and_rate_limiter() {
    let mut ctrl = AdaptiveFecController::new(FecMode::Adaptive, 1.0, 0.01, 3);
    assert_eq!(ctrl.select().n, 10);
    assert_eq!(ctrl.select().manifest_copies, 1);

    ctrl.record_loss_sample(0.05);
    assert_eq!(ctrl.select().n, 13);
    assert_eq!(ctrl.select().manifest_copies, 2);

    ctrl.record_loss_sample(0.15);
    assert_eq!(ctrl.select().n, 15);
    assert_eq!(ctrl.select().manifest_copies, 3);

    ctrl.record_loss_sample(0.25);
    assert_eq!(ctrl.select().n, 20);
    assert_eq!(ctrl.select().manifest_copies, 4);

    let scheduled = ctrl.schedule_flight(vec![0xAA], (0..10).map(|i| vec![i as u8]).collect(), 2);
    assert_eq!(scheduled.len(), 12);
    assert_eq!(scheduled[0], vec![0xAA]); // manifest copy first

    // Rate limiter check
    let mut rl = SourceRateLimiter::default();
    let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 55));
    let t0 = Instant::now();
    for _ in 0..INVALID_MANIFEST_THRESHOLD {
        rl.record_invalid(ip, t0);
    }
    assert!(rl.is_blocked(ip, t0 + Duration::from_secs(1)));
    assert!(!rl.is_blocked(ip, t0 + Duration::from_secs(6)));

    let _ = MAX_PRE_MANIFEST_SHARDS;
}
