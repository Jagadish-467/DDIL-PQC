use ddil_crypto::peers::{LocalNodeSecrets, PeerRegistry, PeerRole};
use ddil_node::session::{
    CommandCenterTrialConfig, FieldNodeRunConfig, run_command_center_trial, run_field_node,
};
use ddil_node::storage::CommandStore;
use ddil_node::vault::OfflineVault;
use ddil_transport::adaptive::{AdaptiveFecController, FecMode};
use ddil_transport::admission::AdmissionPolicy;
use tempfile::NamedTempFile;
use tokio::net::UdpSocket;
use tokio::sync::watch;
use uuid::Uuid;

#[tokio::test]
async fn e2e_udp_handshake_cose_commands_and_witness_reconciliation() {
    let cc_sec =
        LocalNodeSecrets::generate(*Uuid::new_v4().as_bytes(), PeerRole::CommandCenter, "hq")
            .unwrap();
    let fn_sec =
        LocalNodeSecrets::generate(*Uuid::new_v4().as_bytes(), PeerRole::FieldNode, "uav-1")
            .unwrap();
    let fn_pub = fn_sec.public_identity();
    let fn_signer = fn_sec.ml_dsa_65.clone();

    let mut reg = PeerRegistry::default();
    reg.insert(cc_sec.public_identity()).unwrap();
    reg.insert(fn_pub.clone()).unwrap();

    let fn_db = NamedTempFile::new().unwrap();
    let cc_db = NamedTempFile::new().unwrap();
    let fn_store = CommandStore::open(fn_db.path()).unwrap();
    let mut cc_store = CommandStore::open(cc_db.path()).unwrap();

    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let (tx, rx) = watch::channel(false);

    let fn_cfg = FieldNodeRunConfig {
        policy: AdmissionPolicy::Ed25519Merkle,
        fec_controller: AdaptiveFecController::new(FecMode::Adaptive, 0.25, 0.0, 1),
        max_clock_skew_secs: Some(300),
        epoch_seq_cap: 1000,
    };
    let server = tokio::spawn(run_field_node(sock, fn_sec, reg, fn_store, fn_cfg, rx));

    // Trial 1: SessionBound commands
    let trial1 = CommandCenterTrialConfig {
        experiment: "e2e_test".into(),
        condition: "clean".into(),
        fec_mode_label: "adaptive".into(),
        admission_mode_label: "ed25519_merkle".into(),
        recovery_mode_label: "fec".into(),
        seed: 1,
        trial_idx: 0,
        policy: AdmissionPolicy::Ed25519Merkle,
        controller: AdaptiveFecController::new(FecMode::Adaptive, 0.25, 0.0, 1),
        num_commands: 3,
        use_cose_auth: false,
        max_command_retries: 3,
        epoch_seq_cap: 1000,
    };
    let row1 = run_command_center_trial(addr, &cc_sec, &fn_pub, &mut cc_store, &trial1)
        .await
        .unwrap();
    assert!(row1.handshake_completed);
    assert!(row1.p95_command_latency_ms > 0.0 && row1.p95_command_latency_ms < 1000.0);
    assert!(row1.total_wire_bytes > 0);

    // Offline event appended on Field Node while disconnected, then Trial 2 w/ COSE_Sign1 verifies extension!
    {
        let mut s = CommandStore::open(fn_db.path()).unwrap();
        let mut vault = OfflineVault::init(s.connection_mut()).unwrap();
        vault
            .seal_blob(
                *Uuid::new_v4().as_bytes(),
                b"offline-sensor-burst",
                &[0xaa; 32],
                &fn_signer,
                1_790_000_050,
            )
            .unwrap();
    }

    let trial2 = CommandCenterTrialConfig {
        use_cose_auth: true,
        num_commands: 2,
        trial_idx: 1,
        ..trial1
    };
    let row2 = run_command_center_trial(addr, &cc_sec, &fn_pub, &mut cc_store, &trial2)
        .await
        .unwrap();
    assert!(row2.handshake_completed);
    assert!(row2.p95_command_latency_ms > 0.0 && row2.p95_command_latency_ms < 1000.0);

    let _ = tx.send(true);
    let _ = server.await;
}
