use ddil_crypto::peers::{LocalNodeSecrets, PeerRole};
use ddil_node::command::{CommandAuthorization, CommandEnvelope, IdempotencyMode};
use ddil_node::error::NodeError;
use ddil_node::session::execute_command_on_node;
use ddil_node::storage::{CommandState, CommandStore};
use ddil_node::vault::{OfflineVault, verify_checkpoint_extension};
use tempfile::NamedTempFile;
use uuid::Uuid;

#[test]
fn five_state_lifecycle_dedup_and_crash_reconciliation() {
    let tmp = NamedTempFile::new().unwrap();
    let mut store = CommandStore::open(tmp.path()).unwrap();

    let cc = LocalNodeSecrets::generate(*Uuid::new_v4().as_bytes(), PeerRole::CommandCenter, "cc")
        .unwrap();
    let fn_node =
        LocalNodeSecrets::generate(*Uuid::new_v4().as_bytes(), PeerRole::FieldNode, "fn").unwrap();
    let cc_pub = cc.public_identity();
    let vault_kek = [0x33u8; 32];
    let now = 1_790_000_000u64;

    // 1. Normal execution -> EXECUTED -> ACKNOWLEDGED + cached dedup
    let cmd_id = *Uuid::new_v4().as_bytes();
    let cmd = CommandEnvelope {
        command_uuid: cmd_id,
        epoch: 0,
        seq_num: 1,
        ttl_unix: now + 60,
        idempotency_mode: IdempotencyMode::NonIdempotent,
        command_type: "ACTUATE_RELAY".into(),
        payload: b"ch1".to_vec(),
        authorization: CommandAuthorization::SessionBound {
            issuer_id: cc_pub.node_id,
            role: "ops".into(),
            issued_unix: now,
        },
    };
    let receipt =
        execute_command_on_node(&mut store, &cmd, &cc_pub, &fn_node.ml_dsa_65, &vault_kek, now)
            .unwrap();
    assert_eq!(receipt.state, "EXECUTED");
    assert!(!receipt.uncertain_after_crash);

    store.record_acknowledged(&cmd_id, now + 1).unwrap();
    assert_eq!(
        store.get_state(&cmd_id).unwrap(),
        Some(CommandState::Acknowledged)
    );

    // Retransmission returns cached ACKNOWLEDGED receipt without re-executing
    let dedup = execute_command_on_node(
        &mut store,
        &cmd,
        &cc_pub,
        &fn_node.ml_dsa_65,
        &vault_kek,
        now + 2,
    )
    .unwrap();
    assert_eq!(dedup.state, "ACKNOWLEDGED");
    assert_eq!(dedup.outcome_bytes, receipt.outcome_bytes);

    // 2. Simulate power loss mid-EXECUTION_PENDING for one idempotent and one non-idempotent command
    let idem_id = *Uuid::new_v4().as_bytes();
    let idem_cmd = CommandEnvelope {
        command_uuid: idem_id,
        epoch: 0,
        seq_num: 2,
        ttl_unix: now + 60,
        idempotency_mode: IdempotencyMode::Idempotent,
        command_type: "PING".into(),
        payload: vec![],
        authorization: CommandAuthorization::SessionBound {
            issuer_id: cc_pub.node_id,
            role: "ops".into(),
            issued_unix: now,
        },
    };
    store.record_received(&idem_cmd, now).unwrap();
    store
        .advance_state(&idem_id, CommandState::Authorized, now)
        .unwrap();
    store
        .advance_state(&idem_id, CommandState::ExecutionPending, now)
        .unwrap();

    let non_idem_id = *Uuid::new_v4().as_bytes();
    let non_idem_cmd = CommandEnvelope {
        command_uuid: non_idem_id,
        epoch: 0,
        seq_num: 3,
        ttl_unix: now + 60,
        idempotency_mode: IdempotencyMode::NonIdempotent,
        command_type: "ACTUATE_RELAY".into(),
        payload: b"deploy".to_vec(),
        authorization: CommandAuthorization::SessionBound {
            issuer_id: cc_pub.node_id,
            role: "ops".into(),
            issued_unix: now,
        },
    };
    store.record_received(&non_idem_cmd, now).unwrap();
    store
        .advance_state(&non_idem_id, CommandState::Authorized, now)
        .unwrap();
    store
        .advance_state(&non_idem_id, CommandState::ExecutionPending, now)
        .unwrap();

    // Reopen DB on recovery
    drop(store);
    let mut reopened = CommandStore::open(tmp.path()).unwrap();
    let mut actuator_calls = 0usize;
    let reconciled = reopened
        .reconcile_pending_on_startup(now + 10, receipt.vault_checkpoint_hash, |t, _| {
            actuator_calls += 1;
            assert_eq!(t, "PING");
            (0, b"RECONCILED_PING".to_vec())
        })
        .unwrap();

    assert_eq!(reconciled.len(), 2);
    assert_eq!(actuator_calls, 1, "non-idempotent command must NEVER re-run");

    let r_idem = reopened.get_cached_receipt(&idem_id).unwrap().unwrap();
    assert!(!r_idem.uncertain_after_crash);
    assert_eq!(r_idem.outcome_bytes, b"RECONCILED_PING");

    let r_non = reopened.get_cached_receipt(&non_idem_id).unwrap().unwrap();
    assert!(r_non.uncertain_after_crash);
    assert_eq!(r_non.outcome_code, -1);
}

#[test]
fn offline_vault_encryption_chain_and_rollback_detection() {
    let tmp = NamedTempFile::new().unwrap();
    let mut store = CommandStore::open(tmp.path()).unwrap();
    let fn_sec =
        LocalNodeSecrets::generate(*Uuid::new_v4().as_bytes(), PeerRole::FieldNode, "fn").unwrap();
    let fn_pk = fn_sec.ml_dsa_65.public_key().clone();
    let vault_kek = [0x77u8; 32];
    let now = 1_790_000_000u64;

    let b1 = *Uuid::new_v4().as_bytes();
    let b2 = *Uuid::new_v4().as_bytes();
    let (h1, h2) = {
        let mut vault = OfflineVault::init(store.connection_mut()).unwrap();
        let h1 = vault
            .seal_blob(b1, b"telemetry-alpha", &vault_kek, &fn_sec.ml_dsa_65, now)
            .unwrap();
        let h2 = vault
            .seal_blob(
                b2,
                b"telemetry-beta",
                &vault_kek,
                &fn_sec.ml_dsa_65,
                now + 5,
            )
            .unwrap();
        assert_eq!(
            vault.open_blob(&b1, &vault_kek).unwrap(),
            b"telemetry-alpha"
        );
        assert_eq!(vault.open_blob(&b2, &vault_kek).unwrap(), b"telemetry-beta");
        assert_eq!(vault.verify_local_chain(&fn_pk).unwrap(), h2);
        (h1, h2)
    };

    // Valid forward witness extension: Command Center witnessed h1, node progressed to h2
    let proof = {
        let vault = OfflineVault::init(store.connection_mut()).unwrap();
        vault.export_proof_since(h1).unwrap()
    };
    verify_checkpoint_extension(h1, h2, &proof).unwrap();

    // Rollback attack simulation: Command Center witnessed h2, node presents stale h1!
    let vault = OfflineVault::init(store.connection_mut()).unwrap();
    let err = vault.export_proof_since(h2).unwrap();
    assert!(err.is_empty());
    let rollback_check = verify_checkpoint_extension(h2, h1, &err);
    assert!(matches!(
        rollback_check,
        Err(NodeError::VaultRollbackDetected(_))
    ));
}
