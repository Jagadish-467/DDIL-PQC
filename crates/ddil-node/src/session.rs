use crate::command::{
    CommandAuthorization, CommandEnvelope, CommandReceipt, IdempotencyMode, PostHandshakeMsg,
};
use crate::error::NodeError;
use crate::metrics::{ResourceSnapshot, RunMetricRow, percentile_ms};
use crate::storage::{CommandState, CommandStore};
use crate::vault::{OfflineVault, verify_checkpoint_extension};
use ddil_crypto::peers::{LocalNodeSecrets, PeerIdentity, PeerRegistry};
use ddil_crypto::sig::MlDsa65Keypair;
use ddil_crypto::suite::random_bytes;
use ddil_transport::adaptive::AdaptiveFecController;
use ddil_transport::admission::AdmissionPolicy;
use ddil_transport::handshake::{
    CommandCenterHandshake, EstablishedSession, FieldNodeHandshakeCoordinator, HandshakeTelemetry,
    retry_delay,
};
use ddil_transport::wire::{AeadFrame, MsgType, build_aead_header, peek_header};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tracing::{debug, info, warn};
use uuid::Uuid;

/// Current Unix epoch seconds.
#[must_use]
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Deterministic mock actuator handler for command execution tests & benchmarks.
#[must_use]
pub fn run_local_actuator(command_type: &str, payload: &[u8]) -> (i32, Vec<u8>) {
    match command_type {
        "PING" | "TELEMETRY_REQ" => (0, b"ACK_OK".to_vec()),
        "WAYPOINT_SET" => {
            let mut resp = b"WP_ARMED:".to_vec();
            resp.extend_from_slice(&payload[..payload.len().min(32)]);
            (0, resp)
        }
        "ACTUATE_RELAY" => (0, b"RELAY_SWITCHED".to_vec()),
        _ => (0, format!("EXECUTED:{command_type}").into_bytes()),
    }
}

/// Execute an authenticated command locally on the Field Node and persist 5-state lifecycle.
pub fn execute_command_on_node(
    store: &mut CommandStore,
    cmd: &CommandEnvelope,
    peer: &PeerIdentity,
    signer: &MlDsa65Keypair,
    vault_kek: &[u8; 32],
    now_ts: u64,
) -> Result<CommandReceipt, NodeError> {
    if let Some(cached) = store.get_cached_receipt(&cmd.command_uuid)? {
        return Ok(cached);
    }

    store.record_received(cmd, now_ts)?;
    cmd.verify_authorization(peer, now_ts)?;
    store.advance_state(&cmd.command_uuid, CommandState::Authorized, now_ts)?;
    store.advance_state(&cmd.command_uuid, CommandState::ExecutionPending, now_ts)?;

    let (outcome_code, outcome_bytes) = run_local_actuator(&cmd.command_type, &cmd.payload);

    let mut blob_plain = Vec::with_capacity(16 + cmd.command_type.len() + outcome_bytes.len());
    blob_plain.extend_from_slice(&cmd.command_uuid);
    blob_plain.extend_from_slice(cmd.command_type.as_bytes());
    blob_plain.extend_from_slice(&outcome_bytes);

    let checkpoint_hash = {
        let mut vault = OfflineVault::init(store.connection_mut())?;
        vault.seal_blob(cmd.command_uuid, &blob_plain, vault_kek, signer, now_ts)?
    };

    store.record_executed(
        &cmd.command_uuid,
        outcome_code,
        &outcome_bytes,
        false,
        checkpoint_hash,
        now_ts,
    )
}

struct ActiveNodeSession {
    session: EstablishedSession,
    peer_addr: SocketAddr,
}

/// Configuration for running the Field Node UDP server.
#[derive(Debug, Clone)]
pub struct FieldNodeRunConfig {
    pub policy: AdmissionPolicy,
    pub fec_controller: AdaptiveFecController,
    pub max_clock_skew_secs: Option<u64>,
    pub epoch_seq_cap: u64,
}

/// Async UDP Field Node loop handling handshakes, 5-state command execution, and offline vault checkpoints.
pub async fn run_field_node(
    socket: UdpSocket,
    local: LocalNodeSecrets,
    peers: PeerRegistry,
    mut store: CommandStore,
    cfg: FieldNodeRunConfig,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), NodeError> {
    let local_signer = local.ml_dsa_65.clone();
    let initial_ckpt = {
        let vault = OfflineVault::init(store.connection_mut())?;
        let ckpt = vault.latest_checkpoint_hash()?;
        let reconciled = store.reconcile_pending_on_startup(now_unix(), ckpt, run_local_actuator)?;
        if !reconciled.is_empty() {
            info!(
                "reconciled {} EXECUTION_PENDING commands on startup",
                reconciled.len()
            );
        }
        ckpt
    };

    let mut coordinator = FieldNodeHandshakeCoordinator::new(
        local,
        peers.clone(),
        cfg.policy,
        cfg.max_clock_skew_secs,
        initial_ckpt,
    );
    let mut controller = cfg.fec_controller;
    let mut active_sessions: HashMap<[u8; 8], ActiveNodeSession> = HashMap::new();
    let mut session_addrs: HashMap<[u8; 8], SocketAddr> = HashMap::new();
    let mut buf = vec![0u8; 16384];
    let mut tick = tokio::time::interval(Duration::from_millis(50));

    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            _ = tick.tick() => {
                let retries = coordinator.poll_tick(Instant::now());
                for pkt in retries {
                    if let Ok((_, sid)) = peek_header(&pkt)
                        && let Some(&addr) = session_addrs.get(&sid)
                    {
                        let _ = socket.send_to(&pkt, addr).await;
                    }
                }
            }
            recv = socket.recv_from(&mut buf) => {
                let (len, src) = recv?;
                let pkt = &buf[..len];
                let (msg_type, sid) = match peek_header(pkt) {
                    Ok(h) => h,
                    Err(e) => {
                        debug!("dropping malformed packet from {src}: {e}");
                        continue;
                    }
                };

                if msg_type == MsgType::CommandFrame {
                    if let Err(e) = handle_node_command_frame(
                        &socket,
                        src,
                        pkt,
                        sid,
                        &mut active_sessions,
                        &mut store,
                        &peers,
                        &local_signer,
                        &mut coordinator,
                    ).await {
                        warn!("command frame handling error from {src}: {e}");
                    }
                    continue;
                }

                if msg_type == MsgType::ClientHello
                    && let Ok(vault) = OfflineVault::init(store.connection_mut())
                    && let Ok(latest) = vault.latest_checkpoint_hash()
                {
                    coordinator.update_checkpoint_hash(latest);
                }
                session_addrs.insert(sid, src);
                match coordinator.handle_packet(src.ip(), pkt, &controller, now_unix(), Instant::now()) {
                    Ok((outbound, maybe_est)) => {
                        for out in outbound {
                            let _ = socket.send_to(&out, src).await;
                        }
                        if let Some(mut est) = maybe_est {
                            est.c2s_cipher.set_max_seq_per_epoch(cfg.epoch_seq_cap);
                            est.s2c_cipher.set_max_seq_per_epoch(cfg.epoch_seq_cap);
                            controller.record_loss_sample(if est.stats.fec_recovery_used { 0.15 } else { 0.0 });
                            active_sessions.insert(
                                est.session_id,
                                ActiveNodeSession {
                                    session: est,
                                    peer_addr: src,
                                },
                            );
                        }
                    }
                    Err(e) => {
                        debug!("handshake packet error from {src}: {e}");
                    }
                }
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_node_command_frame(
    socket: &UdpSocket,
    src: SocketAddr,
    pkt: &[u8],
    sid: [u8; 8],
    active_sessions: &mut HashMap<[u8; 8], ActiveNodeSession>,
    store: &mut CommandStore,
    peers: &PeerRegistry,
    local_signer: &MlDsa65Keypair,
    coordinator: &mut FieldNodeHandshakeCoordinator,
) -> Result<(), NodeError> {
    let entry = active_sessions
        .get_mut(&sid)
        .ok_or_else(|| NodeError::Config("CommandFrame for unknown session".into()))?;
    entry.peer_addr = src;

    let frame = AeadFrame::from_bytes(pkt)?;
    let aad = frame.aad_bytes();
    let pt = entry
        .session
        .c2s_cipher
        .open_at(frame.epoch, frame.seq_num, &aad, &frame.ciphertext)?;
    let msg = PostHandshakeMsg::from_cbor(&pt)?;
    let now_ts = now_unix();

    let (reply, remove_session): (Option<PostHandshakeMsg>, bool) = match msg {
        PostHandshakeMsg::ExecuteCommand(cmd) => {
            let peer = peers.get(&entry.session.peer_id)?;
            let receipt = execute_command_on_node(
                store,
                &cmd,
                peer,
                local_signer,
                &entry.session.vault_kek,
                now_ts,
            )?;
            coordinator.update_checkpoint_hash(receipt.vault_checkpoint_hash);
            (Some(PostHandshakeMsg::Receipt(receipt)), false)
        }
        PostHandshakeMsg::AckReceipt { command_uuid } => {
            let _ = store.record_acknowledged(&command_uuid, now_ts);
            (None, false)
        }
        PostHandshakeMsg::CheckpointSyncRequest { since_hash } => {
            let entries = {
                let vault = OfflineVault::init(store.connection_mut())?;
                vault.export_proof_since(since_hash)?
            };
            (Some(PostHandshakeMsg::CheckpointSyncResponse { entries }), false)
        }
        PostHandshakeMsg::RekeyNotice { .. } => (None, true),
        _ => (None, false),
    };

    if let Some(reply_msg) = reply {
        let reply_cbor = reply_msg.to_cbor()?;
        let (seq, ct) = entry.session.s2c_cipher.seal_next(
            |epoch, seq| build_aead_header(MsgType::CommandFrame, sid, epoch, seq).to_vec(),
            &reply_cbor,
        )?;
        let out = AeadFrame {
            msg_type: MsgType::CommandFrame,
            session_id: sid,
            epoch: entry.session.s2c_cipher.epoch(),
            seq_num: seq,
            ciphertext: ct,
        }
        .to_bytes();
        socket.send_to(&out, src).await?;
    }
    if remove_session {
        active_sessions.remove(&sid);
    }
    Ok(())
}

/// Parameters for a single Command Center experimental trial.
#[derive(Debug, Clone)]
pub struct CommandCenterTrialConfig {
    pub experiment: String,
    pub condition: String,
    pub fec_mode_label: String,
    pub admission_mode_label: String,
    pub recovery_mode_label: String,
    pub seed: u64,
    pub trial_idx: u32,
    pub policy: AdmissionPolicy,
    pub controller: AdaptiveFecController,
    pub num_commands: usize,
    pub use_cose_auth: bool,
    pub max_command_retries: u32,
    pub epoch_seq_cap: u64,
}

/// Execute one end-to-end Command Center handshake + command batch + witness check over UDP,
/// returning exact measured `RunMetricRow` (even if handshake fails under extreme DDIL loss).
pub async fn run_command_center_trial(
    remote_addr: SocketAddr,
    local: &LocalNodeSecrets,
    peer: &PeerIdentity,
    store: &mut CommandStore,
    cfg: &CommandCenterTrialConfig,
) -> Result<RunMetricRow, NodeError> {
    let socket = UdpSocket::bind("0.0.0.0:0").await?;
    socket.connect(remote_addr).await?;

    let r0 = ResourceSnapshot::capture();
    let hs_start = Instant::now();

    let session_id = random_bytes::<8>()?;
    let client_nonce = random_bytes::<32>()?;
    let (mut hs, f1_pkt) = CommandCenterHandshake::start(
        session_id,
        client_nonce,
        local.clone(),
        peer.clone(),
        cfg.policy,
        &cfg.controller,
        now_unix(),
        hs_start,
    );
    socket.send(&f1_pkt).await?;

    let mut buf = vec![0u8; 16384];
    let mut tick = tokio::time::interval(Duration::from_millis(25));
    let mut established: Option<EstablishedSession> = None;

    while established.is_none() {
        tokio::select! {
            _ = tick.tick() => {
                match hs.poll_tick(Instant::now()) {
                    Ok(retries) => {
                        for p in retries {
                            let _ = socket.send(&p).await;
                        }
                    }
                    Err(_) => break,
                }
            }
            recv = socket.recv(&mut buf) => {
                if let Ok(len) = recv
                    && let Ok((out, maybe_est)) = hs.handle_packet(&buf[..len], now_unix(), Instant::now())
                {
                    for p in out {
                        let _ = socket.send(&p).await;
                    }
                    if maybe_est.is_some() {
                        established = maybe_est;
                        break;
                    }
                }
            }
        }
    }

    let hs_latency_ms = hs_start.elapsed().as_secs_f64() * 1000.0;
    let hs_telemetry: HandshakeTelemetry = established
        .as_ref()
        .map(|s| s.stats.clone())
        .unwrap_or_else(|| hs.telemetry().clone());

    let mut wire_bytes = hs_telemetry.bytes_sent + hs_telemetry.bytes_received;
    let mut cmd_latencies_ms = Vec::new();
    let mut completed = false;

    if let Some(mut sess) = established {
        completed = true;
        sess.c2s_cipher.set_max_seq_per_epoch(cfg.epoch_seq_cap);
        sess.s2c_cipher.set_max_seq_per_epoch(cfg.epoch_seq_cap);

        // Verify peer vault checkpoint witness against local SQLite witness
        let witnessed = {
            let vault = OfflineVault::init(store.connection_mut())?;
            vault.get_peer_witness(&peer.node_id)?
        };
        if sess.peer_vault_checkpoint_hash != witnessed && witnessed != [0u8; 32] {
            let sync_req = PostHandshakeMsg::CheckpointSyncRequest {
                since_hash: witnessed,
            };
            if let Ok(PostHandshakeMsg::CheckpointSyncResponse { entries }) =
                send_command_msg(&socket, &mut sess, &sync_req, &mut wire_bytes, 3).await
            {
                verify_checkpoint_extension(
                    witnessed,
                    sess.peer_vault_checkpoint_hash,
                    &entries,
                )?;
            }
        }
        {
            let mut vault = OfflineVault::init(store.connection_mut())?;
            vault.record_peer_witness(&peer.node_id, sess.peer_vault_checkpoint_hash, now_unix())?;
        }

        // Send N commands + measure per-command RTT
        for idx in 0..cfg.num_commands {
            let cmd_uuid = *Uuid::new_v4().as_bytes();
            let now_ts = now_unix();
            let cmd_type = if idx % 2 == 0 {
                "WAYPOINT_SET"
            } else {
                "TELEMETRY_REQ"
            };
            let payload = format!("cmd-{idx}-seed-{}", cfg.seed).into_bytes();
            let authorization = if cfg.use_cose_auth {
                CommandEnvelope::build_cose_authorization(
                    &local.ml_dsa_65,
                    local.node_id,
                    cmd_uuid,
                    cmd_type,
                    &payload,
                    now_ts + 60,
                )?
            } else {
                CommandAuthorization::SessionBound {
                    issuer_id: local.node_id,
                    role: "commander".into(),
                    issued_unix: now_ts,
                }
            };
            let cmd = CommandEnvelope {
                command_uuid: cmd_uuid,
                epoch: sess.c2s_cipher.epoch(),
                seq_num: sess.c2s_cipher.next_seq(),
                ttl_unix: now_ts + 60,
                idempotency_mode: IdempotencyMode::Idempotent,
                command_type: cmd_type.into(),
                payload,
                authorization,
            };

            let cmd_t0 = Instant::now();
            if let Ok(PostHandshakeMsg::Receipt(receipt)) = send_command_msg(
                &socket,
                &mut sess,
                &PostHandshakeMsg::ExecuteCommand(cmd),
                &mut wire_bytes,
                cfg.max_command_retries,
            )
            .await
            {
                cmd_latencies_ms.push(cmd_t0.elapsed().as_secs_f64() * 1000.0);
                let mut vault = OfflineVault::init(store.connection_mut())?;
                vault.record_peer_witness(
                    &peer.node_id,
                    receipt.vault_checkpoint_hash,
                    now_unix(),
                )?;
                // Acknowledge receipt (best effort)
                let ack = PostHandshakeMsg::AckReceipt {
                    command_uuid: cmd_uuid,
                };
                let _ = send_one_way(&socket, &mut sess, &ack, &mut wire_bytes).await;
            }
        }
    }

    let r1 = ResourceSnapshot::capture();
    let total_rejected = hs_telemetry.admission.shards_rejected_merkle;
    let total_admitted = hs_telemetry.admission.shards_admitted;
    let denom = total_rejected + total_admitted;
    let rejection_rate = if denom == 0 {
        0.0
    } else {
        total_rejected as f64 / denom as f64
    };

    Ok(RunMetricRow {
        experiment: cfg.experiment.clone(),
        condition: cfg.condition.clone(),
        fec_mode: cfg.fec_mode_label.clone(),
        admission_mode: cfg.admission_mode_label.clone(),
        recovery_mode: cfg.recovery_mode_label.clone(),
        seed: cfg.seed,
        trial_idx: cfg.trial_idx,
        handshake_completed: completed,
        handshake_latency_ms: hs_latency_ms,
        p50_command_latency_ms: percentile_ms(&cmd_latencies_ms, 0.50),
        p95_command_latency_ms: percentile_ms(&cmd_latencies_ms, 0.95),
        total_wire_bytes: wire_bytes,
        fec_k: hs_telemetry.fec_k,
        fec_n: hs_telemetry.fec_n,
        fec_recovery_used: hs_telemetry.fec_recovery_used,
        fec_decode_attempts: hs_telemetry.fec_decode_attempts,
        fec_decode_failures: hs_telemetry.fec_decode_failures,
        post_decode_auth_failures: hs_telemetry.post_decode_auth_failures,
        shards_admitted: total_admitted,
        shards_rejected_merkle: total_rejected,
        invalid_shard_rejection_rate: rejection_rate,
        cpu_time_ms: r1.cpu_ms_since(r0),
        peak_rss_kb: r1.max_rss_kb,
        blackout_recovery_ms: 0.0,
    })
}

async fn send_one_way(
    socket: &UdpSocket,
    sess: &mut EstablishedSession,
    msg: &PostHandshakeMsg,
    wire_bytes: &mut u64,
) -> Result<(), NodeError> {
    let cbor = msg.to_cbor()?;
    let sid = sess.session_id;
    let (seq, ct) = sess.c2s_cipher.seal_next(
        |epoch, seq| build_aead_header(MsgType::CommandFrame, sid, epoch, seq).to_vec(),
        &cbor,
    )?;
    let frame = AeadFrame {
        msg_type: MsgType::CommandFrame,
        session_id: sid,
        epoch: sess.c2s_cipher.epoch(),
        seq_num: seq,
        ciphertext: ct,
    }
    .to_bytes();
    *wire_bytes += frame.len() as u64;
    socket.send(&frame).await?;
    Ok(())
}

async fn send_command_msg(
    socket: &UdpSocket,
    sess: &mut EstablishedSession,
    msg: &PostHandshakeMsg,
    wire_bytes: &mut u64,
    max_retries: u32,
) -> Result<PostHandshakeMsg, NodeError> {
    let cbor = msg.to_cbor()?;
    let sid = sess.session_id;
    let (seq, ct) = sess.c2s_cipher.seal_next(
        |epoch, seq| build_aead_header(MsgType::CommandFrame, sid, epoch, seq).to_vec(),
        &cbor,
    )?;
    // Cache encrypted AEAD frame across retries so nonce (epoch, seq) is NEVER reused on fresh plaintext
    let cached_frame = AeadFrame {
        msg_type: MsgType::CommandFrame,
        session_id: sid,
        epoch: sess.c2s_cipher.epoch(),
        seq_num: seq,
        ciphertext: ct,
    }
    .to_bytes();

    let mut buf = vec![0u8; 16384];
    for attempt in 0..=max_retries {
        *wire_bytes += cached_frame.len() as u64;
        socket.send(&cached_frame).await?;

        let deadline = Instant::now() + retry_delay(attempt);
        while Instant::now() < deadline {
            let rem = deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(rem, socket.recv(&mut buf)).await {
                Ok(Ok(len)) => {
                    *wire_bytes += len as u64;
                    if let Ok(frame) = AeadFrame::from_bytes(&buf[..len])
                        && frame.msg_type == MsgType::CommandFrame
                        && frame.session_id == sid
                    {
                        let aad = frame.aad_bytes();
                        if let Ok(pt) = sess.s2c_cipher.open_at(
                            frame.epoch,
                            frame.seq_num,
                            &aad,
                            &frame.ciphertext,
                        ) && let Ok(parsed) = PostHandshakeMsg::from_cbor(&pt)
                        {
                            return Ok(parsed);
                        }
                    }
                }
                _ => break,
            }
        }
    }
    Err(NodeError::Transport(ddil_transport::TransportError::HandshakeTimeout))
}
