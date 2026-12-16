use crate::adaptive::{AdaptiveFecController, FecSelection};
use crate::admission::{
    AdmissionPolicy, AdmissionStats, ClientHelloReplayCache, FlightCollector,
    MAX_PENDING_HANDSHAKES, SourceRateLimiter,
};
use crate::error::TransportError;
use crate::fec::RsCodec;
use crate::merkle::ShardMerkleTree;
use crate::wire::{
    AeadFrame, CLIENT_HELLO_LEN, ClientHello, ControlKind, ControlPing, FLIGHT2_LOGICAL_LEN,
    FLIGHT3_LOGICAL_LEN, Flight2Logical, Flight3Logical, ManifestPacket, MsgType,
    ServerConfirmPayload, ShardPacket, build_aead_header, peek_header,
};
use ddil_crypto::aead::DirectionalCipher;
use ddil_crypto::kdf::{
    SessionKeys, compute_confirm_mac, derive_client_confirm_key, derive_session_keys,
    sha256_concat, verify_confirm_mac,
};
use ddil_crypto::peers::{LocalNodeSecrets, NodeId, PeerIdentity, PeerRegistry};
use ddil_crypto::sig::transcript_digest;
use ddil_crypto::xwing::{XWingCiphertext, XWingPublicKey, XWingSecretKey};
use ddil_crypto::suite::random_bytes;
use ddil_crypto::{PROTOCOL_VERSION_V1, SUITE_ID_V1, SuitePolicy};
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub const MAX_HANDSHAKE_RETRIES: u32 = 5;
pub const BASE_RETRY_BACKOFF: Duration = Duration::from_millis(200);
pub const MAX_RETRY_BACKOFF: Duration = Duration::from_millis(3200);
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(12);
pub const MANIFEST_TTL_SECS: u64 = 30;
pub const DEFAULT_MAX_CLOCK_SKEW_SECS: u64 = 300;

/// Compute bounded exponential backoff: `200ms * 2^attempt` capped at `3.2s`.
#[must_use]
pub fn retry_delay(attempt: u32) -> Duration {
    let shift = attempt.min(10);
    let ms = BASE_RETRY_BACKOFF.as_millis().saturating_mul(1u128 << shift);
    Duration::from_millis(ms.min(MAX_RETRY_BACKOFF.as_millis()) as u64)
}

/// Completed handshake output returned to `ddil-node`.
pub struct EstablishedSession {
    pub session_id: [u8; 8],
    pub peer_id: NodeId,
    pub c2s_cipher: DirectionalCipher,
    pub s2c_cipher: DirectionalCipher,
    pub vault_kek: Zeroizing<[u8; 32]>,
    pub peer_vault_checkpoint_hash: [u8; 32],
    pub stats: HandshakeTelemetry,
}

/// Quantitative metrics emitted for E1/E2/E3 evaluation.
#[derive(Debug, Clone, Default)]
pub struct HandshakeTelemetry {
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub fec_k: u8,
    pub fec_n: u8,
    pub fec_recovery_used: bool,
    pub fec_decode_attempts: u64,
    pub fec_decode_failures: u64,
    pub post_decode_auth_failures: u64,
    pub admission: AdmissionStats,
    pub retries_sent: u32,
}

enum ClientPhase {
    AwaitingFlight2 {
        collector: FlightCollector,
        last_retry_at: Instant,
        retries: u32,
    },
    AwaitingFlight4 {
        flight3_manifest: Vec<u8>,
        flight3_all_packets: Vec<Vec<u8>>,
        th: [u8; 32],
        keys: SessionKeys,
        last_retry_at: Instant,
        retries: u32,
    },
    Completed,
}

/// Pure state machine for the Command Center (initiator) handshake.
pub struct CommandCenterHandshake {
    session_id: [u8; 8],
    local: LocalNodeSecrets,
    peer: PeerIdentity,
    policy: AdmissionPolicy,
    fec_mode_selection: FecSelection,
    interleaving_depth: usize,
    retransmit_all_shards_on_retry: bool,
    started_at: Instant,
    flight1_bytes: [u8; CLIENT_HELLO_LEN],
    phase: ClientPhase,
    telemetry: HandshakeTelemetry,
}

impl CommandCenterHandshake {
    /// Start a new 4-flight handshake and return `(state_machine, initial_client_hello_packet)`.
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        session_id: [u8; 8],
        client_nonce: [u8; 32],
        local: LocalNodeSecrets,
        peer: PeerIdentity,
        policy: AdmissionPolicy,
        controller: &AdaptiveFecController,
        now_unix: u64,
        now: Instant,
    ) -> (Self, Vec<u8>) {
        let mut ch = ClientHello {
            session_id,
            protocol_ver: PROTOCOL_VERSION_V1,
            client_id: local.node_id,
            client_nonce,
            suite_id: SUITE_ID_V1,
            timestamp_unix: now_unix,
            ed25519_sig: [0u8; 64],
        };
        ch.ed25519_sig = local.ed25519_admission.sign(&ch.unsigned_bytes());
        let flight1_bytes = ch.to_bytes();

        let sel = controller.select();
        let mut telemetry = HandshakeTelemetry {
            bytes_sent: CLIENT_HELLO_LEN as u64,
            fec_k: sel.k,
            fec_n: sel.n,
            ..Default::default()
        };
        let _ = &mut telemetry;

        let sm = Self {
            session_id,
            local,
            peer,
            policy,
            fec_mode_selection: sel,
            interleaving_depth: controller.interleaving_depth(),
            // In NoFec / E3 baseline, retrying sends all shards; with FEC, retrying sends manifest ping
            retransmit_all_shards_on_retry: sel.n == sel.k,
            started_at: now,
            flight1_bytes,
            phase: ClientPhase::AwaitingFlight2 {
                collector: FlightCollector::new(session_id, 2, policy),
                last_retry_at: now,
                retries: 0,
            },
            telemetry,
        };
        (sm, flight1_bytes.to_vec())
    }

    #[must_use]
    pub fn session_id(&self) -> [u8; 8] {
        self.session_id
    }

    #[must_use]
    pub fn telemetry(&self) -> &HandshakeTelemetry {
        &self.telemetry
    }

    /// Periodic tick producing bounded retransmission packets or `HandshakeTimeout`.
    pub fn poll_tick(&mut self, now: Instant) -> Result<Vec<Vec<u8>>, TransportError> {
        if now.duration_since(self.started_at) >= HANDSHAKE_TIMEOUT {
            return Err(TransportError::HandshakeTimeout);
        }
        match &mut self.phase {
            ClientPhase::AwaitingFlight2 {
                collector,
                last_retry_at,
                retries,
            } => {
                collector.evict_expired(now);
                if *retries >= MAX_HANDSHAKE_RETRIES {
                    return Ok(Vec::new());
                }
                if now.duration_since(*last_retry_at) >= retry_delay(*retries) {
                    *retries += 1;
                    *last_retry_at = now;
                    self.telemetry.retries_sent += 1;
                    self.telemetry.bytes_sent += self.flight1_bytes.len() as u64;
                    return Ok(vec![self.flight1_bytes.to_vec()]);
                }
                Ok(Vec::new())
            }
            ClientPhase::AwaitingFlight4 {
                flight3_manifest,
                flight3_all_packets,
                last_retry_at,
                retries,
                ..
            } => {
                if *retries >= MAX_HANDSHAKE_RETRIES {
                    return Ok(Vec::new());
                }
                if now.duration_since(*last_retry_at) >= retry_delay(*retries) {
                    *retries += 1;
                    *last_retry_at = now;
                    self.telemetry.retries_sent += 1;
                    if self.retransmit_all_shards_on_retry || *retries >= 2 {
                        for p in flight3_all_packets.iter() {
                            self.telemetry.bytes_sent += p.len() as u64;
                        }
                        return Ok(flight3_all_packets.clone());
                    }
                    self.telemetry.bytes_sent += flight3_manifest.len() as u64;
                    return Ok(vec![flight3_manifest.clone()]);
                }
                Ok(Vec::new())
            }
            ClientPhase::Completed => Ok(Vec::new()),
        }
    }

    /// Process an inbound UDP datagram for this session.
    /// Returns `(packets_to_send, Option<EstablishedSession>)`.
    pub fn handle_packet(
        &mut self,
        buf: &[u8],
        now_unix: u64,
        now: Instant,
    ) -> Result<(Vec<Vec<u8>>, Option<EstablishedSession>), TransportError> {
        if now.duration_since(self.started_at) >= HANDSHAKE_TIMEOUT {
            return Err(TransportError::HandshakeTimeout);
        }
        self.telemetry.bytes_received += buf.len() as u64;

        let (msg_type, sid) = peek_header(buf)?;
        if sid != self.session_id {
            return Err(TransportError::MalformedPacket(
                "session_id mismatch".into(),
            ));
        }

        match (&mut self.phase, msg_type) {
            (ClientPhase::AwaitingFlight2 { collector, .. }, MsgType::Manifest) => {
                let manifest = ManifestPacket::from_bytes(buf)?;
                collector.ingest_manifest(manifest, &self.peer, now_unix, now)?;
                self.try_finish_flight2(now_unix, now)
            }
            (ClientPhase::AwaitingFlight2 { collector, .. }, MsgType::Shard) => {
                let shard = ShardPacket::from_bytes(buf)?;
                collector.ingest_shard(shard, now)?;
                self.try_finish_flight2(now_unix, now)
            }
            (
                ClientPhase::AwaitingFlight4 {
                    th, keys, ..
                },
                MsgType::ServerConfirm,
            ) => {
                let frame = AeadFrame::from_bytes(buf)?;
                if frame.epoch != 0 || frame.seq_num != 0 {
                    return Err(TransportError::MalformedPacket(
                        "ServerConfirm must use epoch=0, seq=0".into(),
                    ));
                }
                let mut rx =
                    DirectionalCipher::new(Zeroizing::new(*keys.s2c_key), 0, 0);
                let aad = frame.aad_bytes();
                let pt = rx.open_at(0, 0, &aad, &frame.ciphertext)?;
                let sc = ServerConfirmPayload::from_bytes(&pt)?;
                verify_confirm_mac(&keys.s2c_confirm, th, &sc.server_confirm_mac)?;

                // Acknowledge Flight 4 with compact ControlPing
                let mut ack = ControlPing {
                    session_id: self.session_id,
                    kind: ControlKind::AckServerConfirm,
                    sender_id: self.local.node_id,
                    ed_sig: [0u8; 64],
                };
                ack.ed_sig = self.local.ed25519_admission.sign(&ack.unsigned_bytes());
                let ack_bytes = ack.to_bytes().to_vec();
                self.telemetry.bytes_sent += ack_bytes.len() as u64;

                let c2s_cipher = DirectionalCipher::new(Zeroizing::new(*keys.c2s_key), 0, 0);
                // Server already used (epoch=0, seq=0) for ServerConfirm; next server seq is 1!
                let s2c_cipher = DirectionalCipher::new(Zeroizing::new(*keys.s2c_key), 0, 1);
                let vault_kek = Zeroizing::new(*keys.vault_kek);
                self.phase = ClientPhase::Completed;

                let est = EstablishedSession {
                    session_id: self.session_id,
                    peer_id: self.peer.node_id,
                    c2s_cipher,
                    s2c_cipher,
                    vault_kek,
                    peer_vault_checkpoint_hash: sc.last_vault_checkpoint_hash,
                    stats: self.telemetry.clone(),
                };
                Ok((vec![ack_bytes], Some(est)))
            }
            _ => Ok((Vec::new(), None)),
        }
    }

    fn try_finish_flight2(
        &mut self,
        now_unix: u64,
        now: Instant,
    ) -> Result<(Vec<Vec<u8>>, Option<EstablishedSession>), TransportError> {
        let (manifest, mut slots, admission_stats) = match &mut self.phase {
            ClientPhase::AwaitingFlight2 { collector, .. } => {
                if !collector.ready_to_decode() {
                    return Ok((Vec::new(), None));
                }
                let (m, s) = collector.take_slots().unwrap();
                (m, s, collector.stats.clone())
            }
            _ => return Ok((Vec::new(), None)),
        };

        self.telemetry.fec_decode_attempts += 1;
        let used_parity = slots.iter().skip(manifest.k as usize).any(|s| s.is_some());
        let rs = RsCodec::new(manifest.n)?;
        let verify_pad = self.policy == AdmissionPolicy::Ed25519Merkle;
        let f2_bytes = match rs.decode(
            &mut slots,
            manifest.shard_len as usize,
            FLIGHT2_LOGICAL_LEN,
            verify_pad,
        ) {
            Ok(b) => b,
            Err(e) => {
                self.telemetry.fec_decode_failures += 1;
                if self.policy == AdmissionPolicy::PostDecodeAuth
                    && let ClientPhase::AwaitingFlight2 { collector, .. } = &mut self.phase
                {
                    collector.reset_slots_for_redecode();
                }
                return Err(e);
            }
        };
        if used_parity {
            self.telemetry.fec_recovery_used = true;
        }

        let f2 = Flight2Logical::from_bytes(&f2_bytes)?;
        let valid_f2 = SuitePolicy::validate(PROTOCOL_VERSION_V1, f2.suite_id).is_ok()
            && f2.server_id == self.peer.node_id
            && {
                let f2_digest =
                    transcript_digest(b"DDIL-F2", &[&self.flight1_bytes, &f2.unsigned_bytes()]);
                self.peer
                    .ml_dsa_65_pk
                    .verify_bytes(&f2_digest, &f2.ml_dsa_65_sig)
                    .is_ok()
            };
        if !valid_f2 {
            self.telemetry.post_decode_auth_failures += 1;
            if self.policy == AdmissionPolicy::PostDecodeAuth
                && let ClientPhase::AwaitingFlight2 { collector, .. } = &mut self.phase
            {
                collector.reset_slots_for_redecode();
            }
            return Err(TransportError::Crypto(
                ddil_crypto::CryptoError::InvalidMlDsaSignature,
            ));
        }

        // Encapsulate X-Wing & compute two-stage transcript keys
        let xwing_pk = XWingPublicKey::from_bytes(&f2.xwing_pk)?;
        let (xwing_ct, ss_xwing) = xwing_pk.encapsulate();

        let th_f3 = sha256_concat(&[&self.flight1_bytes, &f2_bytes, xwing_ct.as_bytes()]);
        let c2s_confirm = derive_client_confirm_key(&th_f3, &ss_xwing)?;
        let client_confirm_mac = compute_confirm_mac(&c2s_confirm, &th_f3);

        let mut f3 = Flight3Logical {
            xwing_ct: *xwing_ct.as_bytes(),
            client_confirm_mac,
            ml_dsa_65_sig: [0u8; 3309],
        };
        let f3_digest = transcript_digest(
            b"DDIL-F3",
            &[&self.flight1_bytes, &f2_bytes, &f3.unsigned_bytes()],
        );
        f3.ml_dsa_65_sig = self.local.ml_dsa_65.sign_bytes(&f3_digest);
        let f3_bytes = f3.to_bytes();

        let th = sha256_concat(&[&self.flight1_bytes, &f2_bytes, &f3_bytes]);
        let keys = derive_session_keys(&th, &ss_xwing)?;
        drop(ss_xwing);

        // Encode Flight 3 with FEC + Merkle admission
        let (manifest_bytes, all_packets) = build_fec_flight(
            self.session_id,
            3,
            &self.local,
            &f3_bytes,
            self.fec_mode_selection,
            self.interleaving_depth,
            now_unix + MANIFEST_TTL_SECS,
        )?;
        for pkt in &all_packets {
            self.telemetry.bytes_sent += pkt.len() as u64;
        }
        self.telemetry.admission = admission_stats;

        self.phase = ClientPhase::AwaitingFlight4 {
            flight3_manifest: manifest_bytes,
            flight3_all_packets: all_packets.clone(),
            th,
            keys,
            last_retry_at: now,
            retries: 0,
        };
        Ok((all_packets, None))
    }
}

/// Pending state on Field Node responder.
struct PendingResponderSession {
    client_id: NodeId,
    client_nonce: [u8; 32],
    flight1_bytes: [u8; CLIENT_HELLO_LEN],
    flight2_bytes: Vec<u8>,
    flight2_packets: Vec<Vec<u8>>,
    xwing_sk: Option<XWingSecretKey>,
    collector: FlightCollector,
    started_at: Instant,
    completed_confirm_packet: Option<Vec<u8>>,
    confirm_last_sent: Option<Instant>,
    confirm_retries: u32,
}

/// Responder-side coordinator enforcing `<= 16` pending handshakes, IP rate limits, and replay safety.
pub struct FieldNodeHandshakeCoordinator {
    local: LocalNodeSecrets,
    peers: PeerRegistry,
    policy: AdmissionPolicy,
    max_clock_skew_secs: Option<u64>,
    pending: HashMap<[u8; 8], PendingResponderSession>,
    replay_cache: ClientHelloReplayCache,
    rate_limiter: SourceRateLimiter,
    local_vault_checkpoint_hash: [u8; 32],
}

impl FieldNodeHandshakeCoordinator {
    #[must_use]
    pub fn new(
        local: LocalNodeSecrets,
        peers: PeerRegistry,
        policy: AdmissionPolicy,
        max_clock_skew_secs: Option<u64>,
        local_vault_checkpoint_hash: [u8; 32],
    ) -> Self {
        Self {
            local,
            peers,
            policy,
            max_clock_skew_secs,
            pending: HashMap::new(),
            replay_cache: ClientHelloReplayCache::default(),
            rate_limiter: SourceRateLimiter::default(),
            local_vault_checkpoint_hash,
        }
    }

    pub fn update_checkpoint_hash(&mut self, hash: [u8; 32]) {
        self.local_vault_checkpoint_hash = hash;
    }

    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Expire stale pending sessions (> 12s) and emit bounded Flight 4 retries.
    pub fn poll_tick(&mut self, now: Instant) -> Vec<Vec<u8>> {
        self.pending
            .retain(|_, s| now.duration_since(s.started_at) < HANDSHAKE_TIMEOUT);

        let mut out = Vec::new();
        for sess in self.pending.values_mut() {
            if let (Some(pkt), Some(last)) =
                (&sess.completed_confirm_packet, sess.confirm_last_sent)
                && sess.confirm_retries < MAX_HANDSHAKE_RETRIES
                && now.duration_since(last) >= retry_delay(sess.confirm_retries)
            {
                sess.confirm_retries += 1;
                sess.confirm_last_sent = Some(now);
                out.push(pkt.clone());
            }
        }
        out
    }

    /// Process any handshake-phase UDP packet arriving at the Field Node.
    pub fn handle_packet(
        &mut self,
        src_ip: IpAddr,
        buf: &[u8],
        controller: &AdaptiveFecController,
        now_unix: u64,
        now: Instant,
    ) -> Result<(Vec<Vec<u8>>, Option<EstablishedSession>), TransportError> {
        if self.rate_limiter.is_blocked(src_ip, now) {
            return Err(TransportError::SourceRateLimited);
        }

        self.pending
            .retain(|_, s| now.duration_since(s.started_at) < HANDSHAKE_TIMEOUT);

        let (msg_type, sid) = peek_header(buf)?;

        match msg_type {
            MsgType::ClientHello => {
                let ch = ClientHello::from_bytes(buf)?;
                SuitePolicy::validate(ch.protocol_ver, ch.suite_id)?;

                if let Some(max_skew) = self.max_clock_skew_secs
                    && now_unix.abs_diff(ch.timestamp_unix) > max_skew
                {
                    self.rate_limiter.record_invalid(src_ip, now);
                    return Err(TransportError::ClockSkewExceeded);
                }

                let peer = self.peers.get(&ch.client_id)?;
                if peer
                    .ed25519_pk
                    .verify(&ch.unsigned_bytes(), &ch.ed25519_sig)
                    .is_err()
                {
                    self.rate_limiter.record_invalid(src_ip, now);
                    return Err(TransportError::Crypto(
                        ddil_crypto::CryptoError::InvalidEd25519Signature,
                    ));
                }

                // Idempotent retry if matching pending session already exists
                if let Some(existing) = self.pending.get(&sid) {
                    if existing.client_id == ch.client_id
                        && existing.client_nonce == ch.client_nonce
                    {
                        return Ok((existing.flight2_packets.clone(), None));
                    }
                    return Err(TransportError::ReplayedClientHello);
                }

                if self.replay_cache.contains(&ch) {
                    return Err(TransportError::ReplayedClientHello);
                }

                let active_pending = self
                    .pending
                    .values()
                    .filter(|s| s.completed_confirm_packet.is_none())
                    .count();
                if active_pending >= MAX_PENDING_HANDSHAKES {
                    return Err(TransportError::PendingCapacityReached(
                        MAX_PENDING_HANDSHAKES,
                    ));
                }

                self.replay_cache.insert(&ch);

                let (xwing_sk, xwing_pk) = XWingSecretKey::generate();
                let server_nonce = random_bytes::<32>()?;

                let mut f2 = Flight2Logical {
                    server_id: self.local.node_id,
                    server_nonce,
                    suite_id: SUITE_ID_V1,
                    xwing_pk: *xwing_pk.as_bytes(),
                    ml_dsa_65_sig: [0u8; 3309],
                };
                let f1_bytes = ch.to_bytes();
                let f2_digest = transcript_digest(b"DDIL-F2", &[&f1_bytes, &f2.unsigned_bytes()]);
                f2.ml_dsa_65_sig = self.local.ml_dsa_65.sign_bytes(&f2_digest);
                let f2_bytes = f2.to_bytes();

                let sel = controller.select();
                let (_, flight2_packets) = build_fec_flight(
                    sid,
                    2,
                    &self.local,
                    &f2_bytes,
                    sel,
                    controller.interleaving_depth(),
                    now_unix + MANIFEST_TTL_SECS,
                )?;

                self.pending.insert(
                    sid,
                    PendingResponderSession {
                        client_id: ch.client_id,
                        client_nonce: ch.client_nonce,
                        flight1_bytes: f1_bytes,
                        flight2_bytes: f2_bytes,
                        flight2_packets: flight2_packets.clone(),
                        xwing_sk: Some(xwing_sk),
                        collector: FlightCollector::new(sid, 3, self.policy),
                        started_at: now,
                        completed_confirm_packet: None,
                        confirm_last_sent: None,
                        confirm_retries: 0,
                    },
                );

                Ok((flight2_packets, None))
            }
            MsgType::Manifest => {
                let manifest = ManifestPacket::from_bytes(buf)?;
                let sess = self.pending.get_mut(&sid).ok_or_else(|| {
                    TransportError::MalformedPacket("manifest for unknown session".into())
                })?;
                if let Some(confirm_pkt) = &sess.completed_confirm_packet {
                    return Ok((vec![confirm_pkt.clone()], None));
                }
                let peer = self.peers.get(&sess.client_id)?;
                if let Err(e) = sess.collector.ingest_manifest(manifest, peer, now_unix, now) {
                    self.rate_limiter.record_invalid(src_ip, now);
                    return Err(e);
                }
                self.try_finish_flight3(sid, now)
            }
            MsgType::Shard => {
                let shard = ShardPacket::from_bytes(buf)?;
                let sess = self.pending.get_mut(&sid).ok_or_else(|| {
                    // Drop shards for unknown session_id in O(1) without allocating holding ring
                    TransportError::MalformedPacket("shard for unknown session".into())
                })?;
                if sess.completed_confirm_packet.is_some() {
                    return Ok((Vec::new(), None));
                }
                sess.collector.ingest_shard(shard, now)?;
                self.try_finish_flight3(sid, now)
            }
            MsgType::ControlPing => {
                let ping = ControlPing::from_bytes(buf)?;
                let sess = match self.pending.get_mut(&sid) {
                    Some(s) => s,
                    None => return Ok((Vec::new(), None)),
                };
                let peer = self.peers.get(&sess.client_id)?;
                peer.ed25519_pk
                    .verify(&ping.unsigned_bytes(), &ping.ed_sig)?;
                match ping.kind {
                    ControlKind::AckServerConfirm => {
                        self.pending.remove(&sid);
                        Ok((Vec::new(), None))
                    }
                    ControlKind::RequestServerConfirm => {
                        if let Some(pkt) = &sess.completed_confirm_packet {
                            Ok((vec![pkt.clone()], None))
                        } else {
                            Ok((Vec::new(), None))
                        }
                    }
                }
            }
            _ => Ok((Vec::new(), None)),
        }
    }

    fn try_finish_flight3(
        &mut self,
        sid: [u8; 8],
        now: Instant,
    ) -> Result<(Vec<Vec<u8>>, Option<EstablishedSession>), TransportError> {
        let sess = self.pending.get_mut(&sid).unwrap();
        if !sess.collector.ready_to_decode() {
            return Ok((Vec::new(), None));
        }

        let (manifest, mut slots) = sess.collector.take_slots().unwrap();
        let used_parity = slots.iter().skip(manifest.k as usize).any(|s| s.is_some());
        let rs = RsCodec::new(manifest.n)?;
        let verify_pad = self.policy == AdmissionPolicy::Ed25519Merkle;
        let f3_bytes = match rs.decode(
            &mut slots,
            manifest.shard_len as usize,
            FLIGHT3_LOGICAL_LEN,
            verify_pad,
        ) {
            Ok(b) => b,
            Err(e) => {
                if self.policy == AdmissionPolicy::PostDecodeAuth {
                    sess.collector.reset_slots_for_redecode();
                }
                return Err(e);
            }
        };

        let f3 = Flight3Logical::from_bytes(&f3_bytes)?;
        let peer = self.peers.get(&sess.client_id)?;
        let f3_digest = transcript_digest(
            b"DDIL-F3",
            &[&sess.flight1_bytes, &sess.flight2_bytes, &f3.unsigned_bytes()],
        );
        if peer
            .ml_dsa_65_pk
            .verify_bytes(&f3_digest, &f3.ml_dsa_65_sig)
            .is_err()
        {
            if self.policy == AdmissionPolicy::PostDecodeAuth {
                sess.collector.reset_slots_for_redecode();
            }
            return Err(TransportError::Crypto(
                ddil_crypto::CryptoError::InvalidMlDsaSignature,
            ));
        }

        let xwing_sk = sess
            .xwing_sk
            .take()
            .ok_or_else(|| TransportError::InvalidState("xwing sk already consumed".into()))?;
        let ct = XWingCiphertext::from_bytes(&f3.xwing_ct)?;
        let ss_xwing = xwing_sk.decapsulate(&ct)?;
        drop(xwing_sk);

        let th_f3 = sha256_concat(&[&sess.flight1_bytes, &sess.flight2_bytes, &f3.xwing_ct]);
        let c2s_confirm = derive_client_confirm_key(&th_f3, &ss_xwing)?;
        verify_confirm_mac(&c2s_confirm, &th_f3, &f3.client_confirm_mac)?;

        let th = sha256_concat(&[&sess.flight1_bytes, &sess.flight2_bytes, &f3_bytes]);
        let keys = derive_session_keys(&th, &ss_xwing)?;
        drop(ss_xwing);

        let server_confirm_mac = compute_confirm_mac(&keys.s2c_confirm, &th);
        let confirm_payload = ServerConfirmPayload {
            server_confirm_mac,
            last_vault_checkpoint_hash: self.local_vault_checkpoint_hash,
        };

        let mut s2c_cipher = DirectionalCipher::new(Zeroizing::new(*keys.s2c_key), 0, 0);
        let (seq, ct_confirm) = s2c_cipher.seal_next(
            |epoch, seq| build_aead_header(MsgType::ServerConfirm, sid, epoch, seq).to_vec(),
            &confirm_payload.to_bytes(),
        )?;
        debug_assert_eq!(seq, 0);

        let confirm_frame = AeadFrame {
            msg_type: MsgType::ServerConfirm,
            session_id: sid,
            epoch: 0,
            seq_num: 0,
            ciphertext: ct_confirm,
        }
        .to_bytes();

        sess.completed_confirm_packet = Some(confirm_frame.clone());
        sess.confirm_last_sent = Some(now);

        let stats = HandshakeTelemetry {
            bytes_sent: confirm_frame.len() as u64,
            fec_k: manifest.k,
            fec_n: manifest.n,
            fec_recovery_used: used_parity,
            fec_decode_attempts: 1,
            admission: sess.collector.stats.clone(),
            ..Default::default()
        };

        let c2s_cipher = DirectionalCipher::new(Zeroizing::new(*keys.c2s_key), 0, 0);
        let vault_kek = Zeroizing::new(*keys.vault_kek);

        let est = EstablishedSession {
            session_id: sid,
            peer_id: sess.client_id,
            c2s_cipher,
            s2c_cipher,
            vault_kek,
            peer_vault_checkpoint_hash: [0u8; 32],
            stats,
        };
        Ok((vec![confirm_frame], Some(est)))
    }
}

fn build_fec_flight(
    session_id: [u8; 8],
    flight_id: u8,
    local: &LocalNodeSecrets,
    logical_payload: &[u8],
    sel: FecSelection,
    interleaving_depth: usize,
    expiry_unix: u64,
) -> Result<(Vec<u8>, Vec<Vec<u8>>), TransportError> {
    let rs = RsCodec::new(sel.n)?;
    let (shard_len, shards) = rs.encode(logical_payload)?;
    let tree = ShardMerkleTree::build(&shards)?;

    let mut manifest = ManifestPacket {
        session_id,
        flight_id,
        sender_id: local.node_id,
        k: sel.k,
        n: sel.n,
        shard_len: shard_len as u16,
        expiry_unix,
        merkle_root: tree.root(),
        ed_sig: [0u8; 64],
    };
    manifest.ed_sig = local.ed25519_admission.sign(&manifest.unsigned_bytes());
    let manifest_bytes = manifest.to_bytes().to_vec();

    let mut shard_pkts = Vec::with_capacity(shards.len());
    for (idx, shard_bytes) in shards.into_iter().enumerate() {
        let proof = tree.proof(idx as u8)?;
        let pkt = ShardPacket {
            session_id,
            flight_id,
            shard_idx: idx as u8,
            proof_depth: tree.depth(),
            merkle_proof: proof,
            shard_bytes,
        }
        .to_bytes()?;
        shard_pkts.push(pkt);
    }

    let ctrl = AdaptiveFecController::new(
        crate::adaptive::FecMode::Adaptive,
        0.25,
        0.0,
        interleaving_depth,
    );
    let scheduled = ctrl.schedule_flight(manifest_bytes.clone(), shard_pkts, sel.manifest_copies);
    Ok((manifest_bytes, scheduled))
}
