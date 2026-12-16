use crate::error::TransportError;
use crate::merkle::verify_shard_proof;
use crate::wire::{ClientHello, MANIFEST_PACKET_LEN, ManifestPacket, ShardPacket};
use ddil_crypto::peers::{NodeId, PeerIdentity};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// Safety / DoS bounds from Section 4.5.
pub const MAX_PRE_MANIFEST_SHARDS: usize = 16;
pub const PRE_MANIFEST_HOLD_TTL: Duration = Duration::from_millis(500);
pub const MAX_SESSION_MEMORY_BYTES: usize = 64 * 1024;
pub const MAX_PENDING_HANDSHAKES: usize = 16;
pub const INVALID_MANIFEST_WINDOW: Duration = Duration::from_secs(10);
pub const INVALID_MANIFEST_THRESHOLD: usize = 8;
pub const INVALID_MANIFEST_COOLDOWN: Duration = Duration::from_secs(5);
pub const REPLAY_CACHE_CAPACITY: usize = 1024;

/// Experimental admission toggle (production uses `Ed25519Merkle`; `PostDecodeAuth` is E2 baseline).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionPolicy {
    /// Production: verify `Ed25519` manifest + Merkle proof before admitting shards to RS slots.
    Ed25519Merkle,
    /// E2 Baseline: skip per-shard Merkle admission and let shards into RS slots until decode.
    PostDecodeAuth,
}

/// Telemetry counters recorded per flight collector.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AdmissionStats {
    pub manifests_accepted: u64,
    pub manifests_rejected: u64,
    pub shards_admitted: u64,
    pub shards_rejected_merkle: u64,
    pub shards_rejected_bounds: u64,
    pub shards_buffered_pre_manifest: u64,
    pub shards_expired_pre_manifest: u64,
    pub shards_duplicate: u64,
}

#[derive(Debug, Clone)]
struct HeldShard {
    arrived_at: Instant,
    packet: ShardPacket,
}

/// Collects and validates `ManifestPacket` and `ShardPacket`s for one flight under strict memory bounds.
#[derive(Debug)]
pub struct FlightCollector {
    session_id: [u8; 8],
    flight_id: u8,
    policy: AdmissionPolicy,
    manifest: Option<ManifestPacket>,
    pre_manifest_ring: VecDeque<HeldShard>,
    slots: Vec<Option<Vec<u8>>>,
    memory_bytes: usize,
    pub stats: AdmissionStats,
}

impl FlightCollector {
    #[must_use]
    pub fn new(session_id: [u8; 8], flight_id: u8, policy: AdmissionPolicy) -> Self {
        Self {
            session_id,
            flight_id,
            policy,
            manifest: None,
            pre_manifest_ring: VecDeque::with_capacity(MAX_PRE_MANIFEST_SHARDS),
            slots: Vec::new(),
            memory_bytes: 0,
            stats: AdmissionStats::default(),
        }
    }

    #[must_use]
    pub fn manifest(&self) -> Option<&ManifestPacket> {
        self.manifest.as_ref()
    }

    #[must_use]
    pub fn memory_bytes(&self) -> usize {
        self.memory_bytes
    }

    #[must_use]
    pub fn admitted_count(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    #[must_use]
    pub fn ready_to_decode(&self) -> bool {
        if let Some(m) = &self.manifest {
            self.admitted_count() >= m.k as usize
        } else {
            false
        }
    }

    /// Take a mutable copy of the shard slots for RS decoding.
    pub fn take_slots(&mut self) -> Option<(ManifestPacket, Vec<Option<Vec<u8>>>)> {
        let m = self.manifest.clone()?;
        if self.admitted_count() < m.k as usize {
            return None;
        }
        Some((m, self.slots.clone()))
    }

    /// Evict pre-manifest buffered shards older than 500 ms.
    pub fn evict_expired(&mut self, now: Instant) {
        while let Some(front) = self.pre_manifest_ring.front() {
            if now.duration_since(front.arrived_at) > PRE_MANIFEST_HOLD_TTL {
                if let Some(removed) = self.pre_manifest_ring.pop_front() {
                    self.memory_bytes = self
                        .memory_bytes
                        .saturating_sub(shard_mem_cost(&removed.packet));
                    self.stats.shards_expired_pre_manifest += 1;
                }
            } else {
                break;
            }
        }
    }

    /// Admit a verified or unverified `ManifestPacket` (verifies `Ed25519` signature + expiry).
    pub fn ingest_manifest(
        &mut self,
        manifest: ManifestPacket,
        expected_peer: &PeerIdentity,
        now_unix: u64,
        now: Instant,
    ) -> Result<(), TransportError> {
        if manifest.session_id != self.session_id || manifest.flight_id != self.flight_id {
            self.stats.manifests_rejected += 1;
            return Err(TransportError::MalformedPacket(
                "manifest session/flight mismatch".into(),
            ));
        }
        if manifest.sender_id != expected_peer.node_id {
            self.stats.manifests_rejected += 1;
            return Err(TransportError::MalformedPacket(
                "manifest sender_id mismatch".into(),
            ));
        }
        if manifest.expiry_unix < now_unix {
            self.stats.manifests_rejected += 1;
            return Err(TransportError::ManifestExpired {
                expiry: manifest.expiry_unix,
                now: now_unix,
            });
        }
        let unsigned = manifest.unsigned_bytes();
        if expected_peer
            .ed25519_pk
            .verify(&unsigned, &manifest.ed_sig)
            .is_err()
        {
            self.stats.manifests_rejected += 1;
            return Err(TransportError::Crypto(
                ddil_crypto::CryptoError::InvalidEd25519Signature,
            ));
        }

        if let Some(existing) = &self.manifest {
            // Idempotent re-delivery of identical manifest
            if existing.merkle_root == manifest.merkle_root
                && existing.n == manifest.n
                && existing.shard_len == manifest.shard_len
            {
                return Ok(());
            }
            self.stats.manifests_rejected += 1;
            return Err(TransportError::MalformedPacket(
                "conflicting manifest for active flight".into(),
            ));
        }

        let needed_mem = MANIFEST_PACKET_LEN + (manifest.n as usize) * (manifest.shard_len as usize);
        if needed_mem > MAX_SESSION_MEMORY_BYTES {
            return Err(TransportError::SessionMemoryCapExceeded(
                MAX_SESSION_MEMORY_BYTES,
            ));
        }

        self.slots = vec![None; manifest.n as usize];
        self.memory_bytes += MANIFEST_PACKET_LEN;
        self.manifest = Some(manifest);
        self.stats.manifests_accepted += 1;

        self.evict_expired(now);
        let pending: Vec<HeldShard> = self.pre_manifest_ring.drain(..).collect();
        for held in pending {
            self.memory_bytes = self
                .memory_bytes
                .saturating_sub(shard_mem_cost(&held.packet));
            let _ = self.admit_with_manifest(held.packet);
        }
        Ok(())
    }

    /// Ingest a `ShardPacket`: buffers in pre-manifest ring (max 16) if manifest not yet arrived,
    /// otherwise verifies (in `Ed25519Merkle` mode) or admits directly (in `PostDecodeAuth` baseline).
    pub fn ingest_shard(&mut self, shard: ShardPacket, now: Instant) -> Result<bool, TransportError> {
        if shard.session_id != self.session_id || shard.flight_id != self.flight_id {
            self.stats.shards_rejected_bounds += 1;
            return Err(TransportError::MalformedPacket(
                "shard session/flight mismatch".into(),
            ));
        }

        self.evict_expired(now);

        if self.manifest.is_some() {
            return self.admit_with_manifest(shard);
        }

        if self.pre_manifest_ring.len() >= MAX_PRE_MANIFEST_SHARDS {
            self.stats.shards_rejected_bounds += 1;
            return Err(TransportError::SessionMemoryCapExceeded(
                MAX_PRE_MANIFEST_SHARDS,
            ));
        }
        let cost = shard_mem_cost(&shard);
        if self.memory_bytes + cost > MAX_SESSION_MEMORY_BYTES {
            self.stats.shards_rejected_bounds += 1;
            return Err(TransportError::SessionMemoryCapExceeded(
                MAX_SESSION_MEMORY_BYTES,
            ));
        }
        self.memory_bytes += cost;
        self.pre_manifest_ring.push_back(HeldShard {
            arrived_at: now,
            packet: shard,
        });
        self.stats.shards_buffered_pre_manifest += 1;
        Ok(false)
    }

    fn admit_with_manifest(&mut self, shard: ShardPacket) -> Result<bool, TransportError> {
        let m = self
            .manifest
            .as_ref()
            .ok_or_else(|| TransportError::InvalidState("missing manifest".into()))?;

        let idx = shard.shard_idx as usize;
        if shard.shard_idx >= m.n || shard.shard_bytes.len() != m.shard_len as usize {
            self.stats.shards_rejected_bounds += 1;
            return Err(TransportError::MalformedPacket(
                "shard index or length incompatible with manifest".into(),
            ));
        }

        match self.policy {
            AdmissionPolicy::Ed25519Merkle => {
                if verify_shard_proof(
                    &m.merkle_root,
                    m.n,
                    shard.shard_idx,
                    &shard.merkle_proof,
                    &shard.shard_bytes,
                )
                .is_err()
                {
                    self.stats.shards_rejected_merkle += 1;
                    return Err(TransportError::MerkleAdmissionFailed(shard.shard_idx));
                }
                if self.slots[idx].is_some() {
                    self.stats.shards_duplicate += 1;
                    return Ok(false);
                }
            }
            AdmissionPolicy::PostDecodeAuth => {
                // Baseline mode: do NOT verify Merkle proof pre-decode; allow slot overwrite/poisoning
                // on arrival if slot is empty (first-arrival admission without cryptographic shard check).
                if self.slots[idx].is_some() {
                    self.stats.shards_duplicate += 1;
                    return Ok(false);
                }
            }
        }

        let cost = shard.shard_bytes.len();
        if self.memory_bytes + cost > MAX_SESSION_MEMORY_BYTES {
            self.stats.shards_rejected_bounds += 1;
            return Err(TransportError::SessionMemoryCapExceeded(
                MAX_SESSION_MEMORY_BYTES,
            ));
        }
        self.memory_bytes += cost;
        self.slots[idx] = Some(shard.shard_bytes);
        self.stats.shards_admitted += 1;
        Ok(true)
    }

    /// Clear slots in `PostDecodeAuth` baseline when decoded payload fails ML-DSA verification,
    /// allowing re-collection if new shards arrive.
    pub fn reset_slots_for_redecode(&mut self) {
        for slot in &mut self.slots {
            if let Some(bytes) = slot.take() {
                self.memory_bytes = self.memory_bytes.saturating_sub(bytes.len());
            }
        }
    }
}

fn shard_mem_cost(pkt: &ShardPacket) -> usize {
    16 + pkt.merkle_proof.len() * 32 + pkt.shard_bytes.len()
}

/// Sliding-window rate limiter rejecting source IPs sending repeated invalid manifests.
#[derive(Debug, Default)]
pub struct SourceRateLimiter {
    strikes: HashMap<IpAddr, VecDeque<Instant>>,
    blocked_until: HashMap<IpAddr, Instant>,
}

impl SourceRateLimiter {
    pub fn is_blocked(&mut self, ip: IpAddr, now: Instant) -> bool {
        if let Some(&until) = self.blocked_until.get(&ip) {
            if now < until {
                return true;
            }
            self.blocked_until.remove(&ip);
        }
        false
    }

    pub fn record_invalid(&mut self, ip: IpAddr, now: Instant) {
        let q = self.strikes.entry(ip).or_default();
        while let Some(&front) = q.front() {
            if now.duration_since(front) > INVALID_MANIFEST_WINDOW {
                q.pop_front();
            } else {
                break;
            }
        }
        q.push_back(now);
        if q.len() >= INVALID_MANIFEST_THRESHOLD {
            self.blocked_until
                .insert(ip, now + INVALID_MANIFEST_COOLDOWN);
            q.clear();
        }
    }
}

/// Bounded FIFO+HashSet cache rejecting replayed `ClientHello` `(client_id, client_nonce)`.
#[derive(Debug, Default)]
pub struct ClientHelloReplayCache {
    seen: HashSet<(NodeId, [u8; 32])>,
    order: VecDeque<(NodeId, [u8; 32])>,
}

impl ClientHelloReplayCache {
    #[must_use]
    pub fn contains(&self, ch: &ClientHello) -> bool {
        self.seen.contains(&(ch.client_id, ch.client_nonce))
    }

    pub fn insert(&mut self, ch: &ClientHello) {
        let key = (ch.client_id, ch.client_nonce);
        if self.seen.insert(key) {
            self.order.push_back(key);
            while self.order.len() > REPLAY_CACHE_CAPACITY {
                if let Some(evicted) = self.order.pop_front() {
                    self.seen.remove(&evicted);
                }
            }
        }
    }
}
