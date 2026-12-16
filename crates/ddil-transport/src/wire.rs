use crate::error::TransportError;
use ddil_crypto::peers::NodeId;
use ddil_crypto::sig::{ED25519_SIG_LEN, ML_DSA_65_SIG_LEN};
use ddil_crypto::xwing::{XWING_CT_LEN, XWING_PK_LEN};

/// Canonical 4-byte wire magic (`b"DPQC"`).
pub const WIRE_MAGIC: [u8; 4] = *b"DPQC";

/// Common 13-byte demultiplexing prefix (`magic (4B) | msg_type (1B) | session_id (8B)`).
pub const COMMON_PREFIX_LEN: usize = 13;

/// `ClientHello` fixed wire size (137 bytes).
pub const CLIENT_HELLO_LEN: usize = 137;
/// `ManifestPacket` fixed wire size (138 bytes).
pub const MANIFEST_PACKET_LEN: usize = 138;
/// AEAD frame fixed header size (`magic(4) | msg_type(1) | session_id(8) | epoch(4) | seq_num(8)`).
pub const AEAD_HEADER_LEN: usize = 25;
/// `ControlPing` fixed wire size (`94 bytes`).
pub const CONTROL_PING_LEN: usize = 94;

/// Flight 2 logical payload exact byte length:
/// `server_id (16) + server_nonce (32) + suite_id (2) + xwing_pk (1216) + ml_dsa_65_sig (3309)`.
pub const FLIGHT2_LOGICAL_LEN: usize = 16 + 32 + 2 + XWING_PK_LEN + ML_DSA_65_SIG_LEN;
pub const FLIGHT2_UNSIGNED_LEN: usize = 16 + 32 + 2 + XWING_PK_LEN;

/// Flight 3 logical payload exact byte length:
/// `xwing_ct (1120) + client_confirm_mac (32) + ml_dsa_65_sig (3309)`.
pub const FLIGHT3_LOGICAL_LEN: usize = XWING_CT_LEN + 32 + ML_DSA_65_SIG_LEN;
pub const FLIGHT3_UNSIGNED_LEN: usize = XWING_CT_LEN + 32;

/// ServerConfirm plaintext size (`server_confirm_mac (32) + last_vault_checkpoint_hash (32)`).
pub const SERVER_CONFIRM_PLAINTEXT_LEN: usize = 64;

/// Maximum Merkle proof depth supported in v1.0 (`n <= 20` -> `next_pow2 = 32` -> `depth = 5`).
pub const MAX_MERKLE_DEPTH: u8 = 5;

/// Wire message type tags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MsgType {
    ClientHello = 0x01,
    Manifest = 0x02,
    Shard = 0x03,
    ServerConfirm = 0x04,
    CommandFrame = 0x05,
    ControlPing = 0x06,
}

impl TryFrom<u8> for MsgType {
    type Error = TransportError;

    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            0x01 => Ok(Self::ClientHello),
            0x02 => Ok(Self::Manifest),
            0x03 => Ok(Self::Shard),
            0x04 => Ok(Self::ServerConfirm),
            0x05 => Ok(Self::CommandFrame),
            0x06 => Ok(Self::ControlPing),
            other => Err(TransportError::UnknownMessageType(other)),
        }
    }
}

/// Control ping subtype (unencrypted signed 94-byte packet for Flight 4 confirm/retransmit).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ControlKind {
    AckServerConfirm = 0x01,
    RequestServerConfirm = 0x02,
}

impl TryFrom<u8> for ControlKind {
    type Error = TransportError;

    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            0x01 => Ok(Self::AckServerConfirm),
            0x02 => Ok(Self::RequestServerConfirm),
            other => Err(TransportError::MalformedPacket(format!(
                "invalid control kind {other}"
            ))),
        }
    }
}

/// Peek `(msg_type, session_id)` from any inbound `DPQC` UDP datagram.
pub fn peek_header(buf: &[u8]) -> Result<(MsgType, [u8; 8]), TransportError> {
    if buf.len() < COMMON_PREFIX_LEN {
        return Err(TransportError::MalformedPacket(format!(
            "packet shorter than {COMMON_PREFIX_LEN} bytes"
        )));
    }
    if buf[0..4] != WIRE_MAGIC {
        return Err(TransportError::InvalidMagic);
    }
    let msg_type = MsgType::try_from(buf[4])?;
    let mut session_id = [0u8; 8];
    session_id.copy_from_slice(&buf[5..13]);
    Ok((msg_type, session_id))
}

/// Flight 1 `ClientHello` (137 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHello {
    pub session_id: [u8; 8],
    pub protocol_ver: u16,
    pub client_id: NodeId,
    pub client_nonce: [u8; 32],
    pub suite_id: u16,
    pub timestamp_unix: u64,
    pub ed25519_sig: [u8; ED25519_SIG_LEN],
}

impl ClientHello {
    /// Serialize unsigned portion `[0..73]` used for Ed25519 signature input.
    #[must_use]
    pub fn unsigned_bytes(&self) -> [u8; 73] {
        let mut out = [0u8; 73];
        out[0..4].copy_from_slice(&WIRE_MAGIC);
        out[4] = MsgType::ClientHello as u8;
        out[5..13].copy_from_slice(&self.session_id);
        out[13..15].copy_from_slice(&self.protocol_ver.to_be_bytes());
        out[15..31].copy_from_slice(&self.client_id);
        out[31..63].copy_from_slice(&self.client_nonce);
        out[63..65].copy_from_slice(&self.suite_id.to_be_bytes());
        out[65..73].copy_from_slice(&self.timestamp_unix.to_be_bytes());
        out
    }

    /// Encode full 137-byte wire packet.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; CLIENT_HELLO_LEN] {
        let mut out = [0u8; CLIENT_HELLO_LEN];
        out[0..73].copy_from_slice(&self.unsigned_bytes());
        out[73..137].copy_from_slice(&self.ed25519_sig);
        out
    }

    /// Decode exact 137-byte `ClientHello`.
    pub fn from_bytes(buf: &[u8]) -> Result<Self, TransportError> {
        if buf.len() != CLIENT_HELLO_LEN {
            return Err(TransportError::MalformedPacket(format!(
                "ClientHello expected {CLIENT_HELLO_LEN}B, got {}",
                buf.len()
            )));
        }
        let (msg_type, session_id) = peek_header(buf)?;
        if msg_type != MsgType::ClientHello {
            return Err(TransportError::MalformedPacket("not ClientHello".into()));
        }
        let protocol_ver = u16::from_be_bytes([buf[13], buf[14]]);
        let mut client_id = [0u8; 16];
        client_id.copy_from_slice(&buf[15..31]);
        let mut client_nonce = [0u8; 32];
        client_nonce.copy_from_slice(&buf[31..63]);
        let suite_id = u16::from_be_bytes([buf[63], buf[64]]);
        let timestamp_unix = u64::from_be_bytes(buf[65..73].try_into().unwrap());
        let mut ed25519_sig = [0u8; ED25519_SIG_LEN];
        ed25519_sig.copy_from_slice(&buf[73..137]);

        Ok(Self {
            session_id,
            protocol_ver,
            client_id,
            client_nonce,
            suite_id,
            timestamp_unix,
            ed25519_sig,
        })
    }
}

/// Single-packet `ManifestPacket` (exact 138 bytes per Section 4.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestPacket {
    pub session_id: [u8; 8],
    pub flight_id: u8,
    pub sender_id: NodeId,
    pub k: u8,
    pub n: u8,
    pub shard_len: u16,
    pub expiry_unix: u64,
    pub merkle_root: [u8; 32],
    pub ed_sig: [u8; ED25519_SIG_LEN],
}

impl ManifestPacket {
    /// Unsigned manifest prefix `[0..74]` covered by `ed_sig`.
    #[must_use]
    pub fn unsigned_bytes(&self) -> [u8; 74] {
        let mut out = [0u8; 74];
        out[0..4].copy_from_slice(&WIRE_MAGIC);
        out[4] = MsgType::Manifest as u8;
        out[5..13].copy_from_slice(&self.session_id);
        out[13] = self.flight_id;
        out[14..30].copy_from_slice(&self.sender_id);
        out[30] = self.k;
        out[31] = self.n;
        out[32..34].copy_from_slice(&self.shard_len.to_be_bytes());
        out[34..42].copy_from_slice(&self.expiry_unix.to_be_bytes());
        out[42..74].copy_from_slice(&self.merkle_root);
        out
    }

    /// Encode full 138-byte wire packet.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; MANIFEST_PACKET_LEN] {
        let mut out = [0u8; MANIFEST_PACKET_LEN];
        out[0..74].copy_from_slice(&self.unsigned_bytes());
        out[74..138].copy_from_slice(&self.ed_sig);
        out
    }

    /// Decode and validate `ManifestPacket` structural bounds.
    pub fn from_bytes(buf: &[u8]) -> Result<Self, TransportError> {
        if buf.len() != MANIFEST_PACKET_LEN {
            return Err(TransportError::MalformedPacket(format!(
                "ManifestPacket expected {MANIFEST_PACKET_LEN}B, got {}",
                buf.len()
            )));
        }
        let (msg_type, session_id) = peek_header(buf)?;
        if msg_type != MsgType::Manifest {
            return Err(TransportError::MalformedPacket("not ManifestPacket".into()));
        }
        let flight_id = buf[13];
        if flight_id != 2 && flight_id != 3 {
            return Err(TransportError::MalformedPacket(format!(
                "invalid manifest flight_id {flight_id}"
            )));
        }
        let mut sender_id = [0u8; 16];
        sender_id.copy_from_slice(&buf[14..30]);
        let k = buf[30];
        let n = buf[31];
        validate_kn(k, n)?;
        let shard_len = u16::from_be_bytes([buf[32], buf[33]]);
        if shard_len == 0 {
            return Err(TransportError::MalformedPacket("zero shard_len".into()));
        }
        let expiry_unix = u64::from_be_bytes(buf[34..42].try_into().unwrap());
        let mut merkle_root = [0u8; 32];
        merkle_root.copy_from_slice(&buf[42..74]);
        let mut ed_sig = [0u8; ED25519_SIG_LEN];
        ed_sig.copy_from_slice(&buf[74..138]);

        Ok(Self {
            session_id,
            flight_id,
            sender_id,
            k,
            n,
            shard_len,
            expiry_unix,
            merkle_root,
            ed_sig,
        })
    }
}

/// Validates supported v1.0 RS parameters: `k=10, n in {10, 13, 15, 20}`.
pub fn validate_kn(k: u8, n: u8) -> Result<(), TransportError> {
    if k != 10 || !matches!(n, 10 | 13 | 15 | 20) {
        return Err(TransportError::InvalidFecParams { k, n });
    }
    Ok(())
}

/// FEC-encoded `ShardPacket` carrying Merkle inclusion proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShardPacket {
    pub session_id: [u8; 8],
    pub flight_id: u8,
    pub shard_idx: u8,
    pub proof_depth: u8,
    pub merkle_proof: Vec<[u8; 32]>,
    pub shard_bytes: Vec<u8>,
}

impl ShardPacket {
    /// Encode `ShardPacket` in canonical big-endian layout.
    pub fn to_bytes(&self) -> Result<Vec<u8>, TransportError> {
        if self.proof_depth as usize != self.merkle_proof.len()
            || self.proof_depth > MAX_MERKLE_DEPTH
        {
            return Err(TransportError::MalformedPacket(
                "merkle proof depth mismatch".into(),
            ));
        }
        let total = 16 + (self.merkle_proof.len() * 32) + self.shard_bytes.len();
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&WIRE_MAGIC);
        out.push(MsgType::Shard as u8);
        out.extend_from_slice(&self.session_id);
        out.push(self.flight_id);
        out.push(self.shard_idx);
        out.push(self.proof_depth);
        for sibling in &self.merkle_proof {
            out.extend_from_slice(sibling);
        }
        out.extend_from_slice(&self.shard_bytes);
        Ok(out)
    }

    /// Decode `ShardPacket` and validate header & proof bounds.
    pub fn from_bytes(buf: &[u8]) -> Result<Self, TransportError> {
        if buf.len() < 16 {
            return Err(TransportError::MalformedPacket(
                "ShardPacket shorter than 16B".into(),
            ));
        }
        let (msg_type, session_id) = peek_header(buf)?;
        if msg_type != MsgType::Shard {
            return Err(TransportError::MalformedPacket("not ShardPacket".into()));
        }
        let flight_id = buf[13];
        if flight_id != 2 && flight_id != 3 {
            return Err(TransportError::MalformedPacket(format!(
                "invalid shard flight_id {flight_id}"
            )));
        }
        let shard_idx = buf[14];
        if shard_idx >= 20 {
            return Err(TransportError::MalformedPacket(format!(
                "shard_idx {shard_idx} >= max n 20"
            )));
        }
        let proof_depth = buf[15];
        if proof_depth > MAX_MERKLE_DEPTH {
            return Err(TransportError::MalformedPacket(format!(
                "proof_depth {proof_depth} > {MAX_MERKLE_DEPTH}"
            )));
        }
        let proof_bytes_len = (proof_depth as usize) * 32;
        if buf.len() <= 16 + proof_bytes_len {
            return Err(TransportError::MalformedPacket(
                "ShardPacket missing shard payload bytes".into(),
            ));
        }
        let mut merkle_proof = Vec::with_capacity(proof_depth as usize);
        let mut offset = 16;
        for _ in 0..proof_depth {
            let mut h = [0u8; 32];
            h.copy_from_slice(&buf[offset..offset + 32]);
            merkle_proof.push(h);
            offset += 32;
        }
        let shard_bytes = buf[offset..].to_vec();
        Ok(Self {
            session_id,
            flight_id,
            shard_idx,
            proof_depth,
            merkle_proof,
            shard_bytes,
        })
    }
}

/// Logical payload inside Flight 2 (`ServerAuth`), `4,575` bytes before RS encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flight2Logical {
    pub server_id: NodeId,
    pub server_nonce: [u8; 32],
    pub suite_id: u16,
    pub xwing_pk: [u8; XWING_PK_LEN],
    pub ml_dsa_65_sig: [u8; ML_DSA_65_SIG_LEN],
}

impl Flight2Logical {
    /// Unsigned `[0..1266]` bytes (`server_id || server_nonce || suite_id || xwing_pk`).
    #[must_use]
    pub fn unsigned_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(FLIGHT2_UNSIGNED_LEN);
        out.extend_from_slice(&self.server_id);
        out.extend_from_slice(&self.server_nonce);
        out.extend_from_slice(&self.suite_id.to_be_bytes());
        out.extend_from_slice(&self.xwing_pk);
        out
    }

    /// Encode full 4,575-byte logical payload.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(FLIGHT2_LOGICAL_LEN);
        out.extend_from_slice(&self.unsigned_bytes());
        out.extend_from_slice(&self.ml_dsa_65_sig);
        out
    }

    /// Decode exact 4,575-byte logical payload.
    pub fn from_bytes(buf: &[u8]) -> Result<Self, TransportError> {
        if buf.len() != FLIGHT2_LOGICAL_LEN {
            return Err(TransportError::MalformedPacket(format!(
                "Flight2Logical expected {FLIGHT2_LOGICAL_LEN}B, got {}",
                buf.len()
            )));
        }
        let mut server_id = [0u8; 16];
        server_id.copy_from_slice(&buf[0..16]);
        let mut server_nonce = [0u8; 32];
        server_nonce.copy_from_slice(&buf[16..48]);
        let suite_id = u16::from_be_bytes([buf[48], buf[49]]);
        let mut xwing_pk = [0u8; XWING_PK_LEN];
        xwing_pk.copy_from_slice(&buf[50..1266]);
        let mut ml_dsa_65_sig = [0u8; ML_DSA_65_SIG_LEN];
        ml_dsa_65_sig.copy_from_slice(&buf[1266..FLIGHT2_LOGICAL_LEN]);

        Ok(Self {
            server_id,
            server_nonce,
            suite_id,
            xwing_pk,
            ml_dsa_65_sig,
        })
    }
}

/// Logical payload inside Flight 3 (`ClientAuth`), `4,461` bytes before RS encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flight3Logical {
    pub xwing_ct: [u8; XWING_CT_LEN],
    pub client_confirm_mac: [u8; 32],
    pub ml_dsa_65_sig: [u8; ML_DSA_65_SIG_LEN],
}

impl Flight3Logical {
    /// Unsigned `[0..1152]` bytes (`xwing_ct || client_confirm_mac`).
    #[must_use]
    pub fn unsigned_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(FLIGHT3_UNSIGNED_LEN);
        out.extend_from_slice(&self.xwing_ct);
        out.extend_from_slice(&self.client_confirm_mac);
        out
    }

    /// Encode full 4,461-byte logical payload.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(FLIGHT3_LOGICAL_LEN);
        out.extend_from_slice(&self.unsigned_bytes());
        out.extend_from_slice(&self.ml_dsa_65_sig);
        out
    }

    /// Decode exact 4,461-byte logical payload.
    pub fn from_bytes(buf: &[u8]) -> Result<Self, TransportError> {
        if buf.len() != FLIGHT3_LOGICAL_LEN {
            return Err(TransportError::MalformedPacket(format!(
                "Flight3Logical expected {FLIGHT3_LOGICAL_LEN}B, got {}",
                buf.len()
            )));
        }
        let mut xwing_ct = [0u8; XWING_CT_LEN];
        xwing_ct.copy_from_slice(&buf[0..1120]);
        let mut client_confirm_mac = [0u8; 32];
        client_confirm_mac.copy_from_slice(&buf[1120..1152]);
        let mut ml_dsa_65_sig = [0u8; ML_DSA_65_SIG_LEN];
        ml_dsa_65_sig.copy_from_slice(&buf[1152..FLIGHT3_LOGICAL_LEN]);

        Ok(Self {
            xwing_ct,
            client_confirm_mac,
            ml_dsa_65_sig,
        })
    }
}

/// Build the 25-byte AAD header used by both `ServerConfirm` (`0x04`) and `CommandFrame` (`0x05`).
#[must_use]
pub fn build_aead_header(
    msg_type: MsgType,
    session_id: [u8; 8],
    epoch: u32,
    seq_num: u64,
) -> [u8; AEAD_HEADER_LEN] {
    let mut hdr = [0u8; AEAD_HEADER_LEN];
    hdr[0..4].copy_from_slice(&WIRE_MAGIC);
    hdr[4] = msg_type as u8;
    hdr[5..13].copy_from_slice(&session_id);
    hdr[13..17].copy_from_slice(&epoch.to_be_bytes());
    hdr[17..25].copy_from_slice(&seq_num.to_be_bytes());
    hdr
}

/// Wire AEAD frame (`ServerConfirm` or `CommandFrame`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AeadFrame {
    pub msg_type: MsgType,
    pub session_id: [u8; 8],
    pub epoch: u32,
    pub seq_num: u64,
    pub ciphertext: Vec<u8>,
}

impl AeadFrame {
    /// Header `[0..25]` passed as AES-256-GCM AAD.
    #[must_use]
    pub fn aad_bytes(&self) -> [u8; AEAD_HEADER_LEN] {
        build_aead_header(self.msg_type, self.session_id, self.epoch, self.seq_num)
    }

    /// Encode header + ciphertext.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(AEAD_HEADER_LEN + self.ciphertext.len());
        out.extend_from_slice(&self.aad_bytes());
        out.extend_from_slice(&self.ciphertext);
        out
    }

    /// Decode `ServerConfirm` or `CommandFrame` wire bytes.
    pub fn from_bytes(buf: &[u8]) -> Result<Self, TransportError> {
        if buf.len() <= AEAD_HEADER_LEN + 16 {
            return Err(TransportError::MalformedPacket(
                "AEAD frame too short for header + GCM tag".into(),
            ));
        }
        let (msg_type, session_id) = peek_header(buf)?;
        if msg_type != MsgType::ServerConfirm && msg_type != MsgType::CommandFrame {
            return Err(TransportError::MalformedPacket(
                "not an AEAD frame type".into(),
            ));
        }
        let epoch = u32::from_be_bytes(buf[13..17].try_into().unwrap());
        let seq_num = u64::from_be_bytes(buf[17..25].try_into().unwrap());
        let ciphertext = buf[25..].to_vec();
        Ok(Self {
            msg_type,
            session_id,
            epoch,
            seq_num,
            ciphertext,
        })
    }
}

/// Flight 4 decrypted payload (`server_confirm_mac || last_vault_checkpoint_hash`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerConfirmPayload {
    pub server_confirm_mac: [u8; 32],
    pub last_vault_checkpoint_hash: [u8; 32],
}

impl ServerConfirmPayload {
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SERVER_CONFIRM_PLAINTEXT_LEN] {
        let mut out = [0u8; SERVER_CONFIRM_PLAINTEXT_LEN];
        out[0..32].copy_from_slice(&self.server_confirm_mac);
        out[32..64].copy_from_slice(&self.last_vault_checkpoint_hash);
        out
    }

    pub fn from_bytes(buf: &[u8]) -> Result<Self, TransportError> {
        if buf.len() != SERVER_CONFIRM_PLAINTEXT_LEN {
            return Err(TransportError::MalformedPacket(format!(
                "ServerConfirm plaintext expected {SERVER_CONFIRM_PLAINTEXT_LEN}B, got {}",
                buf.len()
            )));
        }
        let mut server_confirm_mac = [0u8; 32];
        server_confirm_mac.copy_from_slice(&buf[0..32]);
        let mut last_vault_checkpoint_hash = [0u8; 32];
        last_vault_checkpoint_hash.copy_from_slice(&buf[32..64]);
        Ok(Self {
            server_confirm_mac,
            last_vault_checkpoint_hash,
        })
    }
}

/// Compact Ed25519-authenticated control packet (94 bytes) for Flight 4 ACK / re-request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlPing {
    pub session_id: [u8; 8],
    pub kind: ControlKind,
    pub sender_id: NodeId,
    pub ed_sig: [u8; ED25519_SIG_LEN],
}

impl ControlPing {
    #[must_use]
    pub fn unsigned_bytes(&self) -> [u8; 30] {
        let mut out = [0u8; 30];
        out[0..4].copy_from_slice(&WIRE_MAGIC);
        out[4] = MsgType::ControlPing as u8;
        out[5..13].copy_from_slice(&self.session_id);
        out[13] = self.kind as u8;
        out[14..30].copy_from_slice(&self.sender_id);
        out
    }

    #[must_use]
    pub fn to_bytes(&self) -> [u8; CONTROL_PING_LEN] {
        let mut out = [0u8; CONTROL_PING_LEN];
        out[0..30].copy_from_slice(&self.unsigned_bytes());
        out[30..94].copy_from_slice(&self.ed_sig);
        out
    }

    pub fn from_bytes(buf: &[u8]) -> Result<Self, TransportError> {
        if buf.len() != CONTROL_PING_LEN {
            return Err(TransportError::MalformedPacket(format!(
                "ControlPing expected {CONTROL_PING_LEN}B, got {}",
                buf.len()
            )));
        }
        let (msg_type, session_id) = peek_header(buf)?;
        if msg_type != MsgType::ControlPing {
            return Err(TransportError::MalformedPacket("not ControlPing".into()));
        }
        let kind = ControlKind::try_from(buf[13])?;
        let mut sender_id = [0u8; 16];
        sender_id.copy_from_slice(&buf[14..30]);
        let mut ed_sig = [0u8; ED25519_SIG_LEN];
        ed_sig.copy_from_slice(&buf[30..94]);
        Ok(Self {
            session_id,
            kind,
            sender_id,
            ed_sig,
        })
    }
}
