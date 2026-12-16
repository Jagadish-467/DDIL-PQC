use crate::error::NodeError;
use ddil_crypto::cose::{sign_cose_mldsa65, verify_cose_mldsa65};
use ddil_crypto::peers::{NodeId, PeerIdentity};
use ddil_crypto::sig::MlDsa65Keypair;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

mod cbor_bytes {
    use serde::{Deserializer, Serializer, de};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        struct BytesVisitor;
        impl<'de> de::Visitor<'de> for BytesVisitor {
            type Value = Vec<u8>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("byte string")
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                Ok(v.to_vec())
            }
            fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                Ok(v)
            }
            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(b) = seq.next_element::<u8>()? {
                    out.push(b);
                }
                Ok(out)
            }
        }
        d.deserialize_bytes(BytesVisitor)
    }
}

mod cbor_arr16 {
    use serde::{Deserializer, Serializer, de};

    pub fn serialize<S: Serializer>(bytes: &[u8; 16], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 16], D::Error> {
        let v = super::cbor_bytes::deserialize(d)?;
        v.try_into()
            .map_err(|_| de::Error::custom("expected 16 bytes"))
    }
}

mod cbor_arr32 {
    use serde::{Deserializer, Serializer, de};

    pub fn serialize<S: Serializer>(bytes: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let v = super::cbor_bytes::deserialize(d)?;
        v.try_into()
            .map_err(|_| de::Error::custom("expected 32 bytes"))
    }
}

/// Execution idempotency classification for crash recovery reconciliation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdempotencyMode {
    Idempotent,
    NonIdempotent,
}

/// Command authorization token inside `CommandEnvelope`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CommandAuthorization {
    /// Compact authorization inheriting `ML-DSA-65` + `X-Wing` session security (fits 1 UDP packet).
    SessionBound {
        #[serde(with = "cbor_arr16")]
        issuer_id: NodeId,
        role: String,
        issued_unix: u64,
    },
    /// Embedded RFC 9964 `COSE_Sign1` signed with `ML-DSA-65` for offline/non-repudiable commands.
    CoseSign1MlDsa65(#[serde(with = "cbor_bytes")] Vec<u8>),
}

/// CBOR `CommandEnvelope` (Section 4.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandEnvelope {
    #[serde(with = "cbor_arr16")]
    pub command_uuid: [u8; 16],
    pub epoch: u32,
    pub seq_num: u64,
    pub ttl_unix: u64,
    pub idempotency_mode: IdempotencyMode,
    pub command_type: String,
    #[serde(with = "cbor_bytes")]
    pub payload: Vec<u8>,
    pub authorization: CommandAuthorization,
}

impl CommandEnvelope {
    /// Sign command body into an embedded RFC 9964 `COSE_Sign1` (`ML-DSA-65`) token.
    pub fn build_cose_authorization(
        signer: &MlDsa65Keypair,
        issuer_id: NodeId,
        command_uuid: [u8; 16],
        command_type: &str,
        payload: &[u8],
        ttl_unix: u64,
    ) -> Result<CommandAuthorization, NodeError> {
        #[derive(Serialize)]
        struct AuthBody<'a> {
            #[serde(with = "cbor_arr16")]
            command_uuid: [u8; 16],
            command_type: &'a str,
            #[serde(with = "cbor_bytes")]
            payload: &'a [u8],
            ttl_unix: u64,
        }
        let mut body_bytes = Vec::new();
        ciborium::into_writer(
            &AuthBody {
                command_uuid,
                command_type,
                payload,
                ttl_unix,
            },
            &mut body_bytes,
        )
        .map_err(|e| NodeError::Cbor(e.to_string()))?;

        let cose = sign_cose_mldsa65(signer, &issuer_id, &body_bytes, b"ddil-pqc-cmd-v1")?;
        Ok(CommandAuthorization::CoseSign1MlDsa65(cose))
    }

    /// Verify TTL and authorization against the authenticated session peer.
    pub fn verify_authorization(
        &self,
        expected_peer: &PeerIdentity,
        now_unix: u64,
    ) -> Result<(), NodeError> {
        if self.ttl_unix < now_unix {
            return Err(NodeError::CommandExpired(
                Uuid::from_bytes(self.command_uuid).to_string(),
                self.ttl_unix,
                now_unix,
            ));
        }
        match &self.authorization {
            CommandAuthorization::SessionBound { issuer_id, .. } => {
                if *issuer_id != expected_peer.node_id {
                    return Err(NodeError::Unauthorized(
                        "session-bound issuer_id mismatch".into(),
                    ));
                }
                Ok(())
            }
            CommandAuthorization::CoseSign1MlDsa65(cose_bytes) => {
                let verified_payload = verify_cose_mldsa65(
                    &expected_peer.ml_dsa_65_pk,
                    cose_bytes,
                    b"ddil-pqc-cmd-v1",
                )?;
                #[derive(Deserialize)]
                struct AuthBody {
                    #[serde(with = "cbor_arr16")]
                    command_uuid: [u8; 16],
                    command_type: String,
                    #[serde(with = "cbor_bytes")]
                    payload: Vec<u8>,
                    ttl_unix: u64,
                }
                let parsed: AuthBody = ciborium::from_reader(verified_payload.as_slice())
                    .map_err(|e| NodeError::Cbor(e.to_string()))?;
                if parsed.command_uuid != self.command_uuid
                    || parsed.command_type != self.command_type
                    || parsed.payload != self.payload
                    || parsed.ttl_unix != self.ttl_unix
                {
                    return Err(NodeError::Unauthorized(
                        "COSE authorization payload mismatch".into(),
                    ));
                }
                Ok(())
            }
        }
    }
}

/// Persisted execution receipt returned by Field Node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandReceipt {
    #[serde(with = "cbor_arr16")]
    pub command_uuid: [u8; 16],
    pub state: String,
    pub outcome_code: i32,
    #[serde(with = "cbor_bytes")]
    pub outcome_bytes: Vec<u8>,
    pub executed_unix: u64,
    pub uncertain_after_crash: bool,
    #[serde(with = "cbor_arr32")]
    pub vault_checkpoint_hash: [u8; 32],
}

/// Vault checkpoint link exchanged during post-handshake reconciliation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointProofEntry {
    pub seq: u64,
    #[serde(with = "cbor_arr32")]
    pub prev_hash: [u8; 32],
    #[serde(with = "cbor_arr32")]
    pub entry_hash: [u8; 32],
    #[serde(with = "cbor_arr32")]
    pub chain_hash: [u8; 32],
    pub created_unix: u64,
}

/// Post-handshake AEAD-encrypted CBOR application frames (`CommandFrame` inner payload).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PostHandshakeMsg {
    ExecuteCommand(CommandEnvelope),
    Receipt(CommandReceipt),
    AckReceipt {
        #[serde(with = "cbor_arr16")]
        command_uuid: [u8; 16],
    },
    CheckpointSyncRequest {
        #[serde(with = "cbor_arr32")]
        since_hash: [u8; 32],
    },
    CheckpointSyncResponse {
        entries: Vec<CheckpointProofEntry>,
    },
    RekeyNotice {
        next_epoch: u32,
    },
}

impl PostHandshakeMsg {
    pub fn to_cbor(&self) -> Result<Vec<u8>, NodeError> {
        let mut out = Vec::new();
        ciborium::into_writer(self, &mut out).map_err(|e| NodeError::Cbor(e.to_string()))?;
        Ok(out)
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, NodeError> {
        ciborium::from_reader(bytes).map_err(|e| NodeError::Cbor(e.to_string()))
    }
}
