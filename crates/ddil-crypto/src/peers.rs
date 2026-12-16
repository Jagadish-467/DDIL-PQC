use crate::error::CryptoError;
use crate::sig::{
    ED25519_PK_LEN, ED25519_SEED_LEN, Ed25519AdmissionKeypair, Ed25519AdmissionPublicKey,
    ML_DSA_65_PK_LEN, ML_DSA_65_SEED_LEN, MlDsa65Keypair, MlDsa65PublicKey,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use uuid::Uuid;

/// 16-byte canonical node UUID.
pub type NodeId = [u8; 16];

/// Peer operational role in DDIL-PQC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerRole {
    CommandCenter,
    FieldNode,
}

/// Verified in-memory static peer entry.
#[derive(Clone, Debug)]
pub struct PeerIdentity {
    pub node_id: NodeId,
    pub role: PeerRole,
    pub name: String,
    pub ml_dsa_65_pk: MlDsa65PublicKey,
    pub ed25519_pk: Ed25519AdmissionPublicKey,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PeerEntryToml {
    node_id: String,
    role: PeerRole,
    name: String,
    ml_dsa_65_pk_hex: String,
    ed25519_pk_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PeersFileToml {
    peers: Vec<PeerEntryToml>,
}

/// Static zero-PKI peer registry parsed from `peers.toml`.
#[derive(Clone, Debug, Default)]
pub struct PeerRegistry {
    by_id: HashMap<NodeId, PeerIdentity>,
}

impl PeerRegistry {
    /// Load and validate a `peers.toml` file from disk.
    pub fn from_file(path: &Path) -> Result<Self, CryptoError> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| CryptoError::PeerConfig(format!("failed reading {}: {e}", path.display())))?;
        Self::from_toml_str(&raw)
    }

    /// Parse and validate `peers.toml` content.
    pub fn from_toml_str(raw: &str) -> Result<Self, CryptoError> {
        let parsed: PeersFileToml =
            toml::from_str(raw).map_err(|e| CryptoError::PeerConfig(format!("invalid TOML: {e}")))?;
        let mut by_id = HashMap::with_capacity(parsed.peers.len());
        for entry in parsed.peers {
            let uuid = Uuid::parse_str(&entry.node_id).map_err(|e| {
                CryptoError::PeerConfig(format!("invalid node_id UUID '{}': {e}", entry.node_id))
            })?;
            let node_id = *uuid.as_bytes();
            if by_id.contains_key(&node_id) {
                return Err(CryptoError::PeerConfig(format!(
                    "duplicate node_id {}",
                    entry.node_id
                )));
            }
            let ml_bytes = decode_exact_hex(
                &entry.ml_dsa_65_pk_hex,
                ML_DSA_65_PK_LEN,
                "ml_dsa_65_pk_hex",
            )?;
            let ed_bytes =
                decode_exact_hex(&entry.ed25519_pk_hex, ED25519_PK_LEN, "ed25519_pk_hex")?;

            let ml_dsa_65_pk = MlDsa65PublicKey::from_bytes(&ml_bytes)?;
            let ed25519_pk = Ed25519AdmissionPublicKey::from_bytes(&ed_bytes)?;
            by_id.insert(
                node_id,
                PeerIdentity {
                    node_id,
                    role: entry.role,
                    name: entry.name,
                    ml_dsa_65_pk,
                    ed25519_pk,
                },
            );
        }
        Ok(Self { by_id })
    }

    /// Serialize registry to canonical `peers.toml` text.
    pub fn to_toml_string(&self) -> Result<String, CryptoError> {
        let mut peers: Vec<_> = self.by_id.values().collect();
        peers.sort_by_key(|p| p.node_id);
        let file = PeersFileToml {
            peers: peers
                .into_iter()
                .map(|p| PeerEntryToml {
                    node_id: Uuid::from_bytes(p.node_id).to_string(),
                    role: p.role,
                    name: p.name.clone(),
                    ml_dsa_65_pk_hex: hex::encode(p.ml_dsa_65_pk.as_bytes()),
                    ed25519_pk_hex: hex::encode(p.ed25519_pk.as_bytes()),
                })
                .collect(),
        };
        toml::to_string_pretty(&file)
            .map_err(|e| CryptoError::PeerConfig(format!("TOML serialize failed: {e}")))
    }

    /// Insert a peer identity directly (primarily for tests/provisioning).
    pub fn insert(&mut self, peer: PeerIdentity) -> Result<(), CryptoError> {
        if self.by_id.contains_key(&peer.node_id) {
            return Err(CryptoError::PeerConfig(format!(
                "duplicate node_id {}",
                Uuid::from_bytes(peer.node_id)
            )));
        }
        self.by_id.insert(peer.node_id, peer);
        Ok(())
    }

    /// Lookup a peer by 16-byte `node_id`.
    pub fn get(&self, node_id: &NodeId) -> Result<&PeerIdentity, CryptoError> {
        self.by_id
            .get(node_id)
            .ok_or_else(|| CryptoError::UnknownPeer(Uuid::from_bytes(*node_id).to_string()))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LocalSecretsToml {
    node_id: String,
    role: PeerRole,
    name: String,
    ml_dsa_65_seed_hex: String,
    ed25519_seed_hex: String,
}

/// Local node private signing material loaded from a keyfile.
#[derive(Clone)]
pub struct LocalNodeSecrets {
    pub node_id: NodeId,
    pub role: PeerRole,
    pub name: String,
    pub ml_dsa_65: MlDsa65Keypair,
    pub ed25519_admission: Ed25519AdmissionKeypair,
}

impl LocalNodeSecrets {
    /// Generate a fresh node identity keybundle.
    pub fn generate(node_id: NodeId, role: PeerRole, name: impl Into<String>) -> Result<Self, CryptoError> {
        Ok(Self {
            node_id,
            role,
            name: name.into(),
            ml_dsa_65: MlDsa65Keypair::generate()?,
            ed25519_admission: Ed25519AdmissionKeypair::generate()?,
        })
    }

    /// Load local secrets from TOML file.
    pub fn from_file(path: &Path) -> Result<Self, CryptoError> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| CryptoError::PeerConfig(format!("failed reading {}: {e}", path.display())))?;
        Self::from_toml_str(&raw)
    }

    /// Parse local secrets TOML.
    pub fn from_toml_str(raw: &str) -> Result<Self, CryptoError> {
        let parsed: LocalSecretsToml = toml::from_str(raw)
            .map_err(|e| CryptoError::PeerConfig(format!("invalid node secrets TOML: {e}")))?;
        let uuid = Uuid::parse_str(&parsed.node_id)
            .map_err(|e| CryptoError::PeerConfig(format!("invalid node_id UUID: {e}")))?;
        let ml_seed =
            decode_exact_hex(&parsed.ml_dsa_65_seed_hex, ML_DSA_65_SEED_LEN, "ml_dsa_65_seed_hex")?;
        let ed_seed =
            decode_exact_hex(&parsed.ed25519_seed_hex, ED25519_SEED_LEN, "ed25519_seed_hex")?;

        let mut ml_arr = [0u8; ML_DSA_65_SEED_LEN];
        ml_arr.copy_from_slice(&ml_seed);
        let mut ed_arr = [0u8; ED25519_SEED_LEN];
        ed_arr.copy_from_slice(&ed_seed);

        Ok(Self {
            node_id: *uuid.as_bytes(),
            role: parsed.role,
            name: parsed.name,
            ml_dsa_65: MlDsa65Keypair::from_seed(ml_arr),
            ed25519_admission: Ed25519AdmissionKeypair::from_seed(ed_arr),
        })
    }

    /// Serialize private keybundle to TOML.
    pub fn to_toml_string(&self) -> Result<String, CryptoError> {
        let body = LocalSecretsToml {
            node_id: Uuid::from_bytes(self.node_id).to_string(),
            role: self.role,
            name: self.name.clone(),
            ml_dsa_65_seed_hex: hex::encode(self.ml_dsa_65.seed_bytes()),
            ed25519_seed_hex: hex::encode(self.ed25519_admission.seed_bytes()),
        };
        toml::to_string_pretty(&body)
            .map_err(|e| CryptoError::PeerConfig(format!("TOML serialize failed: {e}")))
    }

    /// Derive public [`PeerIdentity`] view for inclusion in `peers.toml`.
    #[must_use]
    pub fn public_identity(&self) -> PeerIdentity {
        PeerIdentity {
            node_id: self.node_id,
            role: self.role,
            name: self.name.clone(),
            ml_dsa_65_pk: self.ml_dsa_65.public_key().clone(),
            ed25519_pk: self.ed25519_admission.public_key().clone(),
        }
    }
}

fn decode_exact_hex(input: &str, expected_len: usize, field: &str) -> Result<Vec<u8>, CryptoError> {
    let bytes = hex::decode(input.trim())
        .map_err(|e| CryptoError::PeerConfig(format!("invalid hex in {field}: {e}")))?;
    if bytes.len() != expected_len {
        return Err(CryptoError::InvalidKeyLength {
            expected: expected_len,
            actual: bytes.len(),
        });
    }
    Ok(bytes)
}
