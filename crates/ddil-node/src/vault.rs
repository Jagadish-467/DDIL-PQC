use crate::command::CheckpointProofEntry;
use crate::error::NodeError;
use ddil_crypto::aead::{AEAD_KEY_LEN, AEAD_NONCE_LEN, open_with_nonce, seal_with_nonce};
use ddil_crypto::kdf::sha256_concat;
use ddil_crypto::peers::NodeId;
use ddil_crypto::sig::{MlDsa65Keypair, MlDsa65PublicKey};
use ddil_crypto::suite::random_bytes;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use zeroize::Zeroizing;

/// Encrypted offline blob + chained SHA-256 checkpoint store backed by SQLite WAL.
pub struct OfflineVault<'a> {
    conn: &'a mut Connection,
}

impl<'a> OfflineVault<'a> {
    /// Initialize vault & peer-witness tables inside an existing SQLite connection.
    pub fn init(conn: &'a mut Connection) -> Result<Self, NodeError> {
        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS vault_blobs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                blob_uuid BLOB UNIQUE NOT NULL,
                created_unix INTEGER NOT NULL,
                wrapped_dek_nonce BLOB NOT NULL,
                wrapped_dek_ct BLOB NOT NULL,
                payload_nonce BLOB NOT NULL,
                payload_ct BLOB NOT NULL,
                status TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS vault_checkpoints (
                seq INTEGER PRIMARY KEY,
                prev_hash BLOB NOT NULL,
                entry_hash BLOB NOT NULL,
                chain_hash BLOB NOT NULL,
                created_unix INTEGER NOT NULL,
                ml_dsa_sig BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS peer_witnesses (
                peer_id BLOB PRIMARY KEY,
                last_checkpoint_hash BLOB NOT NULL,
                updated_unix INTEGER NOT NULL
            );
            ",
        )?;
        Ok(Self { conn })
    }

    /// Return current head checkpoint hash (`[0u8; 32]` if empty).
    pub fn latest_checkpoint_hash(&self) -> Result<[u8; 32], NodeError> {
        let row: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT chain_hash FROM vault_checkpoints ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let mut hash = [0u8; 32];
        if let Some(bytes) = row
            && bytes.len() == 32
        {
            hash.copy_from_slice(&bytes);
        }
        Ok(hash)
    }

    /// Seal an offline command/telemetry blob with a fresh 32B DEK wrapped under `vault_kek`,
    /// and append a signed SHA-256 checkpoint link.
    pub fn seal_blob(
        &mut self,
        blob_uuid: [u8; 16],
        plaintext: &[u8],
        vault_kek: &[u8; AEAD_KEY_LEN],
        signer: &MlDsa65Keypair,
        now_unix: u64,
    ) -> Result<[u8; 32], NodeError> {
        let dek = Zeroizing::new(random_bytes::<AEAD_KEY_LEN>()?);
        let payload_nonce = random_bytes::<AEAD_NONCE_LEN>()?;
        let wrapped_dek_nonce = random_bytes::<AEAD_NONCE_LEN>()?;

        let mut payload_aad = Vec::with_capacity(24);
        payload_aad.extend_from_slice(&blob_uuid);
        payload_aad.extend_from_slice(&now_unix.to_be_bytes());
        let payload_ct = seal_with_nonce(&dek, &payload_nonce, &payload_aad, plaintext)?;

        let mut dek_aad = Vec::with_capacity(13 + 16);
        dek_aad.extend_from_slice(b"ddil-dek-wrap");
        dek_aad.extend_from_slice(&blob_uuid);
        let wrapped_dek_ct = seal_with_nonce(vault_kek, &wrapped_dek_nonce, &dek_aad, &*dek)?;

        let ct_hash = sha256_concat(&[&payload_ct]);
        let entry_hash = sha256_concat(&[&blob_uuid, &ct_hash, &now_unix.to_be_bytes()]);

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let prev: Option<(i64, Vec<u8>)> = tx
            .query_row(
                "SELECT seq, chain_hash FROM vault_checkpoints ORDER BY seq DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;

        let (next_seq, prev_hash) = match prev {
            Some((s, h)) if h.len() == 32 => {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&h);
                ((s as u64) + 1, arr)
            }
            _ => (1u64, [0u8; 32]),
        };

        let chain_hash = sha256_concat(&[&prev_hash, &next_seq.to_be_bytes(), &entry_hash]);
        let sig_input = sha256_concat(&[b"DDIL-VAULT-CKPT", &next_seq.to_be_bytes(), &chain_hash]);
        let sig = signer.sign_bytes(&sig_input);

        tx.execute(
            "INSERT INTO vault_blobs (
                blob_uuid, created_unix, wrapped_dek_nonce, wrapped_dek_ct,
                payload_nonce, payload_ct, status
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'QUEUED')",
            params![
                blob_uuid.as_slice(),
                now_unix as i64,
                wrapped_dek_nonce.as_slice(),
                wrapped_dek_ct,
                payload_nonce.as_slice(),
                payload_ct,
            ],
        )?;
        tx.execute(
            "INSERT INTO vault_checkpoints (
                seq, prev_hash, entry_hash, chain_hash, created_unix, ml_dsa_sig
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                next_seq as i64,
                prev_hash.as_slice(),
                entry_hash.as_slice(),
                chain_hash.as_slice(),
                now_unix as i64,
                sig.as_slice(),
            ],
        )?;
        tx.commit()?;
        Ok(chain_hash)
    }

    /// Decrypt and return an offline blob using `vault_kek`.
    pub fn open_blob(
        &self,
        blob_uuid: &[u8; 16],
        vault_kek: &[u8; AEAD_KEY_LEN],
    ) -> Result<Vec<u8>, NodeError> {
        let (created_unix, w_nonce, w_ct, p_nonce, p_ct): (
            i64,
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
        ) = self.conn.query_row(
            "SELECT created_unix, wrapped_dek_nonce, wrapped_dek_ct, payload_nonce, payload_ct
             FROM vault_blobs WHERE blob_uuid = ?1",
            params![blob_uuid.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )?;

        let wn: [u8; AEAD_NONCE_LEN] = w_nonce
            .try_into()
            .map_err(|_| NodeError::Config("corrupt wrapped_dek_nonce".into()))?;
        let pn: [u8; AEAD_NONCE_LEN] = p_nonce
            .try_into()
            .map_err(|_| NodeError::Config("corrupt payload_nonce".into()))?;

        let mut dek_aad = Vec::with_capacity(29);
        dek_aad.extend_from_slice(b"ddil-dek-wrap");
        dek_aad.extend_from_slice(blob_uuid);
        let dek_vec = Zeroizing::new(open_with_nonce(vault_kek, &wn, &dek_aad, &w_ct)?);
        let dek: [u8; AEAD_KEY_LEN] = (*dek_vec)
            .clone()
            .try_into()
            .map_err(|_| NodeError::Config("corrupt unwrapped DEK len".into()))?;

        let mut payload_aad = Vec::with_capacity(24);
        payload_aad.extend_from_slice(blob_uuid);
        payload_aad.extend_from_slice(&(created_unix as u64).to_be_bytes());
        Ok(open_with_nonce(&dek, &pn, &payload_aad, &p_ct)?)
    }

    /// Verify all local checkpoint signatures & SHA-256 chain integrity.
    pub fn verify_local_chain(&self, verifier: &MlDsa65PublicKey) -> Result<[u8; 32], NodeError> {
        let mut stmt = self.conn.prepare(
            "SELECT seq, prev_hash, entry_hash, chain_hash, ml_dsa_sig
             FROM vault_checkpoints ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)? as u64,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, Vec<u8>>(3)?,
                r.get::<_, Vec<u8>>(4)?,
            ))
        })?;

        let mut expected_prev = [0u8; 32];
        for (expected_seq, row) in (1u64..).zip(rows) {
            let (seq, prev, entry, chain, sig) = row?;
            if seq != expected_seq {
                return Err(NodeError::VaultRollbackDetected(format!(
                    "checkpoint sequence gap: expected {expected_seq}, got {seq}"
                )));
            }
            if prev.as_slice() != expected_prev {
                return Err(NodeError::VaultRollbackDetected(
                    "checkpoint prev_hash mismatch".into(),
                ));
            }
            let recomputed = sha256_concat(&[&prev, &seq.to_be_bytes(), &entry]);
            if chain.as_slice() != recomputed {
                return Err(NodeError::VaultRollbackDetected(
                    "checkpoint chain_hash mismatch".into(),
                ));
            }
            let sig_input = sha256_concat(&[b"DDIL-VAULT-CKPT", &seq.to_be_bytes(), &recomputed]);
            verifier.verify_bytes(&sig_input, &sig)?;
            expected_prev = recomputed;
        }
        Ok(expected_prev)
    }

    /// Export checkpoint entries after `since_hash` (or full chain if `since_hash == [0;32]`).
    pub fn export_proof_since(&self, since_hash: [u8; 32]) -> Result<Vec<CheckpointProofEntry>, NodeError> {
        let mut stmt = self.conn.prepare(
            "SELECT seq, prev_hash, entry_hash, chain_hash, created_unix
             FROM vault_checkpoints ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)? as u64,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, Vec<u8>>(3)?,
                r.get::<_, i64>(4)? as u64,
            ))
        })?;

        let mut all = Vec::new();
        let mut found_since = since_hash == [0u8; 32];
        for row in rows {
            let (seq, prev, entry, chain, created_unix) = row?;
            let mut prev_arr = [0u8; 32];
            let mut entry_arr = [0u8; 32];
            let mut chain_arr = [0u8; 32];
            prev_arr.copy_from_slice(&prev);
            entry_arr.copy_from_slice(&entry);
            chain_arr.copy_from_slice(&chain);
            if found_since {
                all.push(CheckpointProofEntry {
                    seq,
                    prev_hash: prev_arr,
                    entry_hash: entry_arr,
                    chain_hash: chain_arr,
                    created_unix,
                });
            } else if chain_arr == since_hash {
                found_since = true;
            }
        }
        if !found_since {
            return Err(NodeError::VaultRollbackDetected(
                "witnessed checkpoint hash missing from peer chain (rollback suspected)".into(),
            ));
        }
        Ok(all)
    }

    /// Command Center side: lookup last witnessed checkpoint hash for `peer_id`.
    pub fn get_peer_witness(&self, peer_id: &NodeId) -> Result<[u8; 32], NodeError> {
        let row: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT last_checkpoint_hash FROM peer_witnesses WHERE peer_id = ?1",
                params![peer_id.as_slice()],
                |r| r.get(0),
            )
            .optional()?;
        let mut hash = [0u8; 32];
        if let Some(bytes) = row
            && bytes.len() == 32
        {
            hash.copy_from_slice(&bytes);
        }
        Ok(hash)
    }

    /// Command Center side: update witnessed peer checkpoint hash after verification.
    pub fn record_peer_witness(
        &mut self,
        peer_id: &NodeId,
        hash: [u8; 32],
        now_unix: u64,
    ) -> Result<(), NodeError> {
        self.conn.execute(
            "INSERT INTO peer_witnesses (peer_id, last_checkpoint_hash, updated_unix)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(peer_id) DO UPDATE SET last_checkpoint_hash = excluded.last_checkpoint_hash,
                 updated_unix = excluded.updated_unix",
            params![peer_id.as_slice(), hash.as_slice(), now_unix as i64],
        )?;
        Ok(())
    }
}

/// Verify that `entries` bridge cleanly from `witnessed_hash` to `reported_hash`.
pub fn verify_checkpoint_extension(
    witnessed_hash: [u8; 32],
    reported_hash: [u8; 32],
    entries: &[CheckpointProofEntry],
) -> Result<(), NodeError> {
    if reported_hash == witnessed_hash {
        return Ok(());
    }
    if entries.is_empty() {
        return Err(NodeError::VaultRollbackDetected(format!(
            "peer checkpoint diverged without extension proof (witnessed={}, reported={})",
            hex::encode(witnessed_hash),
            hex::encode(reported_hash)
        )));
    }
    let mut prev = witnessed_hash;
    for entry in entries {
        if entry.prev_hash != prev {
            return Err(NodeError::VaultRollbackDetected(
                "broken prev_hash link in peer checkpoint extension".into(),
            ));
        }
        let recomputed = sha256_concat(&[&entry.prev_hash, &entry.seq.to_be_bytes(), &entry.entry_hash]);
        if recomputed != entry.chain_hash {
            return Err(NodeError::VaultRollbackDetected(
                "invalid chain_hash in peer checkpoint extension".into(),
            ));
        }
        prev = entry.chain_hash;
    }
    if prev != reported_hash {
        return Err(NodeError::VaultRollbackDetected(
            "checkpoint extension tail does not match Flight 4 reported hash".into(),
        ));
    }
    Ok(())
}
