use crate::command::{CommandEnvelope, CommandReceipt, IdempotencyMode};
use crate::error::NodeError;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::path::Path;
use uuid::Uuid;

/// Five explicit persisted command lifecycle states (Section 4.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandState {
    Received,
    Authorized,
    ExecutionPending,
    Executed,
    Acknowledged,
}

impl CommandState {
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Received => "RECEIVED",
            Self::Authorized => "AUTHORIZED",
            Self::ExecutionPending => "EXECUTION_PENDING",
            Self::Executed => "EXECUTED",
            Self::Acknowledged => "ACKNOWLEDGED",
        }
    }

    pub fn parse(s: &str) -> Result<Self, NodeError> {
        match s {
            "RECEIVED" => Ok(Self::Received),
            "AUTHORIZED" => Ok(Self::Authorized),
            "EXECUTION_PENDING" => Ok(Self::ExecutionPending),
            "EXECUTED" => Ok(Self::Executed),
            "ACKNOWLEDGED" => Ok(Self::Acknowledged),
            other => Err(NodeError::InvalidStateTransition {
                from: other.to_string(),
                to: "<unknown>".to_string(),
            }),
        }
    }

    fn can_advance_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Received, Self::Authorized)
                | (Self::Authorized, Self::ExecutionPending)
                | (Self::ExecutionPending, Self::Executed)
                | (Self::Executed, Self::Acknowledged)
        )
    }
}

/// Crash-safe SQLite WAL command deduplication & 5-state lifecycle store.
pub struct CommandStore {
    conn: Connection,
}

impl CommandStore {
    /// Open or initialize SQLite database with `WAL` and `synchronous=FULL` durability.
    pub fn open(path: &Path) -> Result<Self, NodeError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            PRAGMA foreign_keys = ON;
            CREATE TABLE IF NOT EXISTS commands (
                command_uuid BLOB PRIMARY KEY,
                epoch INTEGER NOT NULL,
                seq_num INTEGER NOT NULL,
                ttl_unix INTEGER NOT NULL,
                idempotency_mode TEXT NOT NULL,
                command_type TEXT NOT NULL,
                payload BLOB NOT NULL,
                state TEXT NOT NULL,
                outcome_code INTEGER,
                outcome_bytes BLOB,
                executed_unix INTEGER,
                uncertain_after_crash INTEGER NOT NULL DEFAULT 0,
                vault_checkpoint_hash BLOB,
                updated_unix INTEGER NOT NULL
            );
            ",
        )?;
        Ok(Self { conn })
    }

    #[must_use]
    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    pub fn connection_mut(&mut self) -> &mut Connection {
        &mut self.conn
    }

    /// Fetch cached receipt if command already reached `EXECUTED` or `ACKNOWLEDGED`.
    pub fn get_cached_receipt(&self, command_uuid: &[u8; 16]) -> Result<Option<CommandReceipt>, NodeError> {
        type ReceiptRow = (
            String,
            Option<i32>,
            Option<Vec<u8>>,
            Option<i64>,
            i64,
            Option<Vec<u8>>,
        );
        let row: Option<ReceiptRow> = self
            .conn
            .query_row(
                    "SELECT state, outcome_code, outcome_bytes, executed_unix, uncertain_after_crash, vault_checkpoint_hash
                     FROM commands WHERE command_uuid = ?1",
                    params![command_uuid.as_slice()],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                        ))
                    },
                )
                .optional()?;

        match row {
            Some((state_str, Some(code), Some(bytes), Some(exec_ts), uncertain, ckpt))
                if state_str == CommandState::Executed.as_str()
                    || state_str == CommandState::Acknowledged.as_str() =>
            {
                let mut hash = [0u8; 32];
                if let Some(c) = ckpt
                    && c.len() == 32
                {
                    hash.copy_from_slice(&c);
                }
                Ok(Some(CommandReceipt {
                    command_uuid: *command_uuid,
                    state: state_str,
                    outcome_code: code,
                    outcome_bytes: bytes,
                    executed_unix: exec_ts as u64,
                    uncertain_after_crash: uncertain != 0,
                    vault_checkpoint_hash: hash,
                }))
            }
            _ => Ok(None),
        }
    }

    /// Read current persisted state for a command UUID.
    pub fn get_state(&self, command_uuid: &[u8; 16]) -> Result<Option<CommandState>, NodeError> {
        let s: Option<String> = self
            .conn
            .query_row(
                "SELECT state FROM commands WHERE command_uuid = ?1",
                params![command_uuid.as_slice()],
                |r| r.get(0),
            )
            .optional()?;
        s.map(|v| CommandState::parse(&v)).transpose()
    }

    /// Persist initial `RECEIVED` state atomically (no-op if already present).
    pub fn record_received(&mut self, cmd: &CommandEnvelope, now_unix: u64) -> Result<CommandState, NodeError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<String> = tx
            .query_row(
                "SELECT state FROM commands WHERE command_uuid = ?1",
                params![cmd.command_uuid.as_slice()],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(s) = existing {
            tx.commit()?;
            return CommandState::parse(&s);
        }
        let idem_str = match cmd.idempotency_mode {
            IdempotencyMode::Idempotent => "idempotent",
            IdempotencyMode::NonIdempotent => "non_idempotent",
        };
        tx.execute(
            "INSERT INTO commands (
                command_uuid, epoch, seq_num, ttl_unix, idempotency_mode, command_type,
                payload, state, updated_unix
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                cmd.command_uuid.as_slice(),
                cmd.epoch as i64,
                cmd.seq_num as i64,
                cmd.ttl_unix as i64,
                idem_str,
                cmd.command_type,
                cmd.payload,
                CommandState::Received.as_str(),
                now_unix as i64,
            ],
        )?;
        tx.commit()?;
        Ok(CommandState::Received)
    }

    /// Advance `RECEIVED -> AUTHORIZED` or `AUTHORIZED -> EXECUTION_PENDING`.
    pub fn advance_state(
        &mut self,
        command_uuid: &[u8; 16],
        next: CommandState,
        now_unix: u64,
    ) -> Result<(), NodeError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let cur_str: String = tx.query_row(
            "SELECT state FROM commands WHERE command_uuid = ?1",
            params![command_uuid.as_slice()],
            |r| r.get(0),
        )?;
        let cur = CommandState::parse(&cur_str)?;
        if cur == next {
            tx.commit()?;
            return Ok(());
        }
        if !cur.can_advance_to(next) {
            return Err(NodeError::InvalidStateTransition {
                from: cur.as_str().into(),
                to: next.as_str().into(),
            });
        }
        tx.execute(
            "UPDATE commands SET state = ?2, updated_unix = ?3 WHERE command_uuid = ?1",
            params![command_uuid.as_slice(), next.as_str(), now_unix as i64],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Persist `EXECUTION_PENDING -> EXECUTED` atomically with outcome & checkpoint hash.
    pub fn record_executed(
        &mut self,
        command_uuid: &[u8; 16],
        outcome_code: i32,
        outcome_bytes: &[u8],
        uncertain_after_crash: bool,
        checkpoint_hash: [u8; 32],
        now_unix: u64,
    ) -> Result<CommandReceipt, NodeError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let cur_str: String = tx.query_row(
            "SELECT state FROM commands WHERE command_uuid = ?1",
            params![command_uuid.as_slice()],
            |r| r.get(0),
        )?;
        let cur = CommandState::parse(&cur_str)?;
        if cur != CommandState::ExecutionPending {
            return Err(NodeError::InvalidStateTransition {
                from: cur.as_str().into(),
                to: CommandState::Executed.as_str().into(),
            });
        }
        tx.execute(
            "UPDATE commands
             SET state = ?2, outcome_code = ?3, outcome_bytes = ?4, executed_unix = ?5,
                 uncertain_after_crash = ?6, vault_checkpoint_hash = ?7, updated_unix = ?5
             WHERE command_uuid = ?1",
            params![
                command_uuid.as_slice(),
                CommandState::Executed.as_str(),
                outcome_code,
                outcome_bytes,
                now_unix as i64,
                i64::from(uncertain_after_crash),
                checkpoint_hash.as_slice(),
            ],
        )?;
        tx.commit()?;
        Ok(CommandReceipt {
            command_uuid: *command_uuid,
            state: CommandState::Executed.as_str().into(),
            outcome_code,
            outcome_bytes: outcome_bytes.to_vec(),
            executed_unix: now_unix,
            uncertain_after_crash,
            vault_checkpoint_hash: checkpoint_hash,
        })
    }

    /// Persist `EXECUTED -> ACKNOWLEDGED` when Command Center confirms receipt.
    pub fn record_acknowledged(&mut self, command_uuid: &[u8; 16], now_unix: u64) -> Result<(), NodeError> {
        self.advance_state(command_uuid, CommandState::Acknowledged, now_unix)
    }

    /// Startup crash recovery over `EXECUTION_PENDING` entries.
    ///
    /// - `idempotent`: re-runs executor callback cleanly and commits `EXECUTED`.
    /// - `non_idempotent`: never blindly re-runs actuator; records `outcome_code = -1` with
    ///   `uncertain_after_crash = true` so Command Center reconciles explicitly.
    pub fn reconcile_pending_on_startup<F>(
        &mut self,
        now_unix: u64,
        latest_checkpoint_hash: [u8; 32],
        mut executor: F,
    ) -> Result<Vec<CommandReceipt>, NodeError>
    where
        F: FnMut(&str, &[u8]) -> (i32, Vec<u8>),
    {
        let pending: Vec<(Vec<u8>, String, String, Vec<u8>)> = {
            let mut stmt = self.conn.prepare(
                "SELECT command_uuid, idempotency_mode, command_type, payload
                 FROM commands WHERE state = ?1",
            )?;
            let rows = stmt.query_map(params![CommandState::ExecutionPending.as_str()], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })?;
            rows.collect::<Result<Vec<_>, _>>()?
        };

        let mut reconciled = Vec::with_capacity(pending.len());
        for (uuid_vec, idem, cmd_type, payload) in pending {
            let uuid: [u8; 16] = uuid_vec.try_into().map_err(|_| {
                NodeError::Config("corrupt command_uuid length in sqlite".into())
            })?;
            let receipt = if idem == "idempotent" {
                let (code, out) = executor(&cmd_type, &payload);
                self.record_executed(
                    &uuid,
                    code,
                    &out,
                    false,
                    latest_checkpoint_hash,
                    now_unix,
                )?
            } else {
                let msg = format!(
                    "uncertain execution interrupted mid-crash for {}",
                    Uuid::from_bytes(uuid)
                );
                self.record_executed(
                    &uuid,
                    -1,
                    msg.as_bytes(),
                    true,
                    latest_checkpoint_hash,
                    now_unix,
                )?
            };
            reconciled.push(receipt);
        }
        Ok(reconciled)
    }
}
