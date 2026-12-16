use crate::error::CryptoError;
use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// AES-256-GCM key length in bytes.
pub const AEAD_KEY_LEN: usize = 32;
/// Deterministic 96-bit nonce length (`epoch (4B BE) || seq_num (8B BE)`).
pub const AEAD_NONCE_LEN: usize = 12;
/// AES-256-GCM authentication tag overhead in bytes.
pub const AEAD_TAG_LEN: usize = 16;

/// Default maximum sequence number per epoch before triggering rekey.
pub const DEFAULT_MAX_SEQ_PER_EPOCH: u64 = 1 << 32;

/// Construct deterministic 12-byte nonce `epoch (4B BE) || seq_num (8B BE)`.
#[must_use]
pub fn build_nonce(epoch: u32, seq_num: u64) -> [u8; AEAD_NONCE_LEN] {
    let mut nonce = [0u8; AEAD_NONCE_LEN];
    nonce[..4].copy_from_slice(&epoch.to_be_bytes());
    nonce[4..].copy_from_slice(&seq_num.to_be_bytes());
    nonce
}

/// Stateless AES-256-GCM seal using explicit key and 12-byte nonce (used for offline vault DEK/blob encryption).
pub fn seal_with_nonce(
    key: &[u8; AEAD_KEY_LEN],
    nonce: &[u8; AEAD_NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::AeadEncryptFailed)?;
    let nonce = Nonce::from(*nonce);
    cipher
        .encrypt(&nonce, Payload { msg: plaintext, aad })
        .map_err(|_| CryptoError::AeadEncryptFailed)
}

/// Stateless AES-256-GCM open using explicit key and 12-byte nonce.
pub fn open_with_nonce(
    key: &[u8; AEAD_KEY_LEN],
    nonce: &[u8; AEAD_NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::AeadDecryptFailed)?;
    let nonce = Nonce::from(*nonce);
    cipher
        .decrypt(&nonce, Payload { msg: ciphertext, aad })
        .map_err(|_| CryptoError::AeadDecryptFailed)
}

/// Sliding 128-packet anti-replay window allowing UDP reordering without nonce reuse.
#[derive(Debug, Clone)]
struct ReplayWindow {
    initialized: bool,
    max_seq: u64,
    bitmap: u128,
}

impl ReplayWindow {
    fn new() -> Self {
        Self {
            initialized: false,
            max_seq: 0,
            bitmap: 0,
        }
    }

    fn check(&self, seq: u64) -> Result<(), CryptoError> {
        if !self.initialized {
            return Ok(());
        }
        if seq > self.max_seq {
            return Ok(());
        }
        let delta = self.max_seq - seq;
        if delta >= 128 {
            return Err(CryptoError::ReplayedSequence(seq));
        }
        if (self.bitmap & (1u128 << delta)) != 0 {
            return Err(CryptoError::ReplayedSequence(seq));
        }
        Ok(())
    }

    fn accept(&mut self, seq: u64) {
        if !self.initialized {
            self.initialized = true;
            self.max_seq = seq;
            self.bitmap = 1;
            return;
        }
        if seq > self.max_seq {
            let shift = seq - self.max_seq;
            self.bitmap = if shift >= 128 {
                1
            } else {
                (self.bitmap << shift) | 1
            };
            self.max_seq = seq;
        } else {
            let delta = self.max_seq - seq;
            self.bitmap |= 1u128 << delta;
        }
    }
}

/// Stateful directional AEAD channel enforcing monotonic outbound nonces and anti-replay inbound.
pub struct DirectionalCipher {
    key: Zeroizing<[u8; AEAD_KEY_LEN]>,
    epoch: u32,
    next_send_seq: u64,
    max_seq_per_epoch: u64,
    replay_window: ReplayWindow,
}

impl Drop for DirectionalCipher {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl ZeroizeOnDrop for DirectionalCipher {}

impl DirectionalCipher {
    /// Initialize directional cipher for a given key and epoch, starting sequence at `initial_seq`.
    #[must_use]
    pub fn new(key: Zeroizing<[u8; AEAD_KEY_LEN]>, epoch: u32, initial_seq: u64) -> Self {
        Self {
            key,
            epoch,
            next_send_seq: initial_seq,
            max_seq_per_epoch: DEFAULT_MAX_SEQ_PER_EPOCH,
            replay_window: ReplayWindow::new(),
        }
    }

    /// Override epoch sequence ceiling (for rekey tests).
    pub fn set_max_seq_per_epoch(&mut self, cap: u64) {
        self.max_seq_per_epoch = cap;
    }

    /// Current epoch number.
    #[must_use]
    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// Next sequence number to be assigned on outbound encryption.
    #[must_use]
    pub fn next_seq(&self) -> u64 {
        self.next_send_seq
    }

    /// Encrypt plaintext with monotonic `(epoch, seq_num)` nonce and caller-supplied AAD builder.
    /// Returns `(seq_num, ciphertext)`.
    pub fn seal_next<F>(
        &mut self,
        aad_fn: F,
        plaintext: &[u8],
    ) -> Result<(u64, Vec<u8>), CryptoError>
    where
        F: FnOnce(u32, u64) -> Vec<u8>,
    {
        if self.next_send_seq >= self.max_seq_per_epoch {
            return Err(CryptoError::EpochSequenceExhausted);
        }
        let seq = self.next_send_seq;
        let aad = aad_fn(self.epoch, seq);
        let nonce = build_nonce(self.epoch, seq);
        let ct = seal_with_nonce(&self.key, &nonce, &aad, plaintext)?;
        self.next_send_seq = seq
            .checked_add(1)
            .ok_or(CryptoError::EpochSequenceExhausted)?;
        Ok((seq, ct))
    }

    /// Authenticate and decrypt an inbound frame, rejecting replays only after AEAD authentication succeeds.
    pub fn open_at(
        &mut self,
        epoch: u32,
        seq: u64,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        if epoch != self.epoch {
            return Err(CryptoError::AeadDecryptFailed);
        }
        self.replay_window.check(seq)?;
        let nonce = build_nonce(epoch, seq);
        let pt = open_with_nonce(&self.key, &nonce, aad, ciphertext)?;
        self.replay_window.accept(seq);
        Ok(pt)
    }
}
