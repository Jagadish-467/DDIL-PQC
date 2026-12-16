use crate::error::TransportError;
use crate::wire::validate_kn;
use reed_solomon_erasure::galois_8::ReedSolomon;

/// Fixed systematic data shard count in v1.0 (`k = 10`).
pub const FEC_K: usize = 10;

/// Reed-Solomon `RS(n, 10)` encoder/decoder over `GF(2^8)`.
#[derive(Debug, Clone, Copy)]
pub struct RsCodec {
    k: usize,
    n: usize,
}

impl RsCodec {
    /// Construct an `RS(n, 10)` codec for `n in {10, 13, 15, 20}`.
    pub fn new(n: u8) -> Result<Self, TransportError> {
        validate_kn(FEC_K as u8, n)?;
        Ok(Self {
            k: FEC_K,
            n: n as usize,
        })
    }

    #[must_use]
    pub fn k(&self) -> usize {
        self.k
    }

    #[must_use]
    pub fn n(&self) -> usize {
        self.n
    }

    /// Encode `payload` into `n` fixed-length shards (`shard_len = ceil(len / k)`).
    /// Trailing bytes in shard `k - 1` are zero-padded.
    pub fn encode(&self, payload: &[u8]) -> Result<(usize, Vec<Vec<u8>>), TransportError> {
        if payload.is_empty() {
            return Err(TransportError::FecError("cannot encode empty payload".into()));
        }
        let shard_len = payload.len().div_ceil(self.k);
        if shard_len > u16::MAX as usize {
            return Err(TransportError::FecError(format!(
                "shard_len {shard_len} exceeds u16::MAX"
            )));
        }

        let mut shards = Vec::with_capacity(self.n);
        for idx in 0..self.k {
            let start = idx * shard_len;
            let mut shard = vec![0u8; shard_len];
            if start < payload.len() {
                let end = (start + shard_len).min(payload.len());
                shard[..end - start].copy_from_slice(&payload[start..end]);
            }
            shards.push(shard);
        }

        if self.n == self.k {
            return Ok((shard_len, shards));
        }

        let parity_count = self.n - self.k;
        for _ in 0..parity_count {
            shards.push(vec![0u8; shard_len]);
        }

        let rs = ReedSolomon::new(self.k, parity_count)
            .map_err(|e| TransportError::FecError(e.to_string()))?;
        rs.encode(&mut shards)
            .map_err(|e| TransportError::FecError(e.to_string()))?;
        Ok((shard_len, shards))
    }

    /// Reconstruct original logical payload (`expected_len` bytes) from `n` optional shard slots.
    pub fn decode(
        &self,
        shards: &mut [Option<Vec<u8>>],
        shard_len: usize,
        expected_len: usize,
        verify_zero_pad: bool,
    ) -> Result<Vec<u8>, TransportError> {
        if shards.len() != self.n {
            return Err(TransportError::FecError(format!(
                "expected {} shard slots, got {}",
                self.n,
                shards.len()
            )));
        }
        if expected_len > self.k * shard_len {
            return Err(TransportError::FecError(
                "expected_len exceeds k * shard_len".into(),
            ));
        }

        let present = shards.iter().filter(|s| s.is_some()).count();
        if present < self.k {
            return Err(TransportError::InsufficientShards {
                have: present,
                need: self.k,
            });
        }

        for slot in shards.iter().flatten() {
            if slot.len() != shard_len {
                return Err(TransportError::FecError(format!(
                    "mismatched shard length: expected {shard_len}, got {}",
                    slot.len()
                )));
            }
        }

        if self.n > self.k {
            let rs = ReedSolomon::new(self.k, self.n - self.k)
                .map_err(|e| TransportError::FecError(e.to_string()))?;
            rs.reconstruct_data(shards)
                .map_err(|e| TransportError::FecError(e.to_string()))?;
        }

        let mut assembled = Vec::with_capacity(self.k * shard_len);
        for slot in shards.iter().take(self.k) {
            let bytes = slot
                .as_ref()
                .ok_or(TransportError::InsufficientShards {
                    have: present,
                    need: self.k,
                })?;
            assembled.extend_from_slice(bytes);
        }

        if verify_zero_pad && assembled[expected_len..].iter().any(|&b| b != 0) {
            return Err(TransportError::FecError(
                "non-zero RS padding after decode (possible decoder corruption)".into(),
            ));
        }
        assembled.truncate(expected_len);
        Ok(assembled)
    }
}
