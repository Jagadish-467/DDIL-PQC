use crate::error::TransportError;
use sha2::{Digest, Sha256};
use subtle_or_ct::ct_eq_32;

mod subtle_or_ct {
    pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
        let mut diff = 0u8;
        for i in 0..32 {
            diff |= a[i] ^ b[i];
        }
        diff == 0
    }
}

/// Domain-separated SHA-256 Merkle tree over `n` FEC shards (`n <= 20`).
///
/// - Real leaf (`0..n`): `SHA-256(0x00 || shard_idx: u8 || shard_bytes)`
/// - Empty pad leaf (`n..next_pow2(n)`): `SHA-256(0x02 || pad_idx: u8)`
/// - Internal node: `SHA-256(0x01 || left || right)`
#[derive(Debug, Clone)]
pub struct ShardMerkleTree {
    n: usize,
    depth: u8,
    levels: Vec<Vec<[u8; 32]>>,
}

impl ShardMerkleTree {
    /// Build a Merkle tree over `shards` (`1..=20` shards).
    pub fn build(shards: &[Vec<u8>]) -> Result<Self, TransportError> {
        let n = shards.len();
        if n == 0 || n > 20 {
            return Err(TransportError::MalformedPacket(format!(
                "invalid Merkle shard count {n}"
            )));
        }
        let width = n.next_power_of_two();
        let depth = width.trailing_zeros() as u8;

        let mut leaves = Vec::with_capacity(width);
        for (idx, shard) in shards.iter().enumerate() {
            leaves.push(hash_leaf(idx as u8, shard));
        }
        for idx in n..width {
            leaves.push(hash_empty_leaf(idx as u8));
        }

        let mut levels = Vec::with_capacity(depth as usize + 1);
        levels.push(leaves);
        while levels.last().unwrap().len() > 1 {
            let prev = levels.last().unwrap();
            let mut next = Vec::with_capacity(prev.len() / 2);
            for pair in prev.chunks_exact(2) {
                next.push(hash_internal(&pair[0], &pair[1]));
            }
            levels.push(next);
        }

        Ok(Self { n, depth, levels })
    }

    /// 32-byte Merkle root committed inside `ManifestPacket`.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        self.levels.last().unwrap()[0]
    }

    /// Uniform proof depth for this `n` (`4` for `n=10,13,15`; `5` for `n=20`).
    #[must_use]
    pub fn depth(&self) -> u8 {
        self.depth
    }

    /// Generate sibling proof for `shard_idx`.
    pub fn proof(&self, shard_idx: u8) -> Result<Vec<[u8; 32]>, TransportError> {
        let mut idx = shard_idx as usize;
        if idx >= self.n {
            return Err(TransportError::MerkleAdmissionFailed(shard_idx));
        }
        let mut siblings = Vec::with_capacity(self.depth as usize);
        for level in 0..self.depth as usize {
            let sib_idx = idx ^ 1;
            siblings.push(self.levels[level][sib_idx]);
            idx >>= 1;
        }
        Ok(siblings)
    }
}

/// Compute expected tree depth (`ceil(log2(n))`) for shard count `n`.
#[must_use]
pub fn expected_depth(n: u8) -> u8 {
    (n as usize).next_power_of_two().trailing_zeros() as u8
}

/// Verify shard inclusion proof against an `Ed25519`-verified manifest root.
pub fn verify_shard_proof(
    root: &[u8; 32],
    n: u8,
    shard_idx: u8,
    proof: &[[u8; 32]],
    shard_bytes: &[u8],
) -> Result<(), TransportError> {
    if shard_idx >= n || proof.len() != expected_depth(n) as usize {
        return Err(TransportError::MerkleAdmissionFailed(shard_idx));
    }

    let mut cur = hash_leaf(shard_idx, shard_bytes);
    let mut idx = shard_idx as usize;
    for sibling in proof {
        cur = if idx & 1 == 0 {
            hash_internal(&cur, sibling)
        } else {
            hash_internal(sibling, &cur)
        };
        idx >>= 1;
    }

    if ct_eq_32(&cur, root) {
        Ok(())
    } else {
        Err(TransportError::MerkleAdmissionFailed(shard_idx))
    }
}

fn hash_leaf(shard_idx: u8, shard_bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x00, shard_idx]);
    h.update(shard_bytes);
    h.finalize().into()
}

fn hash_empty_leaf(pad_idx: u8) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x02, pad_idx]);
    h.finalize().into()
}

fn hash_internal(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}
