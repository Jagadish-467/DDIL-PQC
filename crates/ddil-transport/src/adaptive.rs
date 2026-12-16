use crate::wire::validate_kn;

/// Configured FEC strategy (production uses `Adaptive`; others are for E1/E3 ablation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FecMode {
    /// Tiered EWMA adaptive controller (Section 4.5).
    Adaptive,
    /// No parity shards (`RS(10, 10)`, 1 manifest copy) — E1/E3 baseline.
    NoFec,
    /// Fixed `RS(13, 10)` (30% overhead, 2 manifest copies) — E1 baseline.
    FixedRs13,
    /// Fixed `RS(15, 10)` (50% overhead, 3 manifest copies) — E1 baseline.
    FixedRs15,
    /// Fixed `RS(20, 10)` (100% overhead, 4 manifest copies).
    FixedRs20,
}

/// Output of the FEC controller for a single flight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FecSelection {
    pub k: u8,
    pub n: u8,
    pub manifest_copies: usize,
}

/// 4-tier EWMA adaptive FEC controller (never modifies crypto primitives).
#[derive(Debug, Clone)]
pub struct AdaptiveFecController {
    mode: FecMode,
    alpha: f64,
    ewma_loss: f64,
    interleaving_depth: usize,
}

impl AdaptiveFecController {
    /// Construct a new controller. `alpha` is clamped to `(0.0, 1.0]`; `interleaving_depth >= 1`.
    pub fn new(mode: FecMode, alpha: f64, initial_loss: f64, interleaving_depth: usize) -> Self {
        Self {
            mode,
            alpha: alpha.clamp(0.01, 1.0),
            ewma_loss: initial_loss.clamp(0.0, 1.0),
            interleaving_depth: interleaving_depth.max(1),
        }
    }

    #[must_use]
    pub fn mode(&self) -> FecMode {
        self.mode
    }

    #[must_use]
    pub fn ewma_loss(&self) -> f64 {
        self.ewma_loss
    }

    #[must_use]
    pub fn interleaving_depth(&self) -> usize {
        self.interleaving_depth
    }

    /// Update EWMA loss estimate with an observed loss ratio in `[0.0, 1.0]`.
    pub fn record_loss_sample(&mut self, observed_loss: f64) {
        let clamped = observed_loss.clamp(0.0, 1.0);
        self.ewma_loss = self.alpha * clamped + (1.0 - self.alpha) * self.ewma_loss;
    }

    /// Record loss ratio computed from `(sent_packets, received_packets)`.
    pub fn record_packet_counts(&mut self, sent: usize, received: usize) {
        if sent == 0 {
            return;
        }
        let loss = 1.0 - (received.min(sent) as f64 / sent as f64);
        self.record_loss_sample(loss);
    }

    /// Select `(n, k=10)` and manifest replication count per Section 4.5 thresholds.
    #[must_use]
    pub fn select(&self) -> FecSelection {
        match self.mode {
            FecMode::NoFec => FecSelection {
                k: 10,
                n: 10,
                manifest_copies: 1,
            },
            FecMode::FixedRs13 => FecSelection {
                k: 10,
                n: 13,
                manifest_copies: 2,
            },
            FecMode::FixedRs15 => FecSelection {
                k: 10,
                n: 15,
                manifest_copies: 3,
            },
            FecMode::FixedRs20 => FecSelection {
                k: 10,
                n: 20,
                manifest_copies: 4,
            },
            FecMode::Adaptive => {
                if self.ewma_loss < 0.02 {
                    FecSelection {
                        k: 10,
                        n: 10,
                        manifest_copies: 1,
                    }
                } else if self.ewma_loss < 0.10 {
                    FecSelection {
                        k: 10,
                        n: 13,
                        manifest_copies: 2,
                    }
                } else if self.ewma_loss < 0.22 {
                    FecSelection {
                        k: 10,
                        n: 15,
                        manifest_copies: 3,
                    }
                } else {
                    FecSelection {
                        k: 10,
                        n: 20,
                        manifest_copies: 4,
                    }
                }
            }
        }
    }

    /// Order manifest copies and shards with stride `interleaving_depth` and even manifest spacing.
    #[must_use]
    pub fn schedule_flight(
        &self,
        manifest_bytes: Vec<u8>,
        shards: Vec<Vec<u8>>,
        manifest_copies: usize,
    ) -> Vec<Vec<u8>> {
        let n = shards.len();
        let copies = manifest_copies.clamp(1, 4);
        let stride = self.interleaving_depth.min(n.max(1));

        // Build strided shard order: [0, stride, 2*stride, ..., 1, 1+stride, ...]
        let mut ordered_shards = Vec::with_capacity(n);
        for offset in 0..stride {
            let mut idx = offset;
            while idx < n {
                ordered_shards.push(shards[idx].clone());
                idx += stride;
            }
        }

        // Insert manifest_copies evenly across the transmission stream (first copy always at index 0)
        let mut out = Vec::with_capacity(n + copies);
        let interval = (n / copies).max(1);
        let mut inserted = 0usize;
        for (pos, shard) in ordered_shards.into_iter().enumerate() {
            if inserted < copies && pos % interval == 0 {
                out.push(manifest_bytes.clone());
                inserted += 1;
            }
            out.push(shard);
        }
        while inserted < copies {
            out.push(manifest_bytes.clone());
            inserted += 1;
        }
        let _ = validate_kn(10, n as u8);
        out
    }
}
