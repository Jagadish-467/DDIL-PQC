use crate::error::NodeError;
use serde::Serialize;
use std::fs::OpenOptions;
use std::path::Path;

/// Exact CSV schema emitted per experimental run (Section 5).
#[derive(Debug, Clone, Serialize)]
pub struct RunMetricRow {
    pub experiment: String,
    pub condition: String,
    pub fec_mode: String,
    pub admission_mode: String,
    pub recovery_mode: String,
    pub seed: u64,
    pub trial_idx: u32,
    pub handshake_completed: bool,
    pub handshake_latency_ms: f64,
    pub p50_command_latency_ms: f64,
    pub p95_command_latency_ms: f64,
    pub total_wire_bytes: u64,
    pub fec_k: u8,
    pub fec_n: u8,
    pub fec_recovery_used: bool,
    pub fec_decode_attempts: u64,
    pub fec_decode_failures: u64,
    pub post_decode_auth_failures: u64,
    pub shards_admitted: u64,
    pub shards_rejected_merkle: u64,
    pub invalid_shard_rejection_rate: f64,
    pub cpu_time_ms: f64,
    pub peak_rss_kb: u64,
    pub blackout_recovery_ms: f64,
}

/// Process CPU & RSS snapshot using POSIX `getrusage(RUSAGE_SELF)`.
#[derive(Debug, Clone, Copy)]
pub struct ResourceSnapshot {
    pub cpu_us: u64,
    pub max_rss_kb: u64,
}

impl ResourceSnapshot {
    #[must_use]
    pub fn capture() -> Self {
        let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
        if rc != 0 {
            return Self {
                cpu_us: 0,
                max_rss_kb: 0,
            };
        }
        let user_us = (usage.ru_utime.tv_sec as u64)
            .saturating_mul(1_000_000)
            .saturating_add(usage.ru_utime.tv_usec as u64);
        let sys_us = (usage.ru_stime.tv_sec as u64)
            .saturating_mul(1_000_000)
            .saturating_add(usage.ru_stime.tv_usec as u64);
        // On macOS ru_maxrss is in bytes; on Linux it is in kilobytes.
        #[cfg(target_os = "macos")]
        let max_rss_kb = (usage.ru_maxrss as u64) / 1024;
        #[cfg(not(target_os = "macos"))]
        let max_rss_kb = usage.ru_maxrss as u64;
        Self {
            cpu_us: user_us.saturating_add(sys_us),
            max_rss_kb,
        }
    }

    #[must_use]
    pub fn cpu_ms_since(self, earlier: Self) -> f64 {
        self.cpu_us.saturating_sub(earlier.cpu_us) as f64 / 1000.0
    }
}

/// Append a metric row to CSV (writing header if file does not yet exist or is empty).
pub fn append_metric_csv(path: &Path, row: &RunMetricRow) -> Result<(), NodeError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let needs_header = match std::fs::metadata(path) {
        Ok(m) => m.len() == 0,
        Err(_) => true,
    };
    let file = OpenOptions::new().create(true).append(true).open(path)?;
    let mut wtr = csv::WriterBuilder::new()
        .has_headers(needs_header)
        .from_writer(file);
    wtr.serialize(row)
        .map_err(|e| NodeError::Config(format!("csv write failed: {e}")))?;
    wtr.flush()?;
    Ok(())
}

/// Compute percentile (`p in 0.0..=1.0`) from unsorted millisecond samples.
#[must_use]
pub fn percentile_ms(samples: &[f64], p: f64) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let idx = ((sorted.len() - 1) as f64 * p.clamp(0.0, 1.0)).round() as usize;
    sorted[idx]
}
