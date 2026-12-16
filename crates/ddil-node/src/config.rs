use clap::ValueEnum;
use ddil_transport::adaptive::FecMode;
use ddil_transport::admission::AdmissionPolicy;

/// CLI-selectable FEC policy for E1/E3 ablation experiments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliFecMode {
    Adaptive,
    None,
    Fixed13,
    Fixed15,
    Fixed20,
}

impl From<CliFecMode> for FecMode {
    fn from(v: CliFecMode) -> Self {
        match v {
            CliFecMode::Adaptive => FecMode::Adaptive,
            CliFecMode::None => FecMode::NoFec,
            CliFecMode::Fixed13 => FecMode::FixedRs13,
            CliFecMode::Fixed15 => FecMode::FixedRs15,
            CliFecMode::Fixed20 => FecMode::FixedRs20,
        }
    }
}

impl CliFecMode {
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Adaptive => "adaptive",
            Self::None => "no_fec",
            Self::Fixed13 => "fixed_rs_13_10",
            Self::Fixed15 => "fixed_rs_15_10",
            Self::Fixed20 => "fixed_rs_20_10",
        }
    }
}

/// CLI-selectable shard admission policy for E2 ablation experiments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliAdmissionMode {
    Merkle,
    PostDecode,
}

impl From<CliAdmissionMode> for AdmissionPolicy {
    fn from(v: CliAdmissionMode) -> Self {
        match v {
            CliAdmissionMode::Merkle => AdmissionPolicy::Ed25519Merkle,
            CliAdmissionMode::PostDecode => AdmissionPolicy::PostDecodeAuth,
        }
    }
}

impl CliAdmissionMode {
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Merkle => "ed25519_merkle",
            Self::PostDecode => "post_decode_auth",
        }
    }
}

/// CLI-selectable recovery mode for E3 ablation experiments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliRecoveryMode {
    Fec,
    Retransmit,
}

impl CliRecoveryMode {
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Fec => "fec_assisted",
            Self::Retransmit => "retransmit_only",
        }
    }
}
