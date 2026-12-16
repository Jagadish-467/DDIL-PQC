use clap::Parser;
use ddil_crypto::peers::{LocalNodeSecrets, PeerRegistry};
use ddil_node::config::{CliAdmissionMode, CliFecMode, CliRecoveryMode};
use ddil_node::metrics::append_metric_csv;
use ddil_node::session::{CommandCenterTrialConfig, run_command_center_trial};
use ddil_node::storage::CommandStore;
use ddil_transport::adaptive::AdaptiveFecController;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use uuid::Uuid;

#[derive(Debug, Parser)]
#[command(name = "command-center", about = "DDIL-PQC Command Center initiator and benchmark driver")]
struct Args {
    #[arg(long)]
    remote: SocketAddr,

    #[arg(long)]
    secrets: PathBuf,

    #[arg(long)]
    peers: PathBuf,

    #[arg(long)]
    peer_id: String,

    #[arg(long, default_value = "./command_center.db")]
    db: PathBuf,

    #[arg(long, value_enum, default_value_t = CliFecMode::Adaptive)]
    fec_mode: CliFecMode,

    #[arg(long, value_enum, default_value_t = CliAdmissionMode::Merkle)]
    admission_mode: CliAdmissionMode,

    #[arg(long, value_enum, default_value_t = CliRecoveryMode::Fec)]
    recovery_mode: CliRecoveryMode,

    #[arg(long, default_value_t = 0.25)]
    ewma_alpha: f64,

    #[arg(long, default_value_t = 0.0)]
    initial_loss: f64,

    #[arg(long, default_value_t = 1)]
    interleaving_depth: usize,

    #[arg(long, default_value_t = 5)]
    num_commands: usize,

    #[arg(long, default_value_t = false)]
    use_cose_auth: bool,

    #[arg(long, default_value_t = 5)]
    max_command_retries: u32,

    #[arg(long, default_value_t = 1_000_000)]
    epoch_seq_cap: u64,

    #[arg(long, default_value = "manual")]
    experiment: String,

    #[arg(long, default_value = "default")]
    condition: String,

    #[arg(long, default_value_t = 1)]
    seed: u64,

    #[arg(long, default_value_t = 0)]
    trial_idx: u32,

    #[arg(long)]
    csv_out: Option<PathBuf>,

    /// Optional blackout recovery mode: retry connecting until link returns and record recovery time.
    #[arg(long, default_value_t = 0)]
    blackout_max_wait_ms: u64,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let args = Args::parse();
    let local = LocalNodeSecrets::from_file(&args.secrets)?;
    let peers = PeerRegistry::from_file(&args.peers)?;
    let peer_uuid = *Uuid::parse_str(&args.peer_id)?.as_bytes();
    let peer = peers.get(&peer_uuid)?.clone();
    let mut store = CommandStore::open(&args.db)?;

    let controller = AdaptiveFecController::new(
        args.fec_mode.into(),
        args.ewma_alpha,
        args.initial_loss,
        args.interleaving_depth,
    );

    let cfg = CommandCenterTrialConfig {
        experiment: args.experiment,
        condition: args.condition,
        fec_mode_label: args.fec_mode.as_str().into(),
        admission_mode_label: args.admission_mode.as_str().into(),
        recovery_mode_label: args.recovery_mode.as_str().into(),
        seed: args.seed,
        trial_idx: args.trial_idx,
        policy: args.admission_mode.into(),
        controller,
        num_commands: args.num_commands,
        use_cose_auth: args.use_cose_auth,
        max_command_retries: args.max_command_retries,
        epoch_seq_cap: args.epoch_seq_cap,
    };

    let mut row = if args.blackout_max_wait_ms > 0 {
        let t0 = Instant::now();
        let deadline = t0 + Duration::from_millis(args.blackout_max_wait_ms);
        loop {
            let attempt =
                run_command_center_trial(args.remote, &local, &peer, &mut store, &cfg).await?;
            if attempt.handshake_completed || Instant::now() >= deadline {
                let mut final_row = attempt;
                final_row.blackout_recovery_ms = t0.elapsed().as_secs_f64() * 1000.0;
                break final_row;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    } else {
        run_command_center_trial(args.remote, &local, &peer, &mut store, &cfg).await?
    };

    if let Some(csv_path) = &args.csv_out {
        append_metric_csv(csv_path, &row)?;
    }

    println!(
        "trial={} cond={} ok={} hs_ms={:.2} p95_cmd_ms={:.2} bytes={} fec=({},{}) merkle_rej={} blackout_ms={:.2}",
        row.trial_idx,
        row.condition,
        row.handshake_completed,
        row.handshake_latency_ms,
        row.p95_command_latency_ms,
        row.total_wire_bytes,
        row.fec_k,
        row.fec_n,
        row.shards_rejected_merkle,
        row.blackout_recovery_ms
    );
    let _ = &mut row;
    Ok(())
}
