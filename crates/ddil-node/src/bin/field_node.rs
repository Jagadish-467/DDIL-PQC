use clap::Parser;
use ddil_crypto::peers::{LocalNodeSecrets, PeerRegistry};
use ddil_node::config::{CliAdmissionMode, CliFecMode};
use ddil_node::session::{FieldNodeRunConfig, run_field_node};
use ddil_node::storage::CommandStore;
use ddil_transport::adaptive::AdaptiveFecController;
use std::net::SocketAddr;
use std::path::PathBuf;
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tracing::info;

#[derive(Debug, Parser)]
#[command(name = "field-node", about = "DDIL-PQC Field Node UDP responder")]
struct Args {
    #[arg(long, default_value = "0.0.0.0:9000")]
    bind: SocketAddr,

    #[arg(long)]
    secrets: PathBuf,

    #[arg(long)]
    peers: PathBuf,

    #[arg(long, default_value = "./field_node.db")]
    db: PathBuf,

    #[arg(long, value_enum, default_value_t = CliFecMode::Adaptive)]
    fec_mode: CliFecMode,

    #[arg(long, value_enum, default_value_t = CliAdmissionMode::Merkle)]
    admission_mode: CliAdmissionMode,

    #[arg(long, default_value_t = 0.25)]
    ewma_alpha: f64,

    #[arg(long, default_value_t = 0.0)]
    initial_loss: f64,

    #[arg(long, default_value_t = 1)]
    interleaving_depth: usize,

    #[arg(long, default_value_t = 300)]
    max_clock_skew_secs: u64,

    #[arg(long, default_value_t = 1_000_000)]
    epoch_seq_cap: u64,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let args = Args::parse();
    let local = LocalNodeSecrets::from_file(&args.secrets)?;
    let peers = PeerRegistry::from_file(&args.peers)?;
    let store = CommandStore::open(&args.db)?;
    let socket = UdpSocket::bind(args.bind).await?;
    let local_addr = socket.local_addr()?;
    info!("field-node listening on {local_addr}");

    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        let _ = tx.send(true);
    });

    let cfg = FieldNodeRunConfig {
        policy: args.admission_mode.into(),
        fec_controller: AdaptiveFecController::new(
            args.fec_mode.into(),
            args.ewma_alpha,
            args.initial_loss,
            args.interleaving_depth,
        ),
        max_clock_skew_secs: if args.max_clock_skew_secs == 0 {
            None
        } else {
            Some(args.max_clock_skew_secs)
        },
        epoch_seq_cap: args.epoch_seq_cap,
    };

    run_field_node(socket, local, peers, store, cfg, rx).await?;
    Ok(())
}
