use clap::Parser;
use ddil_crypto::peers::{LocalNodeSecrets, PeerRegistry, PeerRole};
use std::path::PathBuf;
use uuid::Uuid;

#[derive(Debug, Parser)]
#[command(name = "ddil-keygen", about = "Provision static ML-DSA-65 + Ed25519 keys and peers.toml")]
struct Args {
    /// Output directory for command_center.toml, field_node.toml, and peers.toml
    #[arg(long, default_value = "configs")]
    out_dir: PathBuf,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    std::fs::create_dir_all(&args.out_dir)?;

    let cc_id = *Uuid::new_v4().as_bytes();
    let fn_id = *Uuid::new_v4().as_bytes();

    let cc = LocalNodeSecrets::generate(cc_id, PeerRole::CommandCenter, "command-center-1")?;
    let fn_node = LocalNodeSecrets::generate(fn_id, PeerRole::FieldNode, "field-node-1")?;

    let mut reg = PeerRegistry::default();
    reg.insert(cc.public_identity())?;
    reg.insert(fn_node.public_identity())?;

    let cc_path = args.out_dir.join("command_center.toml");
    let fn_path = args.out_dir.join("field_node.toml");
    let peers_path = args.out_dir.join("peers.toml");

    std::fs::write(&cc_path, cc.to_toml_string()?)?;
    std::fs::write(&fn_path, fn_node.to_toml_string()?)?;
    std::fs::write(&peers_path, reg.to_toml_string()?)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cc_path, std::fs::Permissions::from_mode(0o600))?;
        std::fs::set_permissions(&fn_path, std::fs::Permissions::from_mode(0o600))?;
    }

    println!(
        "Provisioned DDIL-PQC identities in {}:\n  Command Center UUID: {}\n  Field Node UUID:     {}\n  Peers file:          {}",
        args.out_dir.display(),
        Uuid::from_bytes(cc_id),
        Uuid::from_bytes(fn_id),
        peers_path.display()
    );
    Ok(())
}
