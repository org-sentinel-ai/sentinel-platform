use clap::Parser;
use sentinel_agent::{AgentConfig, EnforcementMode, SentinelAgent};
use tracing::{info, Level};
use tracing_subscriber::FmtSubscriber;

#[derive(Parser, Debug)]
#[command(name = "sentinel-agent")]
#[command(about = "Sentinel node-local eBPF agent")]
struct Args {
    #[arg(long, env = "NODE_NAME", default_value = "unknown")]
    node_name: String,

    #[arg(long, env = "CLUSTER_NAME", default_value = "unknown")]
    cluster_name: String,

    #[arg(
        long,
        env = "CONTROL_PLANE_ENDPOINT",
        default_value = "http://localhost:50051"
    )]
    control_plane_endpoint: String,

    #[arg(long, env = "SENTINEL_LOG_LEVEL", default_value = "info")]
    log_level: String,

    /// `shadow` (default) — observe + audit only. `enforce` — return
    /// `-EPERM` (or SIGKILL on older kernels) on policy hits.
    #[arg(long, env = "SENTINEL_ENFORCEMENT_MODE", default_value = "shadow")]
    enforcement_mode: String,

    /// Master kill-switch for any blocking primitive.  Independent of
    /// `enforcement_mode` so operators can fail-safe by setting
    /// `--enable-blocking=false` and leaving the policy intact.
    #[arg(long, env = "SENTINEL_ENABLE_BLOCKING", default_value_t = false)]
    enable_blocking: bool,

    /// Enable XDP ingress filtering (requires CAP_NET_ADMIN + privileged
    /// NIC access).  Default is off because XDP needs a physical or
    /// SR-IOV interface; veth pairs in containerised nodes often fail.
    #[arg(long, env = "SENTINEL_ENABLE_XDP", default_value_t = false)]
    enable_xdp: bool,

    /// Network interface to attach the XDP program to.
    #[arg(long, env = "SENTINEL_XDP_INTERFACE", default_value = "eth0")]
    xdp_interface: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    let subscriber = FmtSubscriber::builder()
        .with_max_level(args.log_level.parse::<Level>().unwrap_or(Level::INFO))
        .finish();
    tracing::subscriber::set_global_default(subscriber)?;

    info!("Sentinel Agent v0.1.0 starting...");

    let mode = match args.enforcement_mode.to_ascii_lowercase().as_str() {
        "enforce" | "enforcing" | "block" | "blocking" => EnforcementMode::Enforce,
        _ => EnforcementMode::Shadow,
    };

    let config = AgentConfig {
        node_name: args.node_name,
        cluster_name: args.cluster_name,
        control_plane_endpoint: args.control_plane_endpoint,
        enable_blocking: args.enable_blocking,
        enforcement_mode: mode,
        enable_xdp: args.enable_xdp,
        xdp_interface: args.xdp_interface,
        ..Default::default()
    };

    let mut agent = SentinelAgent::new(config).await?;
    agent.run().await?;

    info!("Sentinel Agent stopped gracefully");
    Ok(())
}
