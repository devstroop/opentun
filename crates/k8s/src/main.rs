#![allow(deprecated, clippy::while_let_loop)]
use clap::Parser;
use opentun_control::k8s::{K8sConfig, K8sController, K8S_HEARTBEAT_PATH};
use opentun_control::ControlState;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tracing_subscriber::EnvFilter;

const HEARTBEAT_PATH: &str = K8S_HEARTBEAT_PATH;
const HEARTBEAT_MAX_AGE_SECS: u64 = 600;

#[derive(Parser, Debug)]
struct Args {
    /// Run a health check against the heartbeat file and exit 0 (healthy) or 1 (unhealthy).
    #[arg(long)]
    health_check: bool,
    #[arg(long)]
    kubeconfig: Option<PathBuf>,
    #[arg(long)]
    namespace: Option<String>,
    #[arg(long, default_value = "30")]
    poll_seconds: u64,
    #[arg(long)]
    ingress_class: Option<String>,
    #[arg(long, default_value = "opentun.io/tunnel-id")]
    annotation: String,
    // Edge admin push configuration
    #[arg(long, aliases = ["edge-url", "admin-url", "edge-admin-endpoint"])]
    edge_admin_url: Option<String>,
    #[arg(long, aliases = ["edge-token", "admin-token", "edge-admin-password"])]
    edge_admin_token: Option<String>,
}

fn run_health_check() -> i32 {
    match std::fs::read_to_string(HEARTBEAT_PATH) {
        Ok(contents) => {
            if let Ok(ts) = contents.trim().parse::<u64>() {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                let max_age = std::env::var("OPENTUN_HEARTBEAT_MAX_AGE_SECS")
                    .ok()
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(HEARTBEAT_MAX_AGE_SECS);
                if ts <= now && now - ts <= max_age {
                    return 0;
                }
            }
            1
        }
        Err(_) => 1,
    }
}

fn main() {
    let args = Args::parse();
    if args.health_check {
        std::process::exit(run_health_check());
    }
    if let Err(e) = run_async(args) {
        eprintln!("Error: {e}");
        std::process::exit(1);
    }
}

#[tokio::main]
async fn run_async(args: Args) -> anyhow::Result<()> {
    // Remove any stale heartbeat from a previous process so readiness
    // cannot pass before this instance reconciles.
    let _ = std::fs::remove_file(HEARTBEAT_PATH);
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();
    opentun_core::tls::install_crypto();
    let config = K8sConfig {
        kubeconfig: args.kubeconfig,
        namespace: args.namespace,
        poll_interval: Duration::from_secs(args.poll_seconds),
        annotation: args.annotation,
        ingress_class: args.ingress_class,
        edge_admin_url: args.edge_admin_url,
        edge_admin_token: args.edge_admin_token,
        ..Default::default()
    };
    let state = Arc::new(ControlState::new());
    let controller = K8sController::new(config, state);
    tracing::info!("starting opentun k8s ingress controller");
    controller.run().await
}
