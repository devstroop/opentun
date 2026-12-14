#![allow(deprecated, clippy::while_let_loop)]
use clap::Parser;
use opentun_edge::{run_edge_binary, EdgeArgs};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = EdgeArgs::parse();
    run_edge_binary(args).await
}
