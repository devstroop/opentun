#![allow(deprecated, clippy::while_let_loop)]
use clap::Parser;
use opentun_origin::{run_origin_binary, OriginArgs};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = OriginArgs::parse();
    run_origin_binary(args).await
}
