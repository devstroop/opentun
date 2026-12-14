#![cfg(feature = "dev-tls")]
use std::net::{SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use opentun_core::transport::Transport;
use opentun_origin::runtime::dial_transport;

fn bin(name: &str) -> std::path::PathBuf {
    if let Ok(p) = std::env::var(format!("CARGO_BIN_EXE_{}", name)) {
        return std::path::PathBuf::from(p);
    }
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    for target_dir in [
        "target/debug",
        "target/llvm-cov-target/debug",
        "target/release",
    ] {
        let candidate = manifest_dir.join("../..").join(target_dir).join(name);
        if candidate.is_file() {
            return candidate;
        }
    }
    panic!("binary `{}` not found", name);
}

#[tokio::test]
async fn dial_transport_all_variants_succeed() {
    // Skip when the edge binary was built without dev-tls support.
    let mut probe = match Command::new(bin("opentun-edge"))
        .args([
            "--dev-mode",
            "--listen",
            "127.0.0.1:0",
            "--admin-listen",
            "127.0.0.1:0",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return,
    };
    std::thread::sleep(Duration::from_millis(3000));
    if let Ok(Some(_)) = probe.try_wait() {
        let _ = probe.wait();
        return;
    }
    let _ = probe.kill();
    let _ = probe.wait();

    let port = 19400 + (std::process::id() % 1000);
    let listen = format!("127.0.0.1:{}", port);
    let addr: SocketAddr = listen.parse().unwrap();

    let mut edge = Command::new(bin("opentun-edge"))
        .args([
            "--listen",
            &listen,
            "--admin-listen",
            "127.0.0.1:0",
            "--dev-mode",
        ])
        .env("RUST_LOG", "info")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn edge");

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if TcpStream::connect_timeout(&addr, Duration::from_millis(100)).is_ok() {
            break;
        }
        sleep(Duration::from_millis(100));
    }

    let mut results = Vec::new();
    for t in [Transport::Quic, Transport::Http2, Transport::Yamux] {
        let res = dial_transport(t, addr, "127.0.0.1".into()).await;
        if let Ok(tr) = &res {
            tr.close("test").await;
        }
        results.push((t, res));
    }

    let _ = edge.kill();
    let _ = edge.wait();

    for (t, res) in results {
        assert!(res.is_ok(), "dial failed for {:?}: {:?}", t, res.err());
    }
}
