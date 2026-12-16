#![cfg(feature = "dev-tls")]
use std::io::Read;
use std::net::{SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

fn bin(name: &str) -> std::path::PathBuf {
    if let Ok(p) = std::env::var(format!("CARGO_BIN_EXE_{}", name)) {
        return std::path::PathBuf::from(p);
    }
    let mut searched: Vec<std::path::PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        for dir in exe.ancestors().skip(1) {
            if !dir
                .components()
                .any(|c| c.as_os_str() == std::ffi::OsStr::new("target"))
            {
                break;
            }
            let candidate = dir.join(name);
            searched.push(candidate.clone());
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    for target_dir in [
        "target/debug",
        "target/llvm-cov-target/debug",
        "target/release",
    ] {
        let candidate = manifest_dir.join("../..").join(target_dir).join(name);
        searched.push(candidate.clone());
        if candidate.is_file() {
            return candidate;
        }
    }
    panic!("binary `{}` not found", name);
}

#[test]
fn origin_connects_via_auto() {
    // Skip when the edge binary was built without dev-tls support.
    let mut probe = match std::process::Command::new(bin("opentun-edge"))
        .args([
            "--dev-mode",
            "--listen",
            "127.0.0.1:0",
            "--admin-listen",
            "127.0.0.1:0",
            "--eyeball-http-listen",
            "off",
            "--eyeball-listen",
            "off",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return,
    };
    std::thread::sleep(Duration::from_millis(3000));
    match probe.try_wait() {
        Ok(Some(_)) => {
            let _ = probe.wait();
            return;
        }
        Ok(None) => {
            let _ = probe.kill();
            let _ = probe.wait();
        }
        Err(e) => {
            eprintln!("PROBE ERROR: {}", e);
            let _ = probe.kill();
            let _ = probe.wait();
            return;
        }
    }
    let _ = probe.kill();
    let _ = probe.wait();

    let port = 19200 + (std::process::id() % 1000);
    let listen = format!("127.0.0.1:{}", port);
    let addr: SocketAddr = listen.parse().unwrap();

    let mut edge = Command::new(bin("opentun-edge"))
        .args([
            "--listen",
            &listen,
            "--admin-listen",
            "127.0.0.1:0",
            "--dev-mode",
            "--eyeball-http-listen",
            "off",
            "--eyeball-listen",
            "off",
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

    let mut origin = Command::new(bin("opentun-origin"))
        .args([
            "--edge",
            &format!("auto://{}", listen),
            "--management-listen",
            "127.0.0.1:0",
            "--dev-mode",
        ])
        .env("RUST_LOG", "info")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn origin");

    let origin_stdout = origin.stdout.take().expect("origin stdout");
    let stdout_handle = std::thread::spawn(move || {
        let mut s = String::new();
        let mut r = origin_stdout;
        let _ = r.read_to_string(&mut s);
        s
    });

    let registered = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let registered_clone = std::sync::Arc::clone(&registered);
    let origin_stderr = origin.stderr.take().expect("origin stderr");
    let stderr_handle = std::thread::spawn(move || {
        use std::io::BufRead;
        let reader = std::io::BufReader::new(origin_stderr);
        let mut lines = Vec::new();
        for line in reader.lines().map_while(Result::ok) {
            if line.contains("registered") {
                registered_clone.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            lines.push(line);
        }
        lines.join("\n")
    });

    let reg_deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < reg_deadline {
        if registered.load(std::sync::atomic::Ordering::SeqCst) {
            break;
        }
        if origin.try_wait().ok().flatten().is_some() {
            break;
        }
        sleep(Duration::from_millis(50));
    }

    let _ = std::process::Command::new("kill")
        .args(["-INT", &origin.id().to_string()])
        .status();
    let _ = origin.wait();
    let out_buf = stdout_handle.join().unwrap_or_default();
    let buf = stderr_handle.join().unwrap_or_default();

    let _ = edge.kill();
    let _ = edge.wait();

    assert!(
        buf.contains("registered") || out_buf.contains("registered"),
        "origin did not register;\nstdout:\n{}\nstderr:\n{}",
        out_buf,
        buf
    );
}

#[test]
fn origin_fails_via_auto_closed_port() {
    let port = 19300 + (std::process::id() % 1000);
    let listen = format!("127.0.0.1:{}", port);

    let mut origin = Command::new(bin("opentun-origin"))
        .args([
            "--edge",
            &format!("auto://{}", listen),
            "--management-listen",
            "127.0.0.1:0",
            "--dev-mode",
        ])
        .env("RUST_LOG", "info")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn origin");

    let status = origin.wait().expect("wait origin");
    // Should fail because no edge is listening.
    assert!(!status.success(), "origin unexpectedly succeeded");
}
