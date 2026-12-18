#![cfg(feature = "dev-tls")]

use clap::Parser;
use opentun_core::config::{shared_config, OriginConfig};
use opentun_core::CancellationToken;
use opentun_origin::runtime::client_access::{prepare_client_access_config, run_client_access_ha};
use opentun_origin::{OriginArgs, OriginSupervisor};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncWriteExt;

struct MockEdgeHandle {
    addr: SocketAddr,
    total_regs: Arc<AtomicUsize>,
    active_conns: Arc<AtomicUsize>,
    conn_indices: Arc<Mutex<Vec<u8>>>,
    drop_first_tx: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    task: tokio::task::JoinHandle<()>,
}

impl MockEdgeHandle {
    fn drop_first_connection(&self) {
        if let Some(tx) = self.drop_first_tx.lock().unwrap().take() {
            let _ = tx.send(());
        }
    }
}

fn spawn_mock_edge(stop: CancellationToken) -> MockEdgeHandle {
    opentun_core::tls::install_crypto();
    let srv_tls = opentun_core::tls::dev_server_config();
    let quic_srv =
        quinn::crypto::rustls::QuicServerConfig::try_from(srv_tls.as_ref().clone()).unwrap();
    let srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_srv));
    let ep = quinn::Endpoint::server(srv_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = ep.local_addr().unwrap();

    let total_regs = Arc::new(AtomicUsize::new(0));
    let active_conns = Arc::new(AtomicUsize::new(0));
    let conn_indices = Arc::new(Mutex::new(Vec::new()));
    let (drop_tx, drop_rx) = tokio::sync::oneshot::channel::<()>();
    let drop_rx = Arc::new(tokio::sync::Mutex::new(Some(drop_rx)));

    let total_regs_c = Arc::clone(&total_regs);
    let active_conns_c = Arc::clone(&active_conns);
    let conn_indices_c = Arc::clone(&conn_indices);

    let task = tokio::spawn(async move {
        loop {
            let incoming = tokio::select! {
                _ = stop.cancelled() => break,
                inc = ep.accept() => match inc {
                    Some(i) => i,
                    None => break,
                }
            };
            let total_regs = Arc::clone(&total_regs_c);
            let active_conns = Arc::clone(&active_conns_c);
            let conn_indices = Arc::clone(&conn_indices_c);
            let drop_rx_slot = Arc::clone(&drop_rx);
            let stop_conn = stop.clone();

            tokio::spawn(async move {
                let Ok(conn) = incoming.await else {
                    return;
                };
                let Ok((mut send, mut recv)) = conn.accept_bi().await else {
                    return;
                };
                let mut lb = [0u8; 4];
                if recv.read_exact(&mut lb).await.is_err() {
                    return;
                }
                let len = u32::from_be_bytes(lb) as usize;
                let mut payload = vec![0u8; len];
                if recv.read_exact(&mut payload).await.is_err() {
                    return;
                }
                let Ok(env) = opentun_proto::decode::<opentun_proto::Envelope>(&payload) else {
                    return;
                };
                if env.kind != opentun_proto::MessageKind::RegisterConnection {
                    return;
                }
                let Ok(reg) =
                    opentun_proto::decode::<opentun_proto::RegisterConnection>(&env.payload)
                else {
                    return;
                };

                let ok = opentun_proto::RegisterConnectionResponse {
                    conn_uuid: reg.tunnel_id,
                    location: format!("mock-{addr}"),
                    remotely_managed: false,
                    sync_config: false,
                    capabilities: 0,
                    min_protocol_version: opentun_proto::PROTOCOL_VERSION,
                    assigned_port: None,
                };
                let resp_env = opentun_proto::Envelope::new(
                    opentun_proto::MessageKind::RegisterConnectionResponse,
                    opentun_proto::encode(&ok).unwrap(),
                );
                let bytes = opentun_proto::encode(&resp_env).unwrap();
                if send
                    .write_all(&(bytes.len() as u32).to_be_bytes())
                    .await
                    .is_err()
                    || send.write_all(&bytes).await.is_err()
                    || send.flush().await.is_err()
                {
                    return;
                }
                let _ = send.finish();

                let reg_num = total_regs.fetch_add(1, Ordering::SeqCst);
                active_conns.fetch_add(1, Ordering::SeqCst);
                conn_indices.lock().unwrap().push(reg.conn_index);

                let maybe_drop = if reg_num == 0 {
                    drop_rx_slot.lock().await.take()
                } else {
                    None
                };

                if let Some(rx) = maybe_drop {
                    tokio::select! {
                        _ = rx => {
                            conn.close(0u32.into(), b"simulated edge drop");
                        }
                        _ = conn.closed() => {}
                        _ = stop_conn.cancelled() => {
                            conn.close(0u32.into(), b"test stop");
                        }
                    }
                } else {
                    tokio::select! {
                        _ = conn.closed() => {}
                        _ = stop_conn.cancelled() => {
                            conn.close(0u32.into(), b"test stop");
                        }
                    }
                }

                active_conns.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });

    MockEdgeHandle {
        addr,
        total_regs,
        active_conns,
        conn_indices,
        drop_first_tx: Mutex::new(Some(drop_tx)),
        task,
    }
}

async fn wait_until<F: Fn() -> bool>(timeout: Duration, cond: F) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if cond() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    cond()
}

#[tokio::test]
async fn client_access_multi_edge_concurrent_registration_and_failover() {
    let stop = CancellationToken::new();
    let edge1 = spawn_mock_edge(stop.clone());
    let edge2 = spawn_mock_edge(stop.clone());

    let args = OriginArgs::try_parse_from([
        "opentun-origin",
        "--dev-mode",
        "--edge",
        &edge1.addr.to_string(),
        "--edge",
        &edge2.addr.to_string(),
        "--ha-connections",
        "2",
        "--target",
        "127.0.0.1:9999",
    ])
    .unwrap();

    let setup = prepare_client_access_config(&args).await.unwrap();
    assert_eq!(setup.targets.len(), 2);

    let shutdown = CancellationToken::new();
    let shutdown_c = shutdown.clone();
    let runner = tokio::spawn(async move {
        run_client_access_ha(
            &setup,
            [0xAB; 16],
            None,
            &shutdown_c,
            Duration::from_millis(30),
            Duration::from_millis(100),
        )
        .await
    });

    // Both edges should register concurrently.
    assert!(
        wait_until(Duration::from_secs(5), || {
            edge1.active_conns.load(Ordering::SeqCst) == 1
                && edge2.active_conns.load(Ordering::SeqCst) == 1
        })
        .await,
        "expected concurrent registration with both edges (e1={}, e2={})",
        edge1.active_conns.load(Ordering::SeqCst),
        edge2.active_conns.load(Ordering::SeqCst)
    );
    assert_eq!(edge1.conn_indices.lock().unwrap().as_slice(), &[0]);
    assert_eq!(edge2.conn_indices.lock().unwrap().as_slice(), &[1]);

    // Drop edge 1's connection; edge 2 must stay active while slot 0 reconnects.
    edge1.drop_first_connection();

    assert!(
        wait_until(Duration::from_secs(5), || {
            edge1.total_regs.load(Ordering::SeqCst) >= 2
                && edge1.active_conns.load(Ordering::SeqCst) == 1
        })
        .await,
        "expected slot 0 to reconnect independently to edge 1"
    );
    assert_eq!(
        edge2.active_conns.load(Ordering::SeqCst),
        1,
        "edge 2 connection should remain active during edge 1 failover"
    );
    assert_eq!(
        edge2.total_regs.load(Ordering::SeqCst),
        1,
        "edge 2 should not have disconnected or re-registered"
    );

    shutdown.cancel();
    stop.cancel();
    let res = tokio::time::timeout(Duration::from_secs(5), runner)
        .await
        .expect("client-access HA runner should exit on shutdown")
        .unwrap();
    assert!(res.is_ok());
    let _ = edge1.task.await;
    let _ = edge2.task.await;
}

#[tokio::test]
async fn supervisor_multi_edge_concurrent_registration_and_failover() {
    let stop = CancellationToken::new();
    let edge1 = spawn_mock_edge(stop.clone());
    let edge2 = spawn_mock_edge(stop.clone());

    let cfg = shared_config(OriginConfig {
        edge_urls: vec![edge1.addr.to_string(), edge2.addr.to_string()],
        ha_connections: 2,
        dev_mode: true,
        account_tag: "dev".into(),
        tunnel_secret: "secret".into(),
        tunnel_id: "0102030405060708090a0b0c0d0e0f10".into(),
        ..Default::default()
    });

    let shutdown = CancellationToken::new();
    let sup = OriginSupervisor::new(cfg, String::new(), shutdown.clone());
    let sup_handle = tokio::spawn(async move { sup.run().await });

    // Both edges should register concurrently via OriginSupervisor round-robin.
    assert!(
        wait_until(Duration::from_secs(5), || {
            edge1.active_conns.load(Ordering::SeqCst) == 1
                && edge2.active_conns.load(Ordering::SeqCst) == 1
        })
        .await,
        "expected OriginSupervisor to register concurrently with both edges (e1={}, e2={})",
        edge1.active_conns.load(Ordering::SeqCst),
        edge2.active_conns.load(Ordering::SeqCst)
    );
    assert_eq!(edge1.conn_indices.lock().unwrap().as_slice(), &[0]);
    assert_eq!(edge2.conn_indices.lock().unwrap().as_slice(), &[1]);

    // Drop edge 1's connection; edge 2 must stay active while slot 0 reconnects.
    edge1.drop_first_connection();

    assert!(
        wait_until(Duration::from_secs(6), || {
            edge1.total_regs.load(Ordering::SeqCst) >= 2
                && edge1.active_conns.load(Ordering::SeqCst) == 1
        })
        .await,
        "expected OriginSupervisor slot 0 to reconnect independently to edge 1"
    );
    assert_eq!(
        edge2.active_conns.load(Ordering::SeqCst),
        1,
        "edge 2 connection should remain active during edge 1 failover"
    );
    assert_eq!(
        edge2.total_regs.load(Ordering::SeqCst),
        1,
        "edge 2 should not have disconnected or re-registered"
    );

    shutdown.cancel();
    stop.cancel();
    let res = tokio::time::timeout(Duration::from_secs(5), sup_handle)
        .await
        .expect("OriginSupervisor should exit on shutdown")
        .unwrap();
    assert!(res.is_ok());
    let _ = edge1.task.await;
    let _ = edge2.task.await;
}
