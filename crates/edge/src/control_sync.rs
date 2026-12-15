//! Thin-edge outbound control-sync client.
//!
//! Dials `opentun-control` over mTLS, receives signed `EdgeSnapshot`s, verifies
//! and applies them into the local `EdgeState`, and retries with backoff on
//! failure. Applying a snapshot never blocks the data plane: errors are logged
//! and the last good snapshot remains in place (independent operation).

use std::net::ToSocketAddrs;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use crate::registry::EdgeState;
use opentun_core::tls;
use opentun_proto::EdgeSnapshot;

#[derive(Clone)]
pub struct ControlSyncClient {
    pub endpoint: String,
    pub state: Arc<EdgeState>,
    pub tls: Option<Arc<rustls::ClientConfig>>,
    pub signing_key: Vec<u8>,
    /// Explicit opt-in for unauthenticated/unsigned snapshot ingestion. Even
    /// when true this path is only intended for development; production builds
    /// refuse unsigned mode unless this is set or a dev-mode env var is present.
    pub allow_unsigned: bool,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    pub shutdown: Option<CancellationToken>,
}

impl ControlSyncClient {
    pub fn new(endpoint: impl Into<String>, state: Arc<EdgeState>) -> Self {
        Self {
            endpoint: endpoint.into(),
            state,
            tls: None,
            signing_key: Vec::new(),
            allow_unsigned: false,
            initial_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(60),
            shutdown: None,
        }
    }

    pub fn with_tls(mut self, cfg: Arc<rustls::ClientConfig>) -> Self {
        self.tls = Some(cfg);
        self
    }

    pub fn with_mtls_pem(mut self, ca: &str, cert: &str, key: &str) -> Result<Self, anyhow::Error> {
        let cfg = tls::control_sync_client_config(ca, cert, key)?;
        self.tls = Some(cfg);
        Ok(self)
    }

    pub fn with_signing_key(mut self, key: Vec<u8>) -> Self {
        self.signing_key = key;
        self
    }

    pub fn with_unsigned(mut self, allow: bool) -> Self {
        self.allow_unsigned = allow;
        self
    }

    pub fn with_dev_mode(mut self, allow: bool) -> Self {
        self.allow_unsigned = allow;
        self
    }

    pub fn with_shutdown(mut self, token: CancellationToken) -> Self {
        self.shutdown = Some(token);
        self
    }

    fn unsigned_allowed(&self) -> bool {
        self.allow_unsigned
            || cfg!(debug_assertions)
            || std::env::var("OPENTUN_DEV_MODE").ok().as_deref() == Some("1")
            || std::env::var("OPENTUN_ALLOW_UNSIGNED_SNAPSHOTS")
                .ok()
                .as_deref()
                == Some("1")
    }

    /// Run the client forever, applying snapshots as they arrive. Never returns
    /// under normal operation; errors are retried with backoff.
    pub async fn run(self) {
        let shutdown = self.shutdown.clone();
        let mut backoff = self.initial_backoff;
        loop {
            let res = tokio::select! {
                _ = async {
                    if let Some(t) = &shutdown {
                        t.cancelled().await
                    } else {
                        std::future::pending::<()>().await
                    }
                } => {
                    info!("control-sync shutting down");
                    return;
                }
                r = self.run_once() => r,
            };
            match res {
                Ok(()) => {
                    backoff = self.initial_backoff;
                }
                Err(e) => {
                    warn!(%e, "control-sync session ended; retrying");
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(self.max_backoff);
                }
            }
        }
    }

    /// Establish one session and process snapshots until the connection closes.
    pub async fn run_once(&self) -> anyhow::Result<()> {
        if self.signing_key.is_empty() && !self.unsigned_allowed() {
            error!(
                "control-sync signing key is empty; refusing unsigned snapshot ingestion outside dev mode"
            );
            return Err(anyhow::anyhow!(
                "unsigned control-sync mode requires an explicit dev flag"
            ));
        }
        let addr = self
            .endpoint
            .to_socket_addrs()
            .map_err(|e| anyhow::anyhow!("resolve endpoint: {e}"))?
            .next()
            .ok_or_else(|| anyhow::anyhow!("no address for endpoint"))?;

        let tcp = TcpStream::connect(addr).await?;
        // Outbound mTLS when configured.
        let mut reader: Box<dyn AsyncRead + Unpin + Send> = if let Some(cfg) = &self.tls {
            let connector = tokio_rustls::TlsConnector::from(cfg.clone());
            let host = {
                let mut ep = self.endpoint.as_str();
                for scheme in ["https://", "http://", "tls://"] {
                    if let Some(rest) = ep.strip_prefix(scheme) {
                        ep = rest;
                        break;
                    }
                }
                let ep = ep.split('/').next().unwrap_or(ep);
                if let Some(rest) = ep.strip_prefix('[') {
                    rest.split(']').next().unwrap_or(rest).to_string()
                } else if let Some((h, _)) = ep.rsplit_once(':') {
                    if h.contains(':') {
                        ep.to_string()
                    } else {
                        h.to_string()
                    }
                } else {
                    ep.to_string()
                }
            };
            let server_name = rustls::pki_types::ServerName::try_from(host)
                .map_err(|e| anyhow::anyhow!("server name: {e}"))?;
            let tls_stream = connector.connect(server_name, tcp).await?;
            Box::new(tls_stream)
        } else {
            Box::new(tcp)
        };

        info!(endpoint = %self.endpoint, "control-sync connected");

        // Process a stream of length-prefixed snapshots.
        loop {
            let mut lenbuf = [0u8; 4];
            if let Err(e) = reader.read_exact(&mut lenbuf).await {
                debug!(%e, "control-sync read len failed");
                break;
            }
            let len = u32::from_be_bytes(lenbuf) as usize;
            if len == 0 || len > 16 * 1024 * 1024 {
                return Err(anyhow::anyhow!("invalid snapshot frame length: {len}"));
            }
            let mut buf = vec![0u8; len];
            reader.read_exact(&mut buf).await?;
            let snap: EdgeSnapshot =
                opentun_proto::decode(&buf).map_err(|e| anyhow::anyhow!("decode snapshot: {e}"))?;

            // Verify + apply when a signing key is configured; otherwise store
            // directly (development / unsigned mode).
            let version = if snap.version != 0 {
                snap.version
            } else {
                snap.snapshot_version
            };
            if self.signing_key.is_empty() {
                // Development/unsigned mode: no signature verification is
                // performed. The version guard is still honored so stale or
                // replayed snapshots cannot overwrite newer state.
                if let Err(e) = self.state.snapshot_guard.accept(version) {
                    warn!(%e, "unsigned control-sync snapshot rejected by version guard");
                } else {
                    self.state.sync_provisioned_from_snapshot(&snap);
                    self.state.snapshot.store(Arc::new(snap));
                }
            } else {
                // Independent operation: a bad snapshot must not crash the edge.
                if let Err(e) = self.state.apply_control_snapshot(snap, &self.signing_key) {
                    warn!(%e, "control-sync snapshot rejected");
                    continue;
                }
            }
        }
        Ok(())
    }
}

/// Spawn a control-sync client task with independent operation.
pub fn spawn(client: ControlSyncClient) -> tokio::task::JoinHandle<()> {
    let shutdown = client.shutdown.clone();
    tokio::spawn(async move {
        client.run().await;
        if shutdown.map(|t| t.is_cancelled()).unwrap_or(false) {
            info!("control-sync task exited");
        } else {
            warn!("control-sync task exited unexpectedly");
        }
    })
}

/// Convenience runner.
pub async fn run_control_sync(client: ControlSyncClient) {
    client.run().await;
}

// Aliases for compatibility with alternate naming.
pub type ControlSync = ControlSyncClient;
pub type ThinEdgeControlSync = ControlSyncClient;
pub type ControlSyncRunner = ControlSyncClient;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_builder() {
        let st = Arc::new(crate::registry::EdgeState::default());
        let c = ControlSyncClient::new("127.0.0.1:1", st)
            .with_signing_key(b"key".to_vec())
            .with_unsigned(true)
            .with_shutdown(tokio_util::sync::CancellationToken::new());
        assert_eq!(c.endpoint, "127.0.0.1:1");
        assert!(c.allow_unsigned);
        assert!(!c.signing_key.is_empty());
    }

    /// Test that unsigned control sync follows build mode: allowed in debug
    /// builds, rejected in release builds without explicit opt-in.
    #[test]
    fn unsigned_allowed_dev_env() {
        let st = Arc::new(crate::registry::EdgeState::default());
        let c = ControlSyncClient::new("127.0.0.1:1", st);
        #[cfg(debug_assertions)]
        assert!(
            c.unsigned_allowed(),
            "debug builds allow unsigned by default"
        );
        #[cfg(not(debug_assertions))]
        assert!(
            !c.unsigned_allowed(),
            "release builds require explicit opt-in for unsigned"
        );
    }

    /// Test that explicit allow_unsigned flag works regardless of build mode.
    #[test]
    fn unsigned_allowed_explicit_flag() {
        let st = Arc::new(crate::registry::EdgeState::default());
        let c = ControlSyncClient::new("127.0.0.1:1", st).with_unsigned(true);
        assert!(c.unsigned_allowed());
        assert!(c.allow_unsigned);
    }

    /// Test that without explicit flag, unsigned depends on dev mode.
    #[test]
    fn unsigned_requires_dev_mode_or_explicit_flag() {
        // Isolate from process-wide env vars that opt into unsigned mode.
        let prev_dev = std::env::var("OPENTUN_DEV_MODE").ok();
        let prev_unsigned = std::env::var("OPENTUN_ALLOW_UNSIGNED_SNAPSHOTS").ok();
        std::env::remove_var("OPENTUN_DEV_MODE");
        std::env::remove_var("OPENTUN_ALLOW_UNSIGNED_SNAPSHOTS");

        let st = Arc::new(crate::registry::EdgeState::default());
        let c = ControlSyncClient::new("127.0.0.1:1", st);
        let allowed = c.unsigned_allowed();
        #[cfg(debug_assertions)]
        assert!(allowed, "debug builds allow unsigned by default");
        #[cfg(not(debug_assertions))]
        assert!(
            !allowed,
            "release builds require explicit opt-in for unsigned"
        );

        if let Some(v) = prev_dev {
            std::env::set_var("OPENTUN_DEV_MODE", v);
        }
        if let Some(v) = prev_unsigned {
            std::env::set_var("OPENTUN_ALLOW_UNSIGNED_SNAPSHOTS", v);
        }
    }

    #[tokio::test]
    async fn unsigned_run_once_syncs_provisioned_tunnels_into_admin_registry() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let tid = [0x55u8; 16];
        let payload_reg = opentun_control::admin::Registry::new();
        payload_reg.register_provisioned_tunnel(
            tid,
            "unsigned-sync".into(),
            "acme".into(),
            "ot_orig_unsigned",
        );
        let data = serde_json::to_vec(&payload_reg.provisioned_tunnels()).unwrap();
        let srv = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let snap = EdgeSnapshot {
                    version: 1,
                    snapshot_version: 1,
                    compiled_policy: opentun_proto::CompiledPolicy {
                        data,
                        ..Default::default()
                    },
                    ..Default::default()
                };
                let bytes = opentun_proto::encode(&snap).unwrap();
                let _ = sock.write_all(&(bytes.len() as u32).to_be_bytes()).await;
                let _ = sock.write_all(&bytes).await;
                let _ = sock.shutdown().await;
            }
        });
        let st = Arc::new(crate::registry::EdgeState::default());
        let client = ControlSyncClient::new(addr.to_string(), st.clone()).with_unsigned(true);
        client.run_once().await.unwrap();
        let _ = srv.await;
        assert!(st
            .admin_registry
            .verify_provisioned_token(tid, "acme", b"ot_orig_unsigned"));
    }
}
