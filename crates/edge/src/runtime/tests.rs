#[cfg(test)]
mod origin_auth_tests {
    use super::super::registration::*;
    use super::super::streams::handle_stream;
    use super::super::*;
    use opentun_control::admin::Registry as AdminRegistry;
    use opentun_core::TunnelTransport;
    use opentun_proto::{Envelope, MessageKind, RegisterConnection, SendLocalConfiguration};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn make_reg(tunnel_id: [u8; 16], account_tag: &str, secret: &[u8]) -> RegisterConnection {
        RegisterConnection {
            auth: opentun_proto::TunnelAuth {
                account_tag: account_tag.to_string(),
                tunnel_secret: secret.to_vec(),
            },
            tunnel_id,
            conn_index: 0,
            config_hash: 0,
            options: opentun_proto::ConnectionOptions {
                client_version: "0.1.0".into(),
                os_arch: "x86_64".into(),
                replace_existing: false,
                compression_quality: 0,
                num_previous_attempts: 0,
            },
            capabilities: 0,
            min_protocol_version: opentun_proto::PROTOCOL_VERSION,
        }
    }

    #[test]
    fn origin_auth_accepts_shared_secret_or_provisioned_token_and_fails_closed() {
        let admin_reg = AdminRegistry::new();
        let tid = [0x42u8; 16];
        admin_reg.register_provisioned_tunnel(
            tid,
            "prov-tun".into(),
            "acme".into(),
            "ot_orig_valid",
        );

        let shared_hash = opentun_core::auth::hash_secret_argon2(b"shared-secret").unwrap();
        let valid_shared = make_reg(tid, "acme", b"shared-secret");
        let valid_prov = make_reg(tid, "acme", b"ot_orig_valid");
        let wrong_tenant = make_reg(tid, "other", b"ot_orig_valid");
        let wrong_secret = make_reg(tid, "acme", b"wrong");

        assert!(is_origin_authorized(
            Some(&shared_hash),
            false,
            &admin_reg,
            &valid_shared
        ));
        assert!(is_origin_authorized(
            Some(&shared_hash),
            false,
            &admin_reg,
            &valid_prov
        ));
        assert!(!is_origin_authorized(
            Some(&shared_hash),
            false,
            &admin_reg,
            &wrong_tenant
        ));
        assert!(!is_origin_authorized(
            Some(&shared_hash),
            false,
            &admin_reg,
            &wrong_secret
        ));

        assert!(is_origin_authorized(None, false, &admin_reg, &valid_prov));
        assert!(!is_origin_authorized(
            None,
            false,
            &admin_reg,
            &wrong_secret
        ));
        assert!(is_origin_authorized(None, true, &admin_reg, &wrong_secret));
    }

    #[tokio::test]
    async fn send_registration_error_writes_error_envelope() {
        let (mut client, mut server) = tokio::io::duplex(1024);
        send_registration_error(&mut server, 401, "invalid origin credentials", false).await;
        drop(server);

        let mut len_buf = [0u8; 4];
        client.read_exact(&mut len_buf).await.unwrap();
        let len = u32::from_be_bytes(len_buf) as usize;
        let mut payload = vec![0u8; len];
        client.read_exact(&mut payload).await.unwrap();
        let env: Envelope = opentun_proto::decode(&payload).unwrap();
        assert_eq!(env.kind, MessageKind::Error);
        let err: opentun_proto::ProtoErrorPayload = opentun_proto::decode(&env.payload).unwrap();
        assert_eq!(err.code, 401);
        assert!(!err.retryable);
        assert_eq!(err.message, "invalid origin credentials");
    }

    #[test]
    fn validate_edge_registration_returns_expected_fatal_and_retryable_errors() {
        let admin_reg = AdminRegistry::new();
        let state = EdgeState::new();
        let tid = [0x11u8; 16];
        let reg = make_reg(tid, "acme", b"good");
        let mut env = Envelope::new(MessageKind::RegisterConnection, vec![]);

        // Low envelope version -> fatal 400.
        env.version = 0;
        assert_eq!(
            validate_edge_registration(&env, &reg, None, true, &admin_reg, &state),
            Some((400, "origin protocol version below edge minimum", false))
        );
        env.version = opentun_proto::PROTOCOL_VERSION;

        // Higher min_protocol_version -> fatal 400.
        let mut high_ver = reg.clone();
        high_ver.min_protocol_version = opentun_proto::PROTOCOL_VERSION + 1;
        assert_eq!(
            validate_edge_registration(&env, &high_ver, None, true, &admin_reg, &state),
            Some((
                400,
                "origin requires newer protocol than edge supports",
                false
            ))
        );

        // Invalid reg (min_protocol_version == 0) -> fatal 400.
        let mut invalid_reg = reg.clone();
        invalid_reg.min_protocol_version = 0;
        assert_eq!(
            validate_edge_registration(&env, &invalid_reg, None, true, &admin_reg, &state),
            Some((400, "invalid registration", false))
        );

        // Auth failure -> fatal 401.
        assert_eq!(
            validate_edge_registration(&env, &reg, None, false, &admin_reg, &state),
            Some((401, "invalid origin credentials", false))
        );

        // Cordoned -> retryable 503.
        state.set_cordoned(true);
        assert_eq!(
            validate_edge_registration(&env, &reg, None, true, &admin_reg, &state),
            Some((503, "edge cordoned", true))
        );
        state.set_cordoned(false);

        // Draining -> retryable 503.
        state
            .registry
            .register(crate::registry::ActiveConn::new(tid, 0));
        assert!(state.drain_tunnel(tid));
        assert_eq!(
            validate_edge_registration(&env, &reg, None, true, &admin_reg, &state),
            Some((503, "tunnel draining", true))
        );
        assert!(state.undrain_tunnel(tid));
        state.registry.remove(tid);

        assert_eq!(
            validate_edge_registration(&env, &reg, None, true, &admin_reg, &state),
            None
        );
    }

    #[test]
    fn resolve_eyeball_addr_handles_defaults_custom_and_off() {
        let v4: std::net::IpAddr = "0.0.0.0".parse().unwrap();
        assert_eq!(
            resolve_eyeball_addr(None, None, v4, 8080).unwrap(),
            Some("0.0.0.0:8080".parse().unwrap())
        );
        assert_eq!(
            resolve_eyeball_addr(Some("127.0.0.1:0"), None, v4, 8080).unwrap(),
            Some("127.0.0.1:0".parse().unwrap())
        );
        assert_eq!(
            resolve_eyeball_addr(Some("off"), None, v4, 8443).unwrap(),
            None
        );
        assert_eq!(
            resolve_eyeball_addr(None, Some("DISABLED"), v4, 8443).unwrap(),
            None
        );
        assert!(resolve_eyeball_addr(Some("not-an-addr"), None, v4, 8443).is_err());
    }

    #[tokio::test]
    async fn register_edge_origin_tracks_and_cleans_up_unified_state() {
        struct DummyTransport;
        impl opentun_core::TunnelTransport for DummyTransport {
            fn open_bi<'life0, 'async_trait>(
                &'life0 self,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<
                            Output = Result<
                                (
                                    Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin>,
                                    (),
                                ),
                                opentun_core::transport::TransportError,
                            >,
                        > + Send
                        + 'async_trait,
                >,
            >
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Err(opentun_core::transport::TransportError::Closed) })
            }
            fn accept_bi<'life0, 'async_trait>(
                &'life0 self,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<
                            Output = Result<
                                (
                                    Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin>,
                                    (),
                                ),
                                opentun_core::transport::TransportError,
                            >,
                        > + Send
                        + 'async_trait,
                >,
            >
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Err(opentun_core::transport::TransportError::Closed) })
            }
            fn send_datagram<'life0, 'async_trait>(
                &'life0 self,
                _data: bytes::Bytes,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<
                            Output = Result<(), opentun_core::transport::TransportError>,
                        > + Send
                        + 'async_trait,
                >,
            >
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Err(opentun_core::transport::TransportError::Closed) })
            }
            fn recv_datagram<'life0, 'async_trait>(
                &'life0 self,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<
                            Output = Result<bytes::Bytes, opentun_core::transport::TransportError>,
                        > + Send
                        + 'async_trait,
                >,
            >
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Err(opentun_core::transport::TransportError::Closed) })
            }
            fn close<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _reason: &'life1 str,
            ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'async_trait>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async {})
            }
        }

        let cfg = opentun_core::config::EdgeConfig {
            tenant_limits: Some([("acme".to_string(), 1)].into_iter().collect()),
            ..Default::default()
        };
        let state = EdgeState::from_config(&cfg);
        let t1 = [0xaa; 16];
        let t2 = [0xbb; 16];
        let tr1: Arc<dyn opentun_core::TunnelTransport + Send + Sync> = Arc::new(DummyTransport);
        let tr2: Arc<dyn opentun_core::TunnelTransport + Send + Sync> = Arc::new(DummyTransport);

        assert!(register_edge_origin(
            &state,
            &make_reg(t1, "acme", b"s"),
            tr1.clone(),
            None,
            opentun_proto::ORIGIN_CAPABILITIES
        ));
        assert!(state.connections.contains_key(&t1));
        assert_eq!(
            state.conn_capabilities.get(&t1).map(|r| *r.value()),
            Some(opentun_proto::ORIGIN_CAPABILITIES)
        );
        assert!(state.registry.find(t1).is_some());

        // Second connection under same tenant exceeds quota=1 and must roll back cleanly.
        assert!(!register_edge_origin(
            &state,
            &make_reg(t2, "acme", b"s"),
            tr2.clone(),
            None,
            opentun_proto::ORIGIN_CAPABILITIES
        ));
        assert!(!state.connections.contains_key(&t2));
        assert!(state.conn_capabilities.get(&t2).is_none());
        assert!(state.registry.find(t2).is_none());

        unregister_edge_origin(&state, t1, &tr1, None, None);
        assert!(!state.connections.contains_key(&t1));
        assert!(state.conn_capabilities.get(&t1).is_none());
        assert!(state.registry.find(t1).is_none());

        // Exercise DummyTransport methods directly so test stub doesn't leave dead branches.
        assert!(tr1.open_bi().await.is_err());
        assert!(tr1.accept_bi().await.is_err());
        assert!(tr1
            .send_datagram(bytes::Bytes::from_static(b"x"))
            .await
            .is_err());
        assert!(tr1.recv_datagram().await.is_err());
        tr1.close("done").await;
    }

    #[cfg(feature = "dev-tls")]
    #[tokio::test]
    async fn run_with_shutdown_starts_eyeball_health_and_exits_cleanly() {
        use clap::Parser;
        let args = Args::try_parse_from([
            "opentun-edge",
            "--listen",
            "127.0.0.1:0",
            "--eyeball-listen",
            "127.0.0.1:0",
            "--eyeball-http-listen",
            "127.0.0.1:0",
            "--admin-listen",
            "127.0.0.1:0",
            "--admin-token",
            "tok-test",
            "--dev-mode",
        ])
        .unwrap();
        let shutdown = opentun_core::CancellationToken::new();
        let cancel = shutdown.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(80)).await;
            cancel.cancel();
        });
        assert!(run_with_shutdown(args, shutdown).await.is_ok());
    }

    #[cfg(feature = "dev-tls")]
    #[tokio::test]
    async fn handle_stream_registers_applies_local_config_heartbeats_and_cleans_up() {
        opentun_core::tls::install_crypto();
        let srv_tls = opentun_core::tls::dev_server_config();
        let quic_srv =
            quinn::crypto::rustls::QuicServerConfig::try_from(srv_tls.as_ref().clone()).unwrap();
        let srv_ep = quinn::Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(quic_srv)),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let srv_addr = srv_ep.local_addr().unwrap();

        let cli_tls = opentun_core::tls::dev_client_config();
        let quic_cli =
            quinn::crypto::rustls::QuicClientConfig::try_from(cli_tls.as_ref().clone()).unwrap();
        let mut cli_ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        cli_ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_cli)));

        let registry = Registry::new();
        let admin_registry = AdminRegistry::new();
        let state = Arc::new(EdgeState::new());
        let tunnel_ids = Arc::new(DashMap::new());
        let tid = [0x42u8; 16];

        let st_srv = state.clone();
        let reg_srv = registry.clone();
        let areg_srv = admin_registry.clone();
        let tids_srv = tunnel_ids.clone();
        let srv_ep_accept = srv_ep.clone();
        let srv_task = tokio::spawn(async move {
            let conn = srv_ep_accept.accept().await.unwrap().await.unwrap();
            let mut tasks = Vec::new();
            while let Ok((send, recv)) = conn.accept_bi().await {
                let c = conn.clone();
                let r = reg_srv.clone();
                let ar = areg_srv.clone();
                let s = st_srv.clone();
                let t = tids_srv.clone();
                tasks.push(tokio::spawn(async move {
                    let _ = handle_stream(c, send, recv, r, ar, s, None, true, t).await;
                }));
            }
            for h in tasks {
                let _ = h.await;
            }
        });

        let conn = cli_ep
            .connect(srv_addr, "localhost")
            .unwrap()
            .await
            .unwrap();
        let (mut s0, mut r0) = conn.open_bi().await.unwrap();
        let reg_env = Envelope::new(
            MessageKind::RegisterConnection,
            opentun_proto::encode(&make_reg(tid, "acme", b"dev")).unwrap(),
        );
        let rb = opentun_proto::encode(&reg_env).unwrap();
        s0.write_all(&(rb.len() as u32).to_be_bytes())
            .await
            .unwrap();
        s0.write_all(&rb).await.unwrap();
        s0.flush().await.unwrap();

        let mut lb = [0u8; 4];
        r0.read_exact(&mut lb).await.unwrap();
        let mut rpl = vec![0u8; u32::from_be_bytes(lb) as usize];
        r0.read_exact(&mut rpl).await.unwrap();
        let resp_env: Envelope = opentun_proto::decode(&rpl).unwrap();
        assert_eq!(resp_env.kind, MessageKind::RegisterConnectionResponse);

        // Follow-up Heartbeat and SendLocalConfiguration on registration stream.
        let hb = opentun_proto::encode(&Envelope::new(MessageKind::Heartbeat, vec![])).unwrap();
        s0.write_all(&(hb.len() as u32).to_be_bytes())
            .await
            .unwrap();
        s0.write_all(&hb).await.unwrap();
        s0.flush().await.unwrap();
        r0.read_exact(&mut lb).await.unwrap();
        let mut hpl = vec![0u8; u32::from_be_bytes(lb) as usize];
        r0.read_exact(&mut hpl).await.unwrap();
        assert_eq!(
            opentun_proto::decode::<Envelope>(&hpl).unwrap().kind,
            MessageKind::HeartbeatAck
        );

        let slc = SendLocalConfiguration {
            config_hash: 1,
            routes: serde_json::to_vec(&serde_json::json!({
                "rules": [{ "hostname": "stream0.test", "path": "*", "service_url": "http://127.0.0.1:8080" }]
            }))
            .unwrap(),
        };
        let slc_env = Envelope::new(
            MessageKind::SendLocalConfiguration,
            opentun_proto::encode(&slc).unwrap(),
        );
        let sb = opentun_proto::encode(&slc_env).unwrap();
        s0.write_all(&(sb.len() as u32).to_be_bytes())
            .await
            .unwrap();
        s0.write_all(&sb).await.unwrap();
        s0.flush().await.unwrap();

        // Separate control bi-stream: Heartbeat + SendLocalConfiguration.
        let (mut s1, mut r1) = conn.open_bi().await.unwrap();
        s1.write_all(&(hb.len() as u32).to_be_bytes())
            .await
            .unwrap();
        s1.write_all(&hb).await.unwrap();
        s1.flush().await.unwrap();
        r1.read_exact(&mut lb).await.unwrap();
        let mut hpl1 = vec![0u8; u32::from_be_bytes(lb) as usize];
        r1.read_exact(&mut hpl1).await.unwrap();
        assert_eq!(
            opentun_proto::decode::<Envelope>(&hpl1).unwrap().kind,
            MessageKind::HeartbeatAck
        );

        let (mut s2, _r2) = conn.open_bi().await.unwrap();
        let slc2 = SendLocalConfiguration {
            config_hash: 2,
            routes: serde_json::to_vec(&serde_json::json!({
                "rules": [{ "hostname": "stream2.test", "path": "*", "service_url": "http://127.0.0.1:8080" }]
            }))
            .unwrap(),
        };
        let sb2 = opentun_proto::encode(&Envelope::new(
            MessageKind::SendLocalConfiguration,
            opentun_proto::encode(&slc2).unwrap(),
        ))
        .unwrap();
        s2.write_all(&(sb2.len() as u32).to_be_bytes())
            .await
            .unwrap();
        s2.write_all(&sb2).await.unwrap();
        s2.flush().await.unwrap();
        let _ = s2.finish();

        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while !state.hostname_to_tunnel.contains_key("stream2.test") {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(state.connections.contains_key(&tid));

        conn.close(0u32.into(), b"done");
        drop(s0);
        drop(s1);
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while state.connections.contains_key(&tid) {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        srv_ep.close(0u32.into(), b"done");
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn handle_transport_registers_over_yamux_and_cleans_up_on_drop() {
        use tokio_util::compat::TokioAsyncReadCompatExt;
        let (cli_io, srv_io) = tokio::io::duplex(65536);
        let cli_tr = Arc::new(YamuxTransport::client(cli_io.compat()));
        let srv_tr: Arc<dyn opentun_core::TunnelTransport + Send + Sync> =
            Arc::new(YamuxTransport::server(srv_io.compat()));

        let admin_reg = AdminRegistry::new();
        let state = Arc::new(EdgeState::new());
        let peer: SocketAddr = "127.0.0.1:4444".parse().unwrap();

        let st_h = state.clone();
        let ar_h = admin_reg.clone();
        let srv_task = tokio::spawn(async move {
            handle_transport(srv_tr, ar_h, st_h, None, true, peer).await;
        });

        let tid = [0x55u8; 16];
        let (mut st, ()) = cli_tr.open_bi().await.unwrap();
        let rb = opentun_proto::encode(&Envelope::new(
            MessageKind::RegisterConnection,
            opentun_proto::encode(&make_reg(tid, "acme", b"dev")).unwrap(),
        ))
        .unwrap();
        st.write_all(&(rb.len() as u32).to_be_bytes())
            .await
            .unwrap();
        st.write_all(&rb).await.unwrap();
        st.flush().await.unwrap();

        let mut lb = [0u8; 4];
        st.read_exact(&mut lb).await.unwrap();
        let mut rpl = vec![0u8; u32::from_be_bytes(lb) as usize];
        st.read_exact(&mut rpl).await.unwrap();
        assert_eq!(
            opentun_proto::decode::<Envelope>(&rpl).unwrap().kind,
            MessageKind::RegisterConnectionResponse
        );
        assert!(state.connections.contains_key(&tid));
        assert!(state.fallback_connections.contains_key("acme"));

        drop(st);
        cli_tr.close("done").await;
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), srv_task).await;
        assert!(!state.connections.contains_key(&tid));
        assert!(!state.fallback_connections.contains_key("acme"));
    }

    #[cfg(feature = "acme")]
    #[test]
    fn acme_dns_provider_builder_covers_all_variants() {
        use opentun_core::config::{AcmeConfig, Dns01Config};
        assert!(build_acme_dns_provider_from_config(&AcmeConfig::default()).is_none());
        assert!(build_acme_dns_provider_from_config(&AcmeConfig {
            dns_provider_type: Some("mock".into()),
            ..Default::default()
        })
        .is_some());
        assert!(build_acme_dns_provider_from_config(&AcmeConfig {
            cloudflare_api_token: Some("tok".into()),
            cloudflare_zone_id: Some("zone".into()),
            ..Default::default()
        })
        .is_some());
        assert!(build_acme_dns_provider_from_config(&AcmeConfig {
            dns01: Some(Dns01Config {
                provider_type: Some("webhook".into()),
                webhook_url: Some("http://127.0.0.1:8080/dns".into()),
                webhook_method: Some("PUT".into()),
                ..Default::default()
            }),
            ..Default::default()
        })
        .is_some());
        assert!(build_acme_dns_provider_from_config(&AcmeConfig {
            dns_provider: Some("exec".into()),
            hook_command: Some("true".into()),
            ..Default::default()
        })
        .is_some());
        // Explicit 'mock' must take precedence even if hook_command is also set.
        assert!(build_acme_dns_provider_from_config(&AcmeConfig {
            dns_provider_type: Some("mock".into()),
            hook_command: Some("false".into()),
            ..Default::default()
        })
        .is_some());
        assert!(build_acme_dns_provider_from_config(&AcmeConfig {
            dns_provider_type: Some("webhook".into()),
            ..Default::default()
        })
        .is_none());
    }
}
