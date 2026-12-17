use crate::registry::EdgeState;
use opentun_control::admin::Registry as AdminRegistry;
use opentun_core::TunnelTransport;
use opentun_proto::{Envelope, MessageKind, RegisterConnection};
use std::sync::Arc;
use tokio::io::AsyncWriteExt;

pub(crate) fn register_edge_origin_with_key(
    state: &EdgeState,
    reg: &RegisterConnection,
    transport: Arc<dyn TunnelTransport + Send + Sync>,
    quic_conn: Option<&quinn::Connection>,
    negotiated_caps: u64,
) -> Option<usize> {
    let tenant = if reg.auth.account_tag.trim().is_empty() {
        "default".to_string()
    } else {
        reg.auth.account_tag.clone()
    };
    let mut active =
        crate::registry::ActiveConn::new_with_tenant(reg.tunnel_id, reg.conn_index, tenant.clone())
            .with_capabilities(negotiated_caps);
    if let Some(c) = quic_conn {
        active = active.with_connection(c.clone());
    }
    state.registry.register(active);
    state.connections.insert(reg.tunnel_id, transport.clone());
    if let Some(c) = quic_conn {
        state.conns.insert(reg.tunnel_id, c.clone());
    }
    state
        .conn_capabilities
        .insert(reg.tunnel_id, negotiated_caps);
    if !state.register_connection_tenant(reg.tunnel_id, tenant) {
        state.registry.remove(reg.tunnel_id);
        state
            .connections
            .remove_if(&reg.tunnel_id, |_, v| Arc::ptr_eq(v, &transport));
        if let Some(c) = quic_conn {
            let removed = state
                .conns
                .remove_if(&reg.tunnel_id, |_, cur| cur.stable_id() == c.stable_id());
            if removed.is_some() {
                state.conn_capabilities.remove(&reg.tunnel_id);
            }
        } else {
            state.conn_capabilities.remove(&reg.tunnel_id);
        }
        return None;
    }
    let conn_key = state.next_tunnel_conn_key();
    state.register_tunnel_conn(reg.tunnel_id, conn_key);
    Some(conn_key)
}

#[cfg(test)]
pub(crate) fn register_edge_origin(
    state: &EdgeState,
    reg: &RegisterConnection,
    transport: Arc<dyn TunnelTransport + Send + Sync>,
    quic_conn: Option<&quinn::Connection>,
    negotiated_caps: u64,
) -> bool {
    register_edge_origin_with_key(state, reg, transport, quic_conn, negotiated_caps).is_some()
}

pub(crate) fn unregister_edge_origin(
    state: &EdgeState,
    tunnel_id: [u8; 16],
    transport: &Arc<dyn TunnelTransport + Send + Sync>,
    quic_stable_id: Option<usize>,
    conn_key: Option<usize>,
) {
    // Release dynamically allocated public port once the final connection key for
    // this tunnel disconnects (idempotent per connection key).
    if let Some(conn_key) = conn_key {
        state.release_tunnel_conn_if_unreferenced(tunnel_id, conn_key);
    }
    let is_current = state
        .connections
        .get(&tunnel_id)
        .map(|v| Arc::ptr_eq(v.value(), transport))
        .unwrap_or(false);
    if !is_current {
        return;
    }
    state.unregister_connection_tenant(tunnel_id);
    state.unclaim_hostnames_for_tunnel(tunnel_id);
    state
        .connections
        .remove_if(&tunnel_id, |_, v| Arc::ptr_eq(v, transport));
    if let Some(sid) = quic_stable_id {
        let removed = state
            .conns
            .remove_if(&tunnel_id, |_, c| c.stable_id() == sid);
        if removed.is_some() {
            state.conn_capabilities.remove(&tunnel_id);
        }
    } else {
        state.conn_capabilities.remove(&tunnel_id);
    }
    state.registry.remove(tunnel_id);
}

pub(crate) fn is_origin_authorized(
    expected: Option<&str>,
    dev_mode: bool,
    admin_registry: &AdminRegistry,
    reg: &RegisterConnection,
) -> bool {
    match expected {
        Some(exp) => {
            opentun_core::auth::verify_secret_auto(&reg.auth.tunnel_secret, exp)
                || admin_registry.verify_provisioned_token(
                    reg.tunnel_id,
                    &reg.auth.account_tag,
                    &reg.auth.tunnel_secret,
                )
        }
        None => {
            dev_mode
                || admin_registry.verify_provisioned_token(
                    reg.tunnel_id,
                    &reg.auth.account_tag,
                    &reg.auth.tunnel_secret,
                )
        }
    }
}

pub(crate) fn validate_edge_registration(
    env: &Envelope,
    reg: &RegisterConnection,
    expected: Option<&str>,
    dev_mode: bool,
    admin_registry: &AdminRegistry,
    state: &EdgeState,
) -> Option<(u16, &'static str, bool)> {
    if env.version < opentun_proto::PROTOCOL_VERSION {
        tracing::warn!(
            version = env.version,
            "origin protocol version below edge minimum"
        );
        return Some((400, "origin protocol version below edge minimum", false));
    }
    if opentun_proto::PROTOCOL_VERSION < reg.min_protocol_version {
        tracing::warn!(
            min = reg.min_protocol_version,
            "origin requires newer protocol than edge supports"
        );
        return Some((
            400,
            "origin requires newer protocol than edge supports",
            false,
        ));
    }
    if opentun_proto::validation::Validate::validate(reg).is_err() {
        tracing::warn!("origin registration rejected: invalid registration");
        return Some((400, "invalid registration", false));
    }
    if !is_origin_authorized(expected, dev_mode, admin_registry, reg) {
        tracing::warn!(account = %reg.auth.account_tag, "invalid origin credentials");
        opentun_core::metrics::errors_inc("auth");
        return Some((401, "invalid origin credentials", false));
    }
    if state.is_cordoned() {
        tracing::warn!("origin registration rejected: edge cordoned");
        return Some((503, "edge cordoned", true));
    }
    if state.is_tunnel_draining(reg.tunnel_id) {
        tracing::warn!("origin registration rejected: tunnel draining");
        return Some((503, "tunnel draining", true));
    }
    None
}

pub(crate) async fn send_registration_error<W: AsyncWriteExt + Unpin>(
    send: &mut W,
    code: u16,
    message: &str,
    retryable: bool,
) {
    let Ok(err_payload) = opentun_proto::encode(&opentun_proto::ProtoErrorPayload {
        code,
        message: message.into(),
        retryable,
    }) else {
        return;
    };
    let err_env = Envelope::new(MessageKind::Error, err_payload);
    if let Ok(bytes) = opentun_proto::encode(&err_env) {
        if send
            .write_all(&(bytes.len() as u32).to_be_bytes())
            .await
            .is_ok()
            && send.write_all(&bytes).await.is_ok()
        {
            let _ = send.flush().await;
        }
    }
}
