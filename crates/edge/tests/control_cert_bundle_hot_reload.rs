use opentun_control::dns_acme::{ControlCertEntry, ControlCertStore};
use opentun_edge::EdgeState;
use std::sync::Arc;

fn make_signed_snapshot(
    version: u64,
    certs: opentun_proto::CertBundle,
    signing_key: &[u8],
) -> opentun_proto::EdgeSnapshot {
    let mut snap = opentun_proto::EdgeSnapshot {
        version,
        snapshot_version: version,
        issued_at: 1_700_000_000 + version,
        timestamp: 1_700_000_000 + version,
        certs: certs.clone(),
        cert_bundle: certs,
        ..Default::default()
    };
    opentun_core::sign_in_place(&mut snap, signing_key).expect("sign snapshot");
    snap
}

#[test]
fn edge_hot_reloads_and_rotates_control_cert_bundle_without_local_cert_files() {
    opentun_core::tls::install_crypto();

    let signing_key = b"control-plane-signing-key-32byte";
    let edge = EdgeState::new();
    // No local cert files or DNS provider tokens are configured on Edge.
    assert!(edge
        .eyeball_resolver
        .resolve_for_host("app.opentun.local")
        .is_none());

    // 1. Control issues a wildcard cert and a second domain cert into ControlCertStore.
    let store = Arc::new(ControlCertStore::new());
    let wild_v1 = rcgen::generate_simple_self_signed(vec!["*.opentun.local".to_string()]).unwrap();
    let api_v1 =
        rcgen::generate_simple_self_signed(vec!["api.internal.local".to_string()]).unwrap();
    store.set_cert(
        vec!["*.opentun.local".to_string()],
        wild_v1.cert.pem(),
        wild_v1.key_pair.serialize_pem(),
    );
    store.set_cert(
        vec!["api.internal.local".to_string()],
        api_v1.cert.pem(),
        api_v1.key_pair.serialize_pem(),
    );

    let snap_v1 = make_signed_snapshot(1, store.to_cert_bundle(), signing_key);
    edge.apply_control_snapshot(snap_v1, signing_key)
        .expect("apply snapshot v1");

    let resolved_wild_v1 = edge
        .eyeball_resolver
        .resolve_for_host("app.opentun.local")
        .expect("wildcard cert should resolve for subdomain");
    let resolved_api_v1 = edge
        .eyeball_resolver
        .resolve_for_host("api.internal.local")
        .expect("exact domain cert should resolve");
    assert_eq!(
        resolved_wild_v1.cert[0].as_ref(),
        wild_v1.cert.der().as_ref()
    );
    assert_eq!(resolved_api_v1.cert[0].as_ref(), api_v1.cert.der().as_ref());

    // 2. Control renews *.opentun.local via centralized ACME and distributes snapshot v2.
    let wild_v2 = rcgen::generate_simple_self_signed(vec!["*.opentun.local".to_string()]).unwrap();
    store.set_cert(
        vec!["*.opentun.local".to_string()],
        wild_v2.cert.pem(),
        wild_v2.key_pair.serialize_pem(),
    );
    let snap_v2 = make_signed_snapshot(2, store.to_cert_bundle(), signing_key);
    edge.apply_control_snapshot(snap_v2, signing_key)
        .expect("apply snapshot v2");

    let resolved_wild_v2 = edge
        .eyeball_resolver
        .resolve_for_host("app.opentun.local")
        .expect("rotated wildcard cert should resolve");
    assert_eq!(
        resolved_wild_v2.cert[0].as_ref(),
        wild_v2.cert.der().as_ref()
    );
    assert_ne!(
        resolved_wild_v2.cert[0].as_ref(),
        wild_v1.cert.der().as_ref(),
        "edge eyeball resolver must serve the newly rotated cert"
    );

    // 3. Fallback: primary-only CertBundle (cert/key without ControlCertEntry list) also loads.
    let edge_primary = EdgeState::new();
    let single =
        rcgen::generate_simple_self_signed(vec!["solo.opentun.local".to_string()]).unwrap();
    let primary_only = opentun_proto::CertBundle {
        cert: single.cert.pem().into_bytes(),
        key: single.key_pair.serialize_pem().into_bytes(),
        certs: Vec::new(),
        ca: Vec::new(),
    };
    let snap_primary = make_signed_snapshot(1, primary_only, signing_key);
    edge_primary
        .apply_control_snapshot(snap_primary, signing_key)
        .expect("apply primary-only snapshot");
    let resolved_solo = edge_primary
        .eyeball_resolver
        .resolve_for_host("solo.opentun.local")
        .expect("primary-only bundle should load into default/SNI resolver");
    assert_eq!(resolved_solo.cert[0].as_ref(), single.cert.der().as_ref());

    // 4. Verify ControlCertEntry round-trip serialization compatibility.
    let entry = ControlCertEntry {
        domains: vec!["*.opentun.local".to_string()],
        cert_pem: wild_v2.cert.pem(),
        key_pem: wild_v2.key_pair.serialize_pem(),
    };
    let encoded = serde_json::to_vec(&entry).unwrap();
    let decoded: ControlCertEntry = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(decoded.domains, entry.domains);
}
