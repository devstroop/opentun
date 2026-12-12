use opentun_proto::{decode, encode, Envelope, MessageKind};
use serde::Serialize;

#[derive(Serialize)]
struct V1Envelope {
    version: u16,
    kind: MessageKind,
    payload: Vec<u8>,
}

#[test]
fn v1_three_field_envelope_decodes() {
    let v1 = V1Envelope {
        version: opentun_proto::PROTOCOL_VERSION,
        kind: MessageKind::Heartbeat,
        payload: vec![1, 2, 3],
    };
    let bytes = encode(&v1).unwrap();
    let dec: Envelope = decode(&bytes).unwrap();
    assert_eq!(dec.kind, MessageKind::Heartbeat);
    assert_eq!(dec.payload, vec![1, 2, 3]);
    assert!(dec.traceparent.is_none());
}
