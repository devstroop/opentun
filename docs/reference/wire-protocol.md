# Wire protocol reference

opentun's wire protocol is defined in `crates/proto`.

## Version

- Constant: `PROTOCOL_VERSION: u16 = 2` (`crates/proto/src/lib.rs`).
- Incompatible wire changes bump this version.

## Framing

- All messages are serialized with `postcard`.
- Frames are length-delimited: a 4-byte big-endian length prefix followed by the payload.
- Hard cap: `MAX_FRAME_SIZE = 16 * 1024 * 1024` (16 MiB) — OOM-DoS guard.

## Envelope

Messages are wrapped in an `Envelope` containing a `MessageKind` discriminator and the serialized payload.

## Capability negotiation

Peers negotiate capabilities by intersecting their capability sets.

## Transport

The protocol is transport-agnostic and runs over QUIC, HTTP/2, or Yamux over TLS
(see `crates/core/src/transport/` and `transport/racing.rs`). Note: the origin does not accept `ws://`/`wss://` edge URLs.

## Error handling

Frame decode errors and size violations are surfaced as typed errors (`crates/proto/src/error.rs`).
Fuzz targets: `envelope_decode`, `packet_parse`, `frame_decode` under `fuzz/`.
