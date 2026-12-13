# Troubleshooting

## `binary not found` in integration tests

Cargo builds binaries under `target/debug`. Run `cargo build --workspace` first,
or use `cargo test` which builds them automatically.

## Origin does not register

- Ensure the edge is listening (`TcpStream::connect` to the edge port succeeds).
- In dev mode, `--edge` may be a bare `host:port` (defaults to QUIC).
  In config-managed/fallback mode, use a supported scheme:
  `quic://`, `http2://`, `tcp://`, `auto://`.
- In dev mode the edge must be loopback (`127.0.0.1`) unless a service token
  is provided.

## `dev mode is not allowed for non-loopback edge targets`

Pass `--service-token` (or run the edge/origin on loopback) for non-loopback
targets.

## Management endpoints return 401/403

Set `--management-token` or bind the management listener to loopback
(`127.0.0.1`).

## L3 / TUN not working

L3 requires OS privileges and the `OPENTUN_L3_ENABLED=1` runtime gate in
addition to `l3_enabled = true` in config. On macOS use `utun`; on Linux use
`/dev/net/tun`.

## Ports already in use

Pick a different `--listen` / `--management-listen` / `--target` port, or
stop the conflicting process.
