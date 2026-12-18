# Troubleshooting

## `binary not found` in integration tests

Cargo builds binaries under `target/debug`. Run `cargo build --workspace` first,
or use `cargo test` which builds them automatically.

## Origin does not register

- Ensure the edge is listening (`7844/udp` for QUIC, `7844/tcp` for HTTP/2 and yamux fallback).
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

## TLS errors (`unable to get local issuer certificate`)

- **Eyeball HTTPS (`443`):** Edge is still serving a self-signed or dev CA certificate. Configure ACME (`HTTP-01` or `DNS-01`, built with `--features acme` / `production`) or provide a trusted certificate via `--cert-path` / `--key-path` (see [TLS and certificates](tls-and-certificates.md)).
- **Origin → Edge (`7844`):** Pass `--ca <path-to-ca.pem>` (or `--pinned-cert`) on `opentun-origin` when the edge uses a private CA or dedicated `--origin-cert`.

## `ControlSync` snapshot signature verification fails

`opentun-control --sync-signing-key` automatically hex-decodes even-length hex strings, whereas `opentun-edge --control-sync-signing-key` treats its argument as raw UTF-8 bytes. When using a 64-character hex signing key, pass it to `opentun-edge` via `OPENTUN_CONTROL_SYNC_SIGNING_KEY_HEX` so both sides use the same decoded bytes.

## ACME `HTTP-01` fails in a multi-PoP cluster

If `edge.example.com` resolves to multiple PoP IPs, Let's Encrypt validation requests on port `80` may land on a PoP that did not initiate the order. Use `DNS-01` for multi-PoP clusters and wildcard certificates.

## Origin cannot reach `:7844` through a CDN proxy

HTTP-only CDN proxies only forward HTTP/HTTPS on ports `80` and `443` and drop QUIC (`7844/udp`) and raw TCP (`7844/tcp`). Set your edge DNS records (`edge.example.com`, `<region>-edge.example.com`, `*.example.com`) to **DNS-only** so tunnel traffic connects directly to the edge.
