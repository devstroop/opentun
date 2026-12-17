# First deployment (single PoP)

This tutorial walks through a production-ish single point of presence with real TLS.

## Prerequisites

- A host with a public IP and a domain (see [system requirements](../reference/system-requirements.md)).
- TLS certificates (or ACME via `opentun-control`; see [TLS and certificates](../how-to/tls-and-certificates.md)).
- Rust toolchain (`1.100+`) or release binaries.

## 1. Build

```sh
cargo build --workspace --release
```

## 2. Configure edge

`/etc/opentun/edge.toml`:

```toml
listen = "0.0.0.0:7844"
domain = "edge.example.com"
service_token_hash = "$argon2id$..."   # pre-hashed
dev_mode = false
cert_path = "/etc/opentun/certs/edge.crt"
key_path = "/etc/opentun/certs/edge.key"
```

## 3. Configure origin

`/etc/opentun/origin.toml`:

```toml
edge_url = "edge.example.com:7844"
account_tag = "prod"
tunnel_secret = "..."   # or use service token
ha_connections = 4
dev_mode = false
cert_path = "/etc/opentun/certs/origin.crt"
key_path = "/etc/opentun/certs/origin.key"
ca_path = "/etc/opentun/certs/ca.crt"
```

## 4. Run

```sh
opentun-control --admin-listen 0.0.0.0:17840
opentun-edge --config /etc/opentun/edge.toml
opentun-origin --config /etc/opentun/origin.toml
```

Or via systemd (see [deploy-systemd.md](../how-to/deploy-systemd.md)).

## 5. Verify

- Edge: `curl http://127.0.0.1:17842/healthz`
- Origin management: `curl http://127.0.0.1:20241/healthz`
- Metrics: scrape `/metrics`.

## Next steps

- [TLS and certificates](../how-to/tls-and-certificates.md)
- [Observability](../how-to/observability.md)
- [Multi-PoP mesh](../how-to/multi-pop-mesh.md)
