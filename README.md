# opentun

[![CI](https://github.com/devstroop/opentun/actions/workflows/ci.yml/badge.svg)](https://github.com/devstroop/opentun/actions/workflows/ci.yml) [![codecov](https://codecov.io/gh/devstroop/opentun/branch/master/graph/badge.svg)](https://codecov.io/gh/devstroop/opentun) [![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE) [![GitHub release](https://img.shields.io/github/v/release/devstroop/opentun)](https://github.com/devstroop/opentun/releases) [![Rust](https://img.shields.io/badge/rust-1.100%2B-orange)](https://www.rust-lang.org) [![Last commit](https://img.shields.io/github/last-commit/devstroop/opentun)](https://github.com/devstroop/opentun/commits/master)

A self-hosted Rust reverse-tunnel, L4/L7 proxy, and L3 private networking stack: **QUIC** (with **HTTP/2**, **Yamux/TLS**, and **WebSocket** fallback racing) connecting private **origin** daemons (`opentun-origin`), **edge** PoPs (`opentun-edge`), and access **clients** (`opentun-client`) without opening inbound firewall ports.

```mermaid
flowchart LR
  Eyeball["Public Eyeballs (HTTP/WS/TLS)"] --> Edge["Thin opentun-edge<br/>Router · Policy Enforcer · /healthz /readyz /metrics"]
  Client["opentun-client<br/>TCP · WebSocket · L3 TUN"] --> Edge
  Control["opentun-control<br/>Admin API · OIDC/RBAC · ACME · K8s Sync · AuditLog"] <-.->|"Outbound mTLS ControlSync<br/>(Signed EdgeSnapshot ↔ Telemetry)"| Edge
  Edge <-->|"Outbound Tunnel<br/>QUIC · H2 · Yamux · WS"| FW["Firewall / NAT<br/>Inbound Ports: NONE"]
  FW <--> Origin["opentun-origin<br/>HA Supervisor · Ingress · Proxy"]
  Origin --> Upstream["Private Services<br/>http:// · tcp:// · udp://"]
```

> Full visual overview: [01-overview-topology.svg](docs/explanation/architecture/diagrams/01-overview-topology.svg) · Complete guide: [Architecture Book](docs/explanation/architecture.md)

## Features

- **Multi-Transport Fallback Racing**: QUIC (`quinn`), HTTP/2 (`h2`), Yamux over TLS-over-TCP, and WebSocket (`transport/racing.rs`)
- **L4/L7 Proxy Modes**: HTTP/HTTPS edge termination, WebSocket, raw TCP, HTTP CONNECT, SOCKS5, Bastion, and UDP datagrams
- **L7 Ingress & Middleware**: `ArcSwap<IngressTable>` with host/wildcard/path/method matching, weighted tiers, active health checks, rate limiting, header rewrites, CORS, and JWT checks
- **L3 Private Routing & DNS**: Linux TUN / macOS `utun` (`sid=0`), `ClientIpAllocator`, longest-prefix IPv4/IPv6 CIDR routing, ICMP echo/TTL, split-DNS proxy, and Quick Tunnels (`--url`)
- **Zero-Trust Security**: ML-KEM post-quantum TLS (aws-lc-rs, when the installed provider supports it), rotatable mTLS, Argon2id auth, JWT policy engine (`policy.rs`), and multi-tenant isolation
- **Resilience & Operations**: Dynamic HA `ConnTracker`, `CircuitBreaker`, `StreamLimiter` backpressure, Prometheus metrics, and Kubernetes `Ingress` sync (`opentun-k8s`)
- **Control Plane**: Separate `opentun-control` binary owns the Admin Control API (`/admin/tunnels`, `/drain`, `/cordon`, `/audit`), tenant/token authority, OIDC/RBAC/ACME, centralized `AuditLog`, and K8s sync; thin `opentun-edge` keeps only `/healthz`, `/readyz`, and `/metrics`

## Workspace Crates

| Crate | Role |
| :--- | :--- |
| `opentun-proto` | `FrameCodec`, `postcard` `Envelope`, `MessageKind`, datagram & IP/ICMP packet codecs |
| `opentun-core` | Transports (`quinn`, `h2`, `yamux`, `racing`), TLS/PQ, auth, JWT, audit log, mesh, L3/TUN, metrics |
| `opentun-control` | Admin Control API, tenant/token authority, OIDC/RBAC/ACME, centralized `AuditLog`, K8s sync target, centralized management plane |
| `opentun-edge` | Thin data-plane forwarder: eyeball HTTP/WS listener, hostname `router`, TCP/SOCKS5/Bastion proxies, read-only policy enforcer, ControlSync client, `/healthz` `/readyz` `/metrics` |
| `opentun-origin` | `OriginSupervisor`, `OriginConnection`, `IngressTable` + L7 middleware, HTTP/TCP/UDP proxy, management API |
| `opentun-client` | Client CLI/library for TCP, WebSocket, and L3 TUN access |
| `opentun-k8s` | Standalone Kubernetes `Ingress` controller syncing routes to `opentun-control` |

## Documentation & Architecture Book

- [Architecture Index](docs/explanation/architecture.md)
  - [01 — System Overview & Transports](docs/explanation/architecture/01-overview-and-transports.md)
  - [02 — Control Plane, HA & Wire Protocol](docs/explanation/architecture/02-control-plane-and-ha.md)
  - [03 — Data Plane, Routing & L7 Ingress](docs/explanation/architecture/03-data-plane-and-ingress.md)
  - [04 — L3 Mesh, Split-DNS & Quick Tunnels](docs/explanation/architecture/04-l3-mesh-and-split-dns.md)
  - [05 — Multi-PoP Mesh & Kubernetes](docs/explanation/architecture/05-multipop-and-k8s.md)
  - [06 — Security, Resilience & Observability](docs/explanation/architecture/06-security-resilience-observability.md)
- [Quickstart](docs/tutorials/quickstart.md)
- [First deployment](docs/tutorials/first-deployment.md)
- [System requirements](docs/reference/system-requirements.md)
- [Configuration reference](docs/reference/configuration.md)
- [Deploy with Docker](docs/how-to/deploy-docker.md)
- [Deploy with systemd](docs/how-to/deploy-systemd.md)
- [Kubernetes deployment](docs/how-to/deploy-kubernetes.md)
- [TLS and certificates](docs/how-to/tls-and-certificates.md)
- [Observability](docs/how-to/observability.md)
- [Troubleshooting](docs/how-to/troubleshooting.md)
- [Examples](examples/README.md)

## Build & Test

```sh
cargo build --workspace
cargo test --workspace
```

## Run (Dev Mode)

```sh
# Edge
cargo run --bin opentun-edge -- --listen 0.0.0.0:4433 --dev-mode

# Origin
cargo run --bin opentun-origin -- --edge 127.0.0.1:4433 --dev-mode

# Client
cargo run --bin opentun-client -- --edge 127.0.0.1:4433 --target 127.0.0.1:8080
```

## Packaging

- Docker: `docker/` (includes `Dockerfile.control`, `Dockerfile.edge`, `Dockerfile.origin`, `Dockerfile.client`, and `docker-compose.yml` with an optional control dependency for edge)
- systemd: `systemd/` (`opentun-control.service`, `opentun-edge.service`, `opentun-origin.service`, `opentun-client.service`, `opentun-k8s.service`)
- Install script: `scripts/install.sh`
- Kubernetes: `k8s/`

## Release Artifacts

Tagged releases (`v*`) publish signed archives for Linux (x86_64, aarch64), macOS (x86_64, aarch64), and Windows (x86_64). Each archive contains `opentun-control`, `opentun-origin`, `opentun-edge`, `opentun-client`, and `opentun-k8s`, plus a `SHA256SUMS` file and a cosign-signed SBOM (`sbom.spdx.json`). Verify signatures with `cosign verify-blob`.

## License

Apache-2.0
