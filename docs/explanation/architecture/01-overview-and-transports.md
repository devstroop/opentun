# 01 — System Overview & Transport Stack

![Overview & Topology](./diagrams/01-overview-topology.svg)

## 1. Core Topology (Thin Edge + Decoupled Control + Outbound-Only Origin)

`opentun-origin` runs inside a private network or behind CGNAT with **zero inbound ports** and maintains persistent outbound connections to lightweight `opentun-edge` PoPs. Eyeballs and `opentun-client` connect to `opentun-edge`, which authenticates locally, resolves hostnames via `router.rs`, and forwards traffic back through the established tunnel.

- **Control / Data Plane Split (Target)**: Management APIs (`admin.rs`), tenant/token authority, OIDC/RBAC/ACME, `AuditLog`, and Kubernetes sync (`opentun-k8s`) move out of `opentun-edge` into **`opentun-control`** (`crates/control`), allowing control infrastructure to remain isolated while thin `opentun-edge` binaries run on lightweight edge nodes without multi-edge admin inconsistency.

```mermaid
flowchart LR
  Eyeball["Public Eyeball (HTTP/WS/TLS)"] --> Edge["Thin opentun-edge<br/>eyeball.rs + router.rs + tcp_edge.rs + ArcSwap Policy Cache"]
  Client["opentun-client<br/>TCP / SOCKS5 / Bastion / L3 TUN"] --> Edge
  Control["opentun-control<br/>Admin API · OIDC/RBAC · ACME · K8s Sync · AuditLog"] <-.->|"Outbound mTLS ControlSync<br/>(Signed EdgeSnapshot ↔ Telemetry)"| Edge
  Edge <-->|"Outbound Tunnel<br/>QUIC / H2 / Yamux / WS"| FW["Firewall / NAT<br/>Inbound Ports: NONE"]
  FW <--> Origin["opentun-origin<br/>OriginSupervisor + proxy.rs"]
  Origin --> Upstream["Private Services<br/>http:// · tcp:// · udp://"]
```

## 2. Layered Protocol & Transport Stack

| Layer | Responsibility | Crate / Module |
| :--- | :--- | :--- |
| **L4: Application & Proxy** | HTTP/1.1 & HTTP/2, WebSocket, TCP Bastion, SOCKS5, HTTP CONNECT, UDP sessions, L3 IP/ICMP | `crates/edge/src/{eyeball,tcp_edge,lib}.rs`, `crates/origin/src/proxy.rs` |
| **L3: Wire Framing & RPC** | `FrameCodec` (4B BE len, 16 MiB max) + `postcard` `Envelope`; `[session_id: u64 BE][payload]` datagrams | `crates/proto/src/{lib,packet,validation}.rs` |
| **L2: `TunnelTransport`** | `QuinnTransport` (QUIC + datagrams) → `Http2Transport` (ALPN/CONNECT) → `YamuxTransport` (TLS+TCP) → WebSocket; raced via `transport/racing.rs` | `crates/core/src/transport/{mod,quic,http2,yamux,racing}.rs` |
| **L1: Security & Telemetry** | `rustls` + aws-lc-rs (ML-KEM, always enabled), Argon2id, mTLS, JWT policy, `CircuitBreaker`, `StreamLimiter`, Prometheus | `crates/core/src/{tls,auth,jwt,circuit_breaker,backpressure,metrics}.rs` |

### Transport Fallback Racing (`crates/core/src/transport/racing.rs`)
`OriginConnection` and `opentun-client` can race/fall back across ordered transport candidates (`quic://` → `h2://` / `https://` → `tcp://` Yamux → `ws://`) when UDP/QUIC is blocked by strict firewalls.

## Related Open Issues
- [#1](https://github.com/devstroop/opentun/issues/1) — Unify `registry::EdgeState` and `tcp_edge::EdgeState`
- [#22](https://github.com/devstroop/opentun/issues/22) — DNS SRV edge discovery (`edgediscovery`)
