# 07 — Ecosystem Architecture Comparison (`opentun` vs `cloudflared` vs `Pangolin`)

![Ecosystem Comparison](./diagrams/07-ecosystem-comparison.svg)

## Side-by-Side Comparison

| Dimension | `opentun` (Rust) | `cloudflared` (Go) | `Pangolin / fosrl` (Go/TS) |
| :--- | :--- | :--- | :--- |
| **Control / Data Split** | Target `opentun-control` (private) + thin `opentun-edge` (lightweight edge nodes) | External CF Dash + External Anycast Edge | `Pangolin` (brain) + `Gerbil`/`Traefik` (VPS) |
| **Tunnel Transport** | QUIC + HTTP/2 + Yamux + WS (`transport/racing.rs`) | QUIC v3 + HTTP/2 + WS | WireGuard UDP (`Gerbil` ↔ `Newt` `netstack`) |
| **Firewall Traversal** | Multi-protocol fallback down to H2/WS | Multi-protocol fallback down to WS | UDP hole punching (`Gerbil` / `Olm`) |
| **Control RPC** | `postcard` `Envelope` (`FrameCodec`) + target `ControlSync` | Cap'n Proto (`tunnelrpc/`) | HTTP REST / Traefik dynamic config |
| **Edge L7/L4 Proxy** | Thin `hyper`/`axum` + `router.rs` + `tcp_edge` | External Cloudflare Anycast Edge | External Traefik + `Gerbil` SNI Proxy |
| **Zero-Trust Auth** | Argon2id + mTLS; Control IdP/RBAC → local Edge `ArcSwap` JWT enforcer | External Cloudflare Access / mTLS | `Badger` forward-auth + IdP/OIDC + RBAC |
| **L3 / Private Mesh** | TUN (`sid=0`), `ClientIpAllocator`, split-DNS | WARP TUN + split-DNS + CIDR routes | WireGuard overlay + `Olm` per-app VPN |
| **Multi-PoP & K8s** | Single `opentun-control` + `opentun-k8s` → control + `mesh.rs` | External Anycast + DNS SRV `edgediscovery` | Single/VPS `Gerbil` + Traefik deployment |
| **Diagnostics** | Central `AuditLog` + thin `/metrics`, Origin `/logs`/`pprof` | `diagnostic/` bundle + `overwatch/` + Prom | Pangolin Dashboard + `Gerbil` bandwidth API |

## Architectural Synthesis & Adoption Candidates
1. **Core `opentun` Differentiators**: Single-stack Rust workspace with target isolated `opentun-control` vs thin `opentun-edge` (lightweight footprint without multi-edge admin inconsistency), plus multi-protocol racing where WireGuard-only UDP is blocked.
2. **Patterns from `cloudflared`**: `edgediscovery` DNS SRV PoP selection ([#22](https://github.com/devstroop/opentun/issues/22)), `diagnostic` runtime bundle + `overwatch` watchdog ([#26](https://github.com/devstroop/opentun/issues/26)), 1-shot stream headers ([#21](https://github.com/devstroop/opentun/issues/21)).
3. **Patterns from `Pangolin (fosrl)`**: Decoupling Control Plane (`Pangolin`) from VPS Data Plane (`Gerbil`), `Badger`-style OIDC/IdP login & per-resource RBAC compiled in `opentun-control` ([#24](https://github.com/devstroop/opentun/issues/24)), automated ACME certs synced to edge `CertResolver` + SNI passthrough ([#23](https://github.com/devstroop/opentun/issues/23)), and `Olm`-style per-app client ACLs ([#25](https://github.com/devstroop/opentun/issues/25)).
