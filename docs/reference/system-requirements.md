# System requirements

Recommended baseline hardware, operating system, kernel, and network requirements for running `opentun` components. Values below are starting guidelines; actual capacity depends on concurrent tunnels, request rate, payload sizes, and whether TLS termination is enabled on the edge.

## Hardware sizing (recommended baselines)

| Role | Dev / Lab | Small Production | High-Throughput Edge |
|---|---|---|---|
| `opentun-edge` | 1 vCPU, 512 MB RAM | 2–4 vCPU, 2–4 GB RAM | 8+ vCPU, 8+ GB RAM, 10 Gbps+ NIC |
| `opentun-control` | 1 vCPU, 256 MB RAM | 2 vCPU, 1–2 GB RAM | 2–4 vCPU, 2–4 GB RAM |
| `opentun-origin` | 1 vCPU, 128 MB RAM | 1–2 vCPU, 256–512 MB RAM | 2–4 vCPU, 512 MB–1 GB RAM |
| `opentun-client` | 1 vCPU, 128 MB RAM | 1–2 vCPU, 256–512 MB RAM | 2 vCPU, 512 MB RAM |

- **CPU:** Prefer CPUs with hardware cryptographic acceleration (`AES-NI` on `x86_64`, `ARMv8 Crypto` on `aarch64`) for TLS (`rustls` / `aws-lc-rs`) and QUIC encryption on `opentun-edge` and `opentun-origin`.
- **Memory:** Size RAM for active connection buffers and `stream_limiter` concurrency limits.
- **Storage:** Minimal for `opentun-edge`, `opentun-origin`, and `opentun-client`. Allocate persistent disk space on `opentun-control` if file-backed audit logging is enabled, and on edge nodes for TLS certificates/ACME state.

## Supported platforms

| Component | Supported OS / Architecture | Notes |
|---|---|---|
| `opentun-edge`, `opentun-control` | Linux (`x86_64`, `aarch64`) | Container images use `debian:trixie-slim` |
| `opentun-origin`, `opentun-client` | Linux (`x86_64`, `aarch64`), macOS | L3 TUN mode requires platform TUN driver privileges |

## OS, kernel, and capabilities

- **Privileged ports (`< 1024`):** Binding HTTP/HTTPS eyeball listeners on `80`/`443` as a non-root user requires `CAP_NET_BIND_SERVICE` (via `setcap cap_net_bind_service=+ep` on the binary, systemd `AmbientCapabilities=CAP_NET_BIND_SERVICE`, or Kubernetes `securityContext.capabilities.add: ["NET_BIND_SERVICE"]`).
- **L3 TUN mode (`opentun-client` / `opentun-origin`):** Requires `/dev/net/tun` and `CAP_NET_ADMIN` (or `root` / `sudo`) on Linux; see [L3 TUN](../how-to/l3-tun.md).
- **File descriptors:** Raise `ulimit -n` (e.g., `LimitNOFILE=65536` in systemd) on busy `opentun-edge` and `opentun-origin` hosts to avoid socket exhaustion.
- **QUIC / UDP socket buffers (production edge):** Increase kernel UDP buffer ceilings when handling high-concurrency QUIC traffic:

```sh
sysctl -w net.core.rmem_max=2500000
sysctl -w net.core.wmem_max=2500000
```

## Network and firewall

- **Edge tunnel listener:** Allow **both UDP and TCP** on the configured edge tunnel port (default `4433` unless overridden) so QUIC (`UDP`) works with `TCP` (`H2`/`Yamux`) fallback when UDP is blocked by upstream firewalls.
- **Eyeball / ingress:** Allow inbound TCP on configured eyeball HTTP/HTTPS listener ports.
- **Admin / management / sync:** Restrict `opentun-control` and `opentun-edge` admin/metrics/sync endpoints to loopback, private networks, or authenticated/mTLS callers.
- **DNS & TLS:** Production deployments require valid DNS records for edge/eyeball hostnames and trusted TLS certificates (see [TLS and certificates](../how-to/tls-and-certificates.md)).

## Build and runtime dependencies

- **Building from source:** Rust toolchain `1.100+` (`edition = 2021`, as declared in `Cargo.toml`) and a C toolchain / CMake if building `aws-lc-rs` from source on platforms without prebuilt assembly.
- **Container deployments:** Docker Engine / Compose v2+ or Kubernetes (`1.24+` recommended) with `k8s/rbac.yaml` applied when using `opentun-k8s`.
