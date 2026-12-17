# System requirements

Supported platforms, runtime prerequisites, and baseline resource sizing for `opentun`.

## Supported platforms

Release artifacts are built for:

| OS | Architectures | Notes |
| :--- | :--- | :--- |
| Linux | `x86_64`, `aarch64` | Full support including L3 `TUN` (`CAP_NET_ADMIN` / root). |
| macOS | `x86_64`, `aarch64` | Full support including L3 `utun` (requires `root` / `sudo`). |
| Windows | `x86_64` | Tunnel/proxy binaries supported; L3 TUN (Wintun) is tracked in issue #9. |

## Build requirements (from source)

- **Rust toolchain**: `1.100+` (`rust-version = "1.100"` in `Cargo.toml`).
- **Build tools**: C compiler/linker and standard OS build headers (for `aws-lc-rs` / `ring` / native TLS dependencies).

## Runtime & OS tuning

- **File descriptors (`nofile`)**: Raise `LimitNOFILE` to at least `65535` on `opentun-edge`, `opentun-origin`, and `opentun-control` hosts (the provided systemd units set `LimitNOFILE=65535`).
- **UDP socket buffers (QUIC)**: On Linux `opentun-edge` and `opentun-origin` hosts handling high-throughput QUIC traffic, raise kernel UDP buffer limits (for example `sysctl -w net.core.rmem_max=7500000 net.core.wmem_max=7500000`).
- **Privileged ports (`< 1024`)**: To bind `opentun-edge` directly to `80` or `443` as a non-root user on Linux, grant `CAP_NET_BIND_SERVICE` (`setcap cap_net_bind_service=+ep` or `AmbientCapabilities=CAP_NET_BIND_SERVICE` in systemd).
- **L3 TUN privileges**: Enabling `OPENTUN_L3_ENABLED=1` requires `CAP_NET_ADMIN` (Linux) or `root` (Linux/macOS) to create `tun-opentun` / `utun` interfaces.
- **Memory & payload bounds**:
  - `FrameCodec` caps frames at `MAX_FRAME_SIZE` (`16 MiB`).
  - UDP / L3 datagrams are bounded by `MAX_DATAGRAM` (`1200 B`).
  - Active streams are bounded by `StreamLimiter` and `max_connections`.

## Firewall & network rules

- **`opentun-edge`**: Allow inbound TCP and UDP on the tunnel/eyeball listener (`7844`, or `80`/`443` in production); keep the admin/metrics port (`17842`) bound to loopback or restricted to internal monitoring networks.
- **`opentun-control`**: Restrict the Admin/Control API (`17840`) and `ControlSync` port (`17841`) to trusted operators, `opentun-edge` PoPs, and `opentun-k8s`.
- **`opentun-origin` & `opentun-client`**: Require **zero inbound ports**; allow outbound UDP/TCP (`7844` / `443`) to `opentun-edge`.

## Baseline host sizing

Exact capacity depends on concurrent connections, TLS termination, and throughput:

| Role | Minimum (dev / small PoP) | Recommended (production) | Network / Ports |
| :--- | :--- | :--- | :--- |
| `opentun-control` | 1 vCPU, 512 MiB RAM | 2+ vCPU, 1–2 GiB RAM | Admin/Control API (`17840`), outbound/internal mTLS `ControlSync` (`17841`). |
| `opentun-edge` | 1 vCPU, 512 MiB RAM | 2–4+ vCPU, 1–4 GiB RAM | Public/tunnel listener (`7844` or `443`), admin/health (`17842`). |
| `opentun-origin` | 1 vCPU, 256 MiB RAM | 1–2+ vCPU, 512 MiB–2 GiB RAM | **Zero inbound ports** (outbound to edge); local management (`20241`). |
| `opentun-client` | 1 vCPU, 128 MiB RAM | 1+ vCPU, 256 MiB RAM | **Zero inbound ports** (outbound to edge). |
| `opentun-k8s` | 0.25 vCPU, 128 MiB RAM | 0.5 vCPU, 256 MiB RAM | Read access to Kubernetes `Ingress` API + HTTP access to `opentun-control`. |
