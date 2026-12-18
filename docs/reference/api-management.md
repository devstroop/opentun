# Management API reference

Thin-edge and origin expose HTTP management surfaces. All endpoints accept/return JSON unless noted.

## Edge (`opentun-edge`)

Base URL: `http(s)://<admin-listen>` (default `http://127.0.0.1:17842`). Served on Edge's dedicated admin/control listener (separate from the public `:443` eyeball listener).

### Probes & observability (root)

| Method | Path | Description |
|---|---|---|
| GET | `/healthz` | Liveness. Returns `ok`. |
| GET | `/readyz` | Readiness (`503` when cordoned). |
| GET | `/status` | Cordon/draining status (JSON). |
| GET | `/metrics` | Prometheus metrics. |

### Control-Plane Agent API (`/_edge/v1/*`)

All `/_edge/v1/*` routes enforce `--admin-token` (`Authorization: Bearer` or `x-admin-token`). When no `--admin-token` is configured, only loopback binds are allowed without a token; non-loopback binds reject requests unless `--admin-token` is set. Optional transport-level TLS/mTLS (`--admin-cert`, `--admin-key`, `--admin-ca`) can be enabled on the dedicated admin listener in addition to token auth, and does not replace `--admin-token` on non-loopback binds.

| Method | Path | Description |
|---|---|---|
| POST | `/_edge/v1/sync` | Single control-plane sync endpoint. Accepts `{ "snapshot"?: EdgeSnapshot }`, verifies and applies `snapshot` if present (enforcing signed-snapshot fail-closed rules and monotonic version gating), and returns `{ status, tunnels, connections, peers }` in a single response. |
| POST | `/_edge/v1/cordon` | Set edge cordon state (`{ "cordoned": bool }`). |
| POST | `/_edge/v1/drain` | Drain the edge or a single tunnel (`{ "draining": bool, "tunnel_id"?: string }`). |
| POST/PUT/PATCH/DELETE | `/_edge/v1/hostname-mappings` | Direct hostname upsert/removal (used by `opentun-k8s` / direct push). |

Deprecated `/admin/*` aliases on Edge (`/admin/status`, `/admin/tunnels`, `/admin/connections`, `/admin/peers`, `/admin/snapshot`, `/admin/cordon`, `/admin/drain`, `/admin/hostname-mappings`) are retained temporarily for mixed-version upgrades; Control Plane's own operator API lives under `/admin/*` on `opentun-control`.

## Origin (`opentun-origin`)

Base URL: `http://<management-listen>` (default `http://127.0.0.1:20241`).

| Method | Path | Aliases | Description |
|---|---|---|---|
| GET/HEAD | `/ping` | — | Liveness. |
| GET | `/health`, `/healthz` | — | Health. |
| GET | `/host_details` | `/host-details`, `/hostdetails`, `/details` | Host details. |
| GET (WS) | `/logs` | — | Log stream (WebSocket). |
| GET | `/metrics` | — | Prometheus metrics. |
| GET | `/ingress` | `/ingress_table` | Ingress table. |
| GET | `/connections` | `/conn_tracker`, `/connection_tracker`, `/tracker` | Connection tracker. |
| GET | `/config` | `/configuration` | Effective config. |
| GET | `/ready`, `/readyz` | — | Readiness. |
| GET | `/reload` | `/reload_status`, `/reload-status` | Reload status. |
| GET | `/diagnostic/bundle` | `/diagnostics/bundle`, `/diagnostic_bundle`, `/diagnostic`, `/bundle` | Diagnostic bundle. |
| GET | `/debug/pprof/` | (only if diagnostics enabled) | pprof index. |
| GET | `/debug/pprof/heap` | (only if diagnostics enabled) | Heap profile. |
| GET | `/debug/pprof/goroutine` | (only if diagnostics enabled) | Goroutine profile. |

## Control plane

See [api-control-plane.md](api-control-plane.md).
