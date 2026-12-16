# Management API reference

Thin-edge and origin expose HTTP management surfaces. All endpoints accept/return JSON unless noted.

## Edge (`opentun-edge`)

Base URL: `http://<admin-listen>` (default `http://127.0.0.1:20242`).

| Method | Path | Description |
|---|---|---|
| GET | `/healthz` | Liveness. Returns `ok`. |
| GET | `/readyz` | Readiness. |
| GET | `/status` | Cordon/draining status (JSON). |
| GET | `/metrics` | Prometheus metrics. |

The edge is intentionally thin: health, readiness, status, metrics, and internal hostname-mapping sync (`/admin/hostname-mappings`, token/loopback protected).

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
