# Control plane API reference

Base URL: `http://<admin-listen>` (default `http://127.0.0.1:17840`).

This `/admin/*` surface is owned by `opentun-control` for operators, automation, and the Control UI. Edge PoPs expose a separate Control-Plane Agent API under `/_edge/v1/*` on their dedicated admin listener (see [api-management.md](api-management.md)), which `opentun-control` calls via `POST /_edge/v1/sync`, `POST /_edge/v1/cordon`, and `POST /_edge/v1/drain`.

Most endpoints require an admin token (see `--admin-token`). Loopback requests may be allowed depending on configuration.

## Health & status

| Method | Path | Aliases | Description |
|---|---|---|---|
| GET | `/ping` | — | Liveness. |
| GET | `/health`, `/healthz` | — | Health. |
| GET | `/ready` | — | Readiness. |
| GET | `/version` | — | Version. |
| GET | `/metrics` | — | Prometheus metrics. |

## Tunnels & connections

| Method | Path | Aliases | Description |
|---|---|---|---|
| GET | `/admin/tunnels` | `/tunnels`, `/api/tunnels`, `/api/v1/tunnels` | List tunnels. |
| POST | `/admin/tunnels/{id}/drain` | `/api/v1/tunnels/{id}/drain` | Drain a tunnel. |
| GET | `/admin/connections` | `/connections` | List connections. |
| GET | `/admin/registry` | `/registry`, `/status` | Registry status. |

## Configuration & tenants

| Method | Path | Aliases | Description |
|---|---|---|---|
| GET | `/admin/local-configuration` | `/admin/local_configuration`, `/local-configuration` | Local configuration. |
| GET | `/admin/tenants` | `/tenants`, `/api/tenants`, `/api/v1/tenants` | List tenants. |
| GET | `/admin/usage` | `/usage`, `/api/usage`, `/api/v1/usage` | Usage. |
| GET/POST | `/admin/cordon` | `/api/v1/cordon` | Cordon status / set. |

## Audit & diagnostics

| Method | Path | Aliases | Description |
|---|---|---|---|
| GET | `/admin/audit` | `/api/v1/audit` | Audit log. |
| GET | `/diagnostic/bundle` | `/diagnostics/bundle`, `/diagnostic_bundle`, `/diagnostic`, `/bundle` | Diagnostic bundle. |

## Hostname mappings & websocket

| Method | Path | Description |
|---|---|---|
| POST/PUT/PATCH/DELETE | `/admin/hostname-mappings` | Update hostname mappings (used by k8s controller). |
| GET (WS) | `/admin/ws`, `/ws` | Admin WebSocket. |
