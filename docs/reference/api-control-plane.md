# Control plane API reference

Base URL: `http://<admin-listen>` (default `http://127.0.0.1:17840`).

This `/api/v1/*` surface (with deprecated `/admin/*` aliases) is owned by `opentun-control` for operators, automation, and the Control UI. Edge PoPs expose a separate Control-Plane Agent API under `/_edge/v1/*` on their dedicated admin listener (see [api-management.md](api-management.md)), which `opentun-control` calls via `POST /_edge/v1/sync`, `POST /_edge/v1/cordon`, and `POST /_edge/v1/drain`.

Most `/api/v1/*` endpoints require an admin token (see `--admin-token`). Loopback requests may be allowed without a token when `--admin-token` is unset and the listener is bound to a loopback address.

## Control UI (SPA routes — HTML only)

| Method | Paths | Description |
|---|---|---|
| GET | `/`, `/ui`, `/overview`, `/tunnels`, `/edges`, `/routing`, `/tenants`, `/audit`, `/system` | Serves the embedded Control UI single-page application (`text/html`). |

## Probes & observability (root)

| Method | Path | Aliases | Description |
|---|---|---|---|
| GET | `/healthz` | `/health` | Health and basic runtime summary. |
| GET | `/readyz` | `/ready` | Readiness (`503` when cordoned or draining). |
| GET | `/metrics` | — | Prometheus metrics. |
| GET | `/version` | — | Control binary version. |
| GET | `/ping` | — | Liveness check (`OK`). |

## Canonical Control API (`/api/v1/*`)

### Tunnels & connections

| Method | Path | Description |
|---|---|---|
| GET | `/api/v1/tunnels` | List active, provisioned, and edge-aggregated tunnels. |
| POST | `/api/v1/tunnels` | Provision a new tunnel and one-time origin token. |
| POST | `/api/v1/tunnels/{id}/drain` | Mark a tunnel as draining. |
| GET | `/api/v1/connections` | List active origin connections. |
| GET | `/api/v1/local-configuration` | Return stored local tunnel configurations. |

### Routing

| Method | Path | Description |
|---|---|---|
| GET | `/api/v1/hostname-mappings` | List registered hostname-to-tunnel mappings. |
| POST/PUT/PATCH/DELETE | `/api/v1/hostname-mappings` | Upsert, replace, or remove hostname mappings. |

### Edges (PoP management)

| Method | Path | Description |
|---|---|---|
| GET | `/api/v1/edges` | List registered edge PoPs. |
| POST | `/api/v1/edges` | Register a new edge PoP. |
| GET | `/api/v1/edges/{id}` | Inspect edge PoP detail and live connections. |
| PATCH | `/api/v1/edges/{id}` | Update edge PoP configuration. |
| DELETE | `/api/v1/edges/{id}` | Remove an edge PoP from Control. |
| POST | `/api/v1/edges/{id}/cordon` | Cordon or uncordon an edge PoP. |
| POST | `/api/v1/edges/{id}/drain` | Drain an edge PoP. |
| POST | `/api/v1/edges/{id}/sync` | Trigger an immediate snapshot sync and status poll. |
| POST | `/api/v1/edges/{id}/discover` | Discover mesh peers reported by the edge PoP. |

### Tenants, usage & system

| Method | Path | Description |
|---|---|---|
| GET | `/api/v1/tenants` | List tenants and per-tenant tunnel/connection counts. |
| GET | `/api/v1/usage` | Usage summary by tenant. |
| GET | `/api/v1/registry` | Registry snapshot and connection count. |
| GET/POST | `/api/v1/cordon` | Read or update control-plane cordon status. |
| GET | `/api/v1/audit` | Query audit log entries (`?limit=N`). |
| GET | `/api/v1/diagnostics/bundle` | Download diagnostic bundle JSON. |

### Realtime

| Method | Path | Description |
|---|---|---|
| GET (WS) | `/api/v1/ws` | Control WebSocket stream. |

## Deprecated aliases

All `/api/v1/*` endpoints are temporarily mirrored under `/admin/*` (plus `/admin/local_configuration`) for backward compatibility (including the k8s controller's `/admin/hostname-mappings` pushes until migrated). Successful (`2xx`) and WebSocket upgrade (`101`) responses from `/admin/*` emit a server warning log and include `Deprecation: true` and `Link: </api/v1/...>; rel="successor-version"` response headers; error responses (`401`, `404`, etc.) do not. Migrate clients to `/api/v1/*` before `/admin/*` is removed in a future release.
