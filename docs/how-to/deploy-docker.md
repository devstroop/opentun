# Deploy with Docker

opentun ships Dockerfiles per binary under `docker/` and a `docker-compose.yml`.

## Images

| Dockerfile | Binary | Exposed ports |
|---|---|---|
| `docker/Dockerfile.control` | `opentun-control` | 20242/tcp |
| `docker/Dockerfile.edge` | `opentun-edge` | 4433/tcp, 4433/udp |
| `docker/Dockerfile.origin` | `opentun-origin` | — |
| `docker/Dockerfile.client` | `opentun-client` | — |

All images use a multi-stage build (`rust:slim-trixie` builder, `debian:trixie-slim` runtime) and run as the `opentun` system user.

## Compose

```sh
docker compose -f docker/docker-compose.yml up --build
```

The compose file mounts example configs from `examples/*.toml` into `/etc/opentun/*.toml` and starts control, edge, origin, and client.
Origin and client override `edge_url` to the `edge` service name so they reach the edge container.

Edge admin listens on 20242 in-container and is published as 20243 on the host to avoid clashing with control's 20242.

## Configuration

Pass a config file via volume mount and `--config`, or override with CLI flags in `command:`. Environment variables prefixed `OPENTUN_*` are also honored (see configuration reference).

## Dynamic public ports (opt-in)

When an Origin Connector has no configured hostname (or exposes raw TCP), the
edge can allocate a dedicated public TCP port from a bounded pool. Enable with:

```
--public-port-range 22000-22999
```

The pool defaults to `22000-22999` when the flag is given without explicit
bounds and is disabled by default.

Deployment modes:

- `network_mode: host` on the edge service (simplest, no NAT).
- Or publish a bounded slice, e.g. `22000-22099:22000-22099`, to avoid
  excessive `docker-proxy` / NAT rules.

Dynamic endpoints serve plain HTTP or raw TCP only (no browser-trusted HTTPS).
