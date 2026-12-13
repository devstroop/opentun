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
