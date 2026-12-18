# Documentation index

opentun documentation is organized following the [Diátaxis](https://diataxis.fr/) framework:
tutorials, how-to guides, reference, and explanation.

## Tutorials (learning-oriented)

- [Quickstart](tutorials/quickstart.md) — dev mode, quick tunnel, client.
- [First deployment](tutorials/first-deployment.md) — production-ish single PoP with real certs.

## How-to guides (task-oriented)

- [Deploy standalone](how-to/deploy-standalone.md)
- [Deploy a cluster](how-to/deploy-cluster.md)
- [Deploy with Docker](how-to/deploy-docker.md)
- [Deploy with systemd](how-to/deploy-systemd.md)
- [Deploy on Kubernetes](how-to/deploy-kubernetes.md)
- [TLS and certificates](how-to/tls-and-certificates.md)
- [Multi-PoP mesh](how-to/multi-pop-mesh.md)
- [Observability](how-to/observability.md)
- [L3 TUN](how-to/l3-tun.md)
- [Troubleshooting](how-to/troubleshooting.md)

## Reference (information-oriented)

- [System requirements](reference/system-requirements.md)
- [Configuration](reference/configuration.md)
- [CLI](reference/cli.md)
- [Control plane API](reference/api-control-plane.md)
- [Management API](reference/api-management.md)
- [Metrics](reference/metrics.md)
- [Wire protocol](reference/wire-protocol.md)

## Explanation (understanding-oriented)

- [Architecture book](explanation/architecture.md)
  - [01 — Overview & transports](explanation/architecture/01-overview-and-transports.md)
  - [02 — Control plane & HA](explanation/architecture/02-control-plane-and-ha.md)
  - [03 — Data plane & L7 ingress](explanation/architecture/03-data-plane-and-ingress.md)
  - [04 — L3 mesh, split-DNS & quick tunnels](explanation/architecture/04-l3-mesh-and-split-dns.md)
  - [05 — Multi-PoP mesh & Kubernetes](explanation/architecture/05-multipop-and-k8s.md)
  - [06 — Security, resilience & observability](explanation/architecture/06-security-resilience-observability.md)
- [Security model](explanation/security-model.md)

## Contributing

- [Contributing index](contributing/index.md)
