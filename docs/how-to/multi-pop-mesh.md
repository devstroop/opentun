# Multi-PoP mesh

## Control plane

A single `opentun-control` instance signs and fans out an authoritative `EdgeSnapshot`
(routes, policy, revocations, cordon/drain) to all thin edges over outbound mTLS `ControlSync`.

```sh
opentun-control --admin-listen 127.0.0.1:17840
```

## Edge mesh

Each thin edge keeps local origin registrations plus a peer PoP directory. When an eyeball
arrives at PoP A for a tunnel registered only on PoP B, PoP A forwards across edge-to-edge
mesh transport with hop/loop guards.

## Kubernetes

`opentun-k8s` (or the controller embedded in `opentun-control` via `--k8s`) watches
`Ingress` resources annotated with `opentun.io/tunnel-id` and reconciles hostname→tunnel
mappings. See [deploy-kubernetes.md](deploy-kubernetes.md).

## Deployment topologies

- Control plane: isolated network, edges dial outbound.
- Thin edges: behind anycast/DNS/L4, cached routes keep forwarding if control is down.
- Origins/clients: HA fleets, zero inbound ports.
