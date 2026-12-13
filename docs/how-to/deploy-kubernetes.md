# Kubernetes ingress controller (first slice)

opentun ships a minimal Kubernetes ingress controller in the `opentun-k8s` crate.
It watches `Ingress` resources and reconciles hostname-to-tunnel mappings into
`opentun-control`, which owns the authoritative `EdgeState` and fans the
resulting `EdgeSnapshot` deltas out to all thin `opentun-edge` PoPs (keeping
`kube`/`k8s-openapi` out of thin edge nodes). The controller can run embedded
in `opentun-control`:

```sh
opentun-control --k8s --kubeconfig ~/.kube/config --namespace opentun \
  --edge-admin-url http://control:20242 --edge-admin-token "$ADMIN_TOKEN"
```

or as the standalone `opentun-k8s` binary.
Eyeball HTTP traffic for those hostnames is then routed to the configured
tunnel.

## How mappings are derived

For each `Ingress` in the watched scope, the controller reads a tunnel id from an
annotation:

```yaml
metadata:
  annotations:
    opentun.io/tunnel-id: "0123456789abcdef0123456789abcdef"
```

The value must be a 32-character lowercase/uppercase hex string (16 bytes). Each
`spec.rules[].host` of that Ingress is mapped to that tunnel id. Ingresses
without the annotation (or with an invalid value) are ignored.

Optionally filter by ingress class with `K8sConfig.ingress_class`.

## Configuration

`K8sConfig` fields:

| Field | Type | Default | Description |
|---|---|---|---|
| `kubeconfig` | path (optional) | `None` | Path to kubeconfig. When unset, in-cluster/env inference is used. |
| `namespace` | string (optional) | `None` (all) | Namespace to watch. |
| `poll_interval` | duration | 30s | Polling interval between sync passes. |
| `annotation` | string | `opentun.io/tunnel-id` | Annotation key carrying the tunnel id. |
| `ingress_class` | string (optional) | `None` | Only process ingresses of this class. |

## RBAC

Apply `k8s/rbac.yaml` to grant the controller read access to ingresses:

```sh
kubectl apply -f k8s/rbac.yaml
```

## Limitations

- This is a first slice: it polls the API instead of using a watch stream, and
  only syncs hostname allowlist mappings. It does not create or update Ingress
  status, manage TLS, or provision tunnels.
- No cluster is available in CI; only unit tests for parsing/mapping run.
## Co-located controller

The controller can run embedded in `opentun-control`:

```sh
opentun-control --k8s --kubeconfig ~/.kube/config --namespace opentun \
  --edge-admin-url http://control:20242 --edge-admin-token "$ADMIN_TOKEN"
```

Flags mirror `K8sConfig`: `--kubeconfig`, `--namespace`, `--poll-seconds`,
`--ingress-class`, `--annotation`, `--edge-admin-url`, `--edge-admin-token`.

## Target ACLs

`OPENTUN_ALLOWED_TARGETS` takes precedence over other target allowlists for
client target validation.
