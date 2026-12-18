# Deploy a cluster (control plane + multi-PoP edge)

A cluster deployment separates `opentun-control` from multiple regional `opentun-edge` Points of Presence (PoPs). Edges dial outbound to the control plane over mTLS (`ControlSync`) and forward cross-PoP traffic over the edge-to-edge mesh when an origin is connected to a different PoP (see [Multi-PoP mesh](multi-pop-mesh.md)).

## Topology

```text
                        ┌─────────────────────────────┐
                        │       opentun-control       │
                        │  admin + ControlSync mTLS   │
                        └──────────────▲──────────────┘
                                       │ outbound mTLS (17841)
                 ┌─────────────────────┴─────────────────────┐
                 ▼                                           ▼
     ┌───────────────────────┐                   ┌───────────────────────┐
     │  opentun-edge (pop-a) │◀─── edge mesh ───▶│  opentun-edge (pop-b) │
     └───────────▲───────────┘                   └───────────▲───────────┘
                 │ 7844 (UDP/TCP)                            │ 7844 (UDP/TCP)
          opentun-origin                              opentun-origin
```

## DNS records

Assign each PoP a regional record for origin/client targeting, plus a shared round-robin or GeoDNS record for eyeball traffic:

| Name | Type | Target | Proxy mode |
|---|---|---|---|
| `region-a-edge.example.com` | `A` / `AAAA` | `<pop-a-ip>` | DNS-only |
| `region-b-edge.example.com` | `A` / `AAAA` | `<pop-b-ip>` | DNS-only |
| `edge.example.com` | `A` / `AAAA` | `<pop-a-ip>`, `<pop-b-ip>` | DNS-only |
| `control.example.com` *(optional)* | `CNAME` | `edge.example.com` | DNS-only (omit if admin access is VPN/SSH-only) |
| `*.example.com` | `CNAME` | `edge.example.com` | DNS-only |

> Keep edge records in **DNS-only** mode so port `7844` (QUIC UDP and TCP fallback) and any raw TCP ports remain directly reachable.

## Ports

| Node | Port | Exposure | Purpose |
|---|---|---|---|
| Control | `17840/tcp` | Loopback or private | Admin API & UI |
| Control | `17841/tcp` | Private / PoP allowlist | `ControlSync` mTLS listener |
| Edge PoPs | `80/tcp`, `443/tcp` | Public | HTTP/HTTPS eyeball ingress |
| Edge PoPs | `7844/udp` | Public | Origin and client tunnel endpoint (QUIC, default) |
| Edge PoPs | `7844/tcp` | Public | Origin and client tunnel endpoint (HTTP/2 & yamux fallback) |
| Edge PoPs | `17842/tcp` | Loopback or private | Edge health, status & Prometheus metrics |

## 1. Start the control plane

Bind `ControlSync` to a private or VPN interface (such as `10.0.0.1:17841`) rather than `0.0.0.0`, and restrict access to your edge PoP IPs:

```sh
opentun-control \
  --admin-listen 127.0.0.1:17840 \
  --admin-token "<admin-token>" \
  --sync-listen <control-private-ip>:17841 \
  --sync-ca /etc/opentun/sync-ca.pem \
  --sync-cert /etc/opentun/control-sync.pem \
  --sync-key /etc/opentun/control-sync-key.pem \
  --sync-signing-key "<64-hex-signing-key>"
```

## 2. Configure and start each edge PoP

Give each PoP a distinct `--pop-id` and list all other peer PoPs in `/etc/opentun/edge.toml` so cross-PoP routing can forward requests when an origin is attached to another PoP (for example, in a 3-PoP cluster, `region-a` lists `region-b` and `region-c`):

```toml
pop_id = "region-a"
peers = ["<pop-b-ip>:7844", "<pop-c-ip>:7844"]

# Initial TLS certificates (required in production builds without dev-tls)
cert_path = "/etc/opentun/eyeball.pem"
key_path = "/etc/opentun/eyeball-key.pem"
origin_cert_path = "/etc/opentun/origin.pem"
origin_key_path = "/etc/opentun/origin-key.pem"
```

`opentun-edge` reads `peers` from `edge.toml` at startup (`ControlSync` does not distribute peer lists). When adding or removing a PoP, update `edge.toml` and perform a rolling restart across existing PoPs (add new peers before shifting DNS traffic to them; drain and remove in reverse order).

> **ACME in multi-PoP clusters:** Official release binaries include ACME (`--features production`), while default source builds omit it (build with `--features acme` or `--no-default-features --features production`). **Do not use `HTTP-01`** with a shared round-robin/GeoDNS `edge.example.com` record — port `80` validation requests can hit a PoP that did not initiate the order. Use `DNS-01` or distribute shared certificates via `--certs-dir` (see [TLS and certificates](tls-and-certificates.md)). Production builds without `dev-tls` require an initial certificate (`cert_path`/`key_path` or `certs_dir`) at startup even when ACME is enabled.

When using a 64-character hex signing key, pass it via `OPENTUN_CONTROL_SYNC_SIGNING_KEY_HEX` so `opentun-edge` hex-decodes it to match `opentun-control --sync-signing-key`:

```sh
OPENTUN_CONTROL_SYNC_SIGNING_KEY_HEX="<64-hex-signing-key>" \
opentun-edge \
  --pop-id region-a \
  --listen 0.0.0.0:7844 \
  --eyeball-http-listen 0.0.0.0:80 \
  --eyeball-listen 0.0.0.0:443 \
  --always-use-https \
  --service-token "<service-token>" \
  --cert-path /etc/opentun/eyeball.pem \
  --key-path /etc/opentun/eyeball-key.pem \
  --origin-cert /etc/opentun/origin.pem \
  --origin-key /etc/opentun/origin-key.pem \
  --control-sync-endpoint <control-private-ip>:17841 \
  --control-sync-ca /etc/opentun/sync-ca.pem \
  --control-sync-cert /etc/opentun/edge-sync.pem \
  --control-sync-key /etc/opentun/edge-sync-key.pem \
  --config /etc/opentun/edge.toml
```

## 3. Connect origins to one or more PoPs

Origins can connect to a regional PoP (`region-a-edge.example.com:7844`) or to the shared `edge.example.com:7844` endpoint.

## 4. Expose the Control Admin UI (optional)

Because `opentun-control` keeps `--admin-listen` on `127.0.0.1:17840` on the dedicated control host, avoid exposing port `17840` directly on the public network. Choose one of two patterns:

- **Private access only:** Reach `127.0.0.1:17840` over a private VPN or SSH tunnel to the control host.
- **Public HTTPS via an origin tunnel:** Run `opentun-origin` on the control host dialing outbound to your edge PoPs (`edge.example.com:7844`) and forwarding to loopback:

```sh
opentun-origin \
  --edge edge.example.com:7844 \
  --service-token "<service-token>" \
  --ca /etc/opentun/origin-ca.pem \
  --url http://127.0.0.1:17840 \
  --hostname control.example.com
```

Pass `--ca` (or `--pinned-cert`) for the CA that signed the edge's `:7844` Origin Tunnel certificate (`--origin-cert` when configured, or the initial edge certificate otherwise — independent of eyeball `:443` ACME certs); omit `--ca` only if `:7844` presents a publicly trusted certificate. Edge terminates public HTTPS (and any configured OIDC/RBAC policies) for `control.example.com`, while `opentun-control` continues to enforce `--admin-token`.

## 5. Verify

- On the control host, check `http://127.0.0.1:17840/healthz` and query `/admin/tunnels` with `Authorization: Bearer <admin-token>` (required when `--admin-token` is set).
- On each edge PoP, check `http://127.0.0.1:17842/healthz` (and `/readyz` / `/status`), and request `/cdn-cgi/trace` over HTTPS on each regional hostname to confirm the responding `--pop-id`.
- To verify cross-PoP forwarding, send an HTTPS request to a published tunnel hostname on one PoP while its `opentun-origin` is connected only to a different PoP.
