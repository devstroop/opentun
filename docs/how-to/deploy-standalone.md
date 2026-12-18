# Deploy standalone (single node)

A standalone deployment co-locates `opentun-control` and `opentun-edge` on a single host. The control plane binds only to loopback, while the edge node handles public TLS termination, eyeball ingress, and tunnel transport.

## Topology

```text
Eyeball / Browser ──(443/80)──▶ opentun-edge ──(tunnel)──▶ opentun-origin ──▶ local service
                                     │
                                     ├──(loopback mTLS)──▶ opentun-control (127.0.0.1:17841)
                                     ▲
Remote opentun-origin ──(7844)───────┘
```

## DNS records

Point the edge hostname and application subdomains to the host's public IP:

| Name | Type | Target | Proxy mode |
|---|---|---|---|
| `edge.example.com` | `A` / `AAAA` | `<server-ip>` | DNS-only |
| `control.example.com` | `CNAME` | `edge.example.com` | DNS-only |
| `*.example.com` | `CNAME` | `edge.example.com` | DNS-only |

> Keep DNS records in **DNS-only** mode. HTTP-only CDN proxies only forward ports `80`/`443` and block QUIC/TCP tunnel traffic on `7844` and raw TCP listeners.

## Ports

| Port | Component | Exposure | Purpose |
|---|---|---|---|
| `80/tcp` | `opentun-edge` | Public | HTTP ingress, HTTPS redirect, ACME `HTTP-01` |
| `443/tcp` | `opentun-edge` | Public | HTTPS eyeball ingress |
| `7844/udp` | `opentun-edge` | Public | Origin and client tunnel endpoint (QUIC, default) |
| `7844/tcp` | `opentun-edge` | Public | Origin and client tunnel endpoint (HTTP/2 & yamux fallback) |
| `17840/tcp` | `opentun-control` | `127.0.0.1` | Control admin API & UI |
| `17841/tcp` | `opentun-control` | `127.0.0.1` | `ControlSync` mTLS listener |
| `17842/tcp` | `opentun-edge` | `127.0.0.1` | Edge health, status & Prometheus metrics |

## 1. Start the control plane

Bind both the admin API and the `ControlSync` mTLS listener to loopback:

```sh
opentun-control \
  --admin-listen 127.0.0.1:17840 \
  --admin-token "<admin-token>" \
  --sync-listen 127.0.0.1:17841 \
  --sync-ca /etc/opentun/sync-ca.pem \
  --sync-cert /etc/opentun/control-sync.pem \
  --sync-key /etc/opentun/control-sync-key.pem \
  --sync-signing-key "<64-hex-signing-key>"
```

## 2. Start the edge node

Configure `opentun-edge` to bind public ports, connect to `opentun-control` over loopback mTLS, and terminate TLS (see [TLS and certificates](tls-and-certificates.md) for ACME or static/SNI certificate options).

> **ACME support:** Official release binaries are built with `--features production` (which includes `acme`). If you build `opentun-edge` from source, pass `--features acme` or `--no-default-features --features production` — default Cargo builds omit ACME. Production builds without `dev-tls` require an initial certificate (`--cert-path`/`--key-path` or `--certs-dir`, or the equivalent keys in `edge.toml`) at startup.

When using a 64-character hex signing key, pass it to `opentun-edge` via `OPENTUN_CONTROL_SYNC_SIGNING_KEY_HEX` so both binaries decode the same 32-byte key (`--control-sync-signing-key` treats its argument as raw UTF-8 bytes, whereas `opentun-control --sync-signing-key` hex-decodes even-length hex strings):

```sh
OPENTUN_CONTROL_SYNC_SIGNING_KEY_HEX="<64-hex-signing-key>" \
opentun-edge \
  --pop-id standalone \
  --listen 0.0.0.0:7844 \
  --eyeball-http-listen 0.0.0.0:80 \
  --eyeball-listen 0.0.0.0:443 \
  --always-use-https \
  --service-token "<service-token>" \
  --cert-path /etc/opentun/eyeball.pem \
  --key-path /etc/opentun/eyeball-key.pem \
  --origin-cert /etc/opentun/origin.pem \
  --origin-key /etc/opentun/origin-key.pem \
  --control-sync-endpoint 127.0.0.1:17841 \
  --control-sync-ca /etc/opentun/sync-ca.pem \
  --control-sync-cert /etc/opentun/edge-sync.pem \
  --control-sync-key /etc/opentun/edge-sync-key.pem \
  --config /etc/opentun/edge.toml
```

> `--always-use-https` redirects plain HTTP requests to HTTPS with `301`, while automatically exempting `/.well-known/acme-challenge/` so ACME `HTTP-01` validation continues to work.

## 3. Expose the Control Admin UI (optional)

Rather than exposing `127.0.0.1:17840` directly, publish `control.example.com` through a local `opentun-origin` pointing at the loopback admin listener:

```sh
opentun-origin \
  --edge edge.example.com:7844 \
  --service-token "<service-token>" \
  --ca /etc/opentun/origin-ca.pem \
  --url http://127.0.0.1:17840 \
  --hostname control.example.com
```

- Pass `--ca` (or `--pinned-cert`) for the CA that signed the edge's `:7844` Origin Tunnel certificate (`--origin-cert` when configured, or the initial edge certificate otherwise — independent of eyeball `:443` ACME certs). Omit `--ca` only if `:7844` presents a publicly trusted certificate.
- Always dial the hostname (`edge.example.com:7844`) rather than `127.0.0.1:7844` so TLS hostname verification matches the certificate SAN (public ACME certificates do not include `127.0.0.1` IP SANs).
- Edge terminates public HTTPS (and any configured OIDC/RBAC policies) for `control.example.com`, while `opentun-control` continues to enforce `--admin-token`.

## 4. Verify

```sh
curl -fsS http://127.0.0.1:17840/healthz
curl -fsS http://127.0.0.1:17842/healthz
curl -I https://control.example.com/
```

You can also check `/readyz` and `/status` on the edge admin listener (`127.0.0.1:17842`) and `/cdn-cgi/trace` on your edge HTTPS host to confirm TLS termination and the active `--pop-id`.
