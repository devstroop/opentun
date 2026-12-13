# L3 TUN

opentun supports L3 private networking via TUN devices.

## Enable

Set the runtime gate and (optionally) config:

```sh
OPENTUN_L3_ENABLED=1 cargo run -p opentun-client -- --edge 127.0.0.1:4433 ...
```

Config keys: `l3_enabled`, `l3_cidr`, `l3_mtu` (origin/edge/client).

## Platform support

- Linux: `TUN`
- macOS: `utun`
- Windows: tracked (Wintun) — see issue #9

Requires privileges to create TUN devices.

## Split tunneling

`split_tunnel_allowed(ip, includes, excludes)` enforces include/exclude CIDRs. Longest-prefix routing in `crates/core/src/route.rs`.

## Split-DNS

`run_dns_proxy` intercepts queries for private domain suffixes and forwards others upstream.

## Quick tunnels

```sh
cargo run -p opentun-origin -- --edge 127.0.0.1:4433 --url http://127.0.0.1:3000 --dev-mode
```

Generates an ephemeral tunnel ID and public URL without pre-provisioned credentials.
