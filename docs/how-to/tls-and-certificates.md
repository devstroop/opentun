# TLS and certificates

opentun uses `rustls` for TLS across three independent trust planes. Keeping these planes separate avoids mixing public CA certificates with internal mTLS credentials and prevents eyeball certificate reloads from disrupting origin tunnel trust.

## Trust planes

| Plane | Path | Purpose | Certificate source |
|---|---|---|---|
| **Eyeball TLS** | Client/Browser → Edge (`443`) | Public HTTPS termination | ACME (`HTTP-01` / `DNS-01`) or static/SNI certs (`--cert-path`, `--certs-dir`) |
| **ControlSync mTLS** | Edge → Control (`17841`) | Mutual auth & snapshot sync | Private/internal CA (`--sync-ca`, `--sync-cert`, `--sync-key`) |
| **Origin Tunnel TLS** | Origin → Edge (`7844`) | Encrypted tunnel transport | Dedicated `--origin-cert` / `--origin-key` (or initial edge cert) + `--ca` / `--pinned-cert` on origin |

### Do upstream services behind `opentun-origin` need public certificates?

No. `opentun-origin` establishes an encrypted tunnel to the edge and forwards traffic to your local or private upstream (such as `http://127.0.0.1:8080`). Public TLS is terminated at `opentun-edge`, so upstream services do not require public or CDN origin certificates.

## Static and SNI certificates

- **Edge (eyeball TLS):** `--cert-path` (`--cert`), `--key-path` (`--key`), `--certs-dir` (hot-reloaded SNI directory), `--ca-path` (`--ca`), `--tls-min-version` (`--tls_min`, `--min_tls_version`). (`--pinned-cert` is not an edge flag.)
- **Edge (origin tunnel TLS):** `--origin-cert-path` (`--origin-cert`) and `--origin-key-path` (`--origin-key`). Both must be set together to isolate `:7844` from eyeball cert reloads; when omitted, `:7844` loads the initial static/SNI cert once without hot-reload.
- **Control sync (mTLS):**
  - Control: `--sync-cert`, `--sync-key`, `--sync-ca`, `--sync-signing-key`
  - Edge: `--control-sync-cert`, `--control-sync-key`, `--control-sync-ca`, `--control-sync-signing-key` (or `OPENTUN_CONTROL_SYNC_SIGNING_KEY_HEX` for hex keys)
- **Origin:** `--ca-path` (`--ca`), `--pinned-cert`, `--tls-min-version` (`--tls-min`) for verifying the edge endpoint on `:7844`. Origin does not accept server-cert flags.

Config equivalents (`edge.toml`): `cert_path`, `key_path`, `certs_dir`, `origin_cert_path`, `origin_key_path`, `ca_path`, `tls_min_version`. (`pinned_cert` is a client-side option for `opentun-origin`/`opentun-client`; it is accepted in the edge config schema for compatibility but ignored by `opentun-edge`.)

## Automated certificates (ACME)

> **Build requirement:** Official release binaries include ACME via `--no-default-features --features production`. Default local source builds (`cargo build --release`) omit `acme`; when building from source, pass `--features acme` or `--no-default-features --features production`.

Enable ACME in the edge configuration file (`--config /etc/opentun/edge.toml`):

### `HTTP-01` (standalone / single-host)

Best suited for single-node deployments serving explicit hostnames when port `80` reaches the issuing edge directly (`--always-use-https` automatically exempts `/.well-known/acme-challenge/`):

```toml
[acme]
enabled = true
email = "ops@example.com"
domains = ["control.example.com", "app.example.com"]
challenge = "http-01"
accept_tos = true
cert_dir = "/var/lib/opentun/acme"
```

### `DNS-01` (wildcards & multi-PoP clusters)

Required for wildcard certificates (`*.example.com`) and recommended for multi-PoP clusters where `HTTP-01` requests to a shared DNS record may hit a different PoP than the one initiating the order:

```toml
[acme]
enabled = true
email = "ops@example.com"
domains = ["example.com", "*.example.com"]
challenge = "dns-01"
accept_tos = true
cert_dir = "/var/lib/opentun/acme"
dns_provider = "cloudflare" # or "webhook" / "exec" ("hook")
cloudflare_api_token = "<scoped-dns-edit-token>"
cloudflare_zone_id = "<zone-id>"
```

- For Cloudflare, scope the API token strictly to **Zone:DNS:Edit** on the target zone.
- For `webhook`, set `webhook_url` (and optional `webhook_method`). For `exec` / `hook`, set `hook_command`.

## Post-quantum

Post-quantum ML-KEM is enabled when the installed crypto provider supports it (`aws-lc-rs` by default). If an embedding process has already installed a provider without ML-KEM, `install_crypto()` keeps that provider and only warns.

## Dev mode

`--dev-mode` disables auth and uses dev TLS (loopback only). Never use in production.

## Dev TLS feature

The `dev-tls` Cargo feature (default) enables dev certificate generation via `rcgen`. For production builds without dev-TLS fallback (and with ACME, SNI passthrough, OTLP, and `webpki-roots`), build with:

```sh
cargo build --release -p opentun-edge --no-default-features --features production
```
