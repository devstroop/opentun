# TLS and certificates

opentun uses rustls for TLS. Certificates are provided via CLI flags or config keys.

## Flags

- Edge (server TLS): `--cert`, `--key`, `--certs-dir` (SNI), `--ca`, `--tls-min`. (`--pinned-cert` is not an edge flag.)
- Origin: does not accept server-cert flags; its edge connection uses the built-in/dev client TLS.
- Control sync (mTLS): `--sync-cert`, `--sync-key`, `--sync-ca` (plus aliases).

Config equivalents (edge): `cert_path`, `key_path`, `certs_dir`, `ca_path`, `tls_min_version`. (`pinned_cert` exists in config schema but is not consumed by the edge binary.) Origin config has these keys but they are not consumed by the origin binary.

## Post-quantum

Post-quantum ML-KEM is enabled when the installed crypto provider supports it
(aws-lc-rs by default). If an embedding process has already installed a
provider without ML-KEM, `install_crypto()` keeps that provider and only warns.

## Dev mode

`--dev-mode` disables auth and uses dev TLS (loopback only). Never use in production.

## Dev TLS feature

The `dev-tls` Cargo feature (default) enables dev certificate generation via `rcgen`. Disable with `--no-default-features` for production builds if desired.
