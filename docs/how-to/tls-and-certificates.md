# TLS and certificates

opentun uses rustls for TLS. Certificates are provided via CLI flags or config keys.

## Flags

- Edge (server TLS): `--cert`, `--key`, `--certs-dir` (SNI), `--ca`, `--pinned-cert`, `--tls-min`.
- Origin: does not accept server-cert flags; its edge connection uses the built-in/dev client TLS.
- Control sync (mTLS): `--sync-cert`, `--sync-key`, `--sync-ca` (plus aliases).

Config equivalents (edge): `cert_path`, `key_path`, `certs_dir`, `ca_path`, `pinned_cert`, `tls_min_version`. Origin config has these keys but they are not consumed by the origin binary.

## Post-quantum

Enable the ML-KEM post-quantum provider via env var:

```sh
OPENTUN_POST_QUANTUM=1 opentun-edge ...
```

## Dev mode

`--dev-mode` disables auth and uses dev TLS (loopback only). Never use in production.

## Dev TLS feature

The `dev-tls` Cargo feature (default) enables dev certificate generation via `rcgen`. Disable with `--no-default-features` for production builds if desired.
