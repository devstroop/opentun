# Quickstart

Get a local tunnel running in dev mode (loopback only, no secrets).

## Prerequisites

- Rust toolchain (see `rust-toolchain` / README)
- Two terminals (edge + origin), optionally a client

## 1. Start the edge

```sh
cargo run -p opentun-edge -- --listen 127.0.0.1:4433 --dev-mode
```

## 2. Start the origin

```sh
cargo run -p opentun-origin -- --edge 127.0.0.1:4433 --dev-mode
```

You should see `registered` in the origin log.

## 3. (Optional) Start a client

```sh
cargo run -p opentun-client -- --edge 127.0.0.1:4433 --target 127.0.0.1:8080
```

## Quick tunnel (`--url`)

Expose a local HTTP service without a config file:

```sh
cargo run -p opentun-origin -- --edge 127.0.0.1:4433 --url http://127.0.0.1:3000 --dev-mode
```

## Next steps

- Configuration reference: `../reference/configuration.md`
- Kubernetes deployment: `../how-to/deploy-kubernetes.md`
- Architecture book: `../explanation/architecture.md`
