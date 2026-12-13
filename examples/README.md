# Examples

Minimal configurations for a local dev run. All use `dev_mode = true` so no
real secrets are required; dev mode is loopback-only.

## Run

Terminal 1 (edge):

```sh
cargo run -p opentun-edge -- --config examples/edge.toml
```

Terminal 2 (origin):

```sh
cargo run -p opentun-origin -- --config examples/origin.toml
```

Terminal 3 (client):

```sh
cargo run -p opentun-client -- --config examples/client.toml
```

Then send UDP packets to `127.0.0.1:8080`; they are forwarded through the
tunnel to the origin's configured target.

Proxy modes (SOCKS5/HTTP CONNECT/TCP bastion) are enabled via `spawn_edge` in
tests and the edge binary flags; see `../docs/reference/configuration.md`.
For a no-config quick tunnel see `../docs/tutorials/quickstart.md` (`--url`).
