# Observability

## Metrics

Prometheus metrics are exposed at `/metrics` on the admin/management surface. See [metrics reference](../reference/metrics.md).

## OTLP tracing

OTLP is an optional feature. Build with:

```sh
cargo build -p opentun-edge --features otlp
```

Then pass `--otlp-endpoint <url>` (edge/origin/client). Control does not accept `--otlp-endpoint`.

## Logging

- `--log-format` / `OPENTUN_LOG_FORMAT`: log format (default text).
- `--log-json` / `OPENTUN_LOG_JSON`: JSON logs.
- `--log-sample-rate` / `OPENTUN_LOG_SAMPLE`: sampling rate.

## Health & readiness

- `/healthz` (liveness), `/readyz` (readiness) on edge; `/health`, `/ready` aliases on origin/control.

See [management API](../reference/api-management.md) and [control plane API](../reference/api-control-plane.md).
