# Metrics reference

opentun exposes Prometheus metrics on the management/admin HTTP surface:

- Edge: `http://<admin-listen>/metrics` (default `127.0.0.1:20242`)
- Origin: `http://<management-listen>/metrics` (default `127.0.0.1:20241`)
- Control: `http://<admin-listen>/metrics` (default `127.0.0.1:20242`)

Scrape example:

```yaml
scrape_configs:
  - job_name: opentun-edge
    static_configs:
      - targets: ['edge-host:20242']
  - job_name: opentun-origin
    static_configs:
      - targets: ['origin-host:20241']
  - job_name: opentun-control
    static_configs:
      - targets: ['control-host:20242']
```

## Metric catalog

| Name | Type | Labels | Description |
|---|---|---|---|
| `build_info` | gauge | `version` | Build and version information. |
| `opentun_connections_total` | counter | — | Total connections. |
| `opentun_connections_active` | gauge | — | Active connections. |
| `opentun_streams_total` | counter | — | Total streams. |
| `opentun_streams_active` | gauge | `type`, `kind` | Active streams. |
| `opentun_http_requests_active` | gauge | `type`, `kind` | Active HTTP requests. |
| `opentun_proxy_streams_active` | gauge | `type`, `kind` | Active proxy streams. |
| `opentun_data_streams_active` | gauge | `type`, `kind` | Active data streams. |
| `opentun_stream_duration_seconds` | histogram | — | Stream duration. |
| `opentun_request_duration_seconds` | histogram | — | Request duration. |
| `opentun_errors_total` | counter | `kind` | Total errors. |
| `opentun_datagram_drops_total` | counter | `reason` | Dropped datagrams. |
| `opentun_admin_status_requests_total` | counter | — | Admin status requests. |

All metrics are defined in `crates/core/src/metrics.rs`.
