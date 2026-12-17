import { Badge, Card, DataTable, KpiCard, KpiStrip, StatusPill } from "@opentun/ui";
import { formatValue, type OriginSnapshot } from "./types";

export function OriginOverview({
  snapshot,
  loading,
}: {
  snapshot: OriginSnapshot;
  loading: boolean;
}) {
  const hostEntries = snapshot.hostDetails
    ? Object.entries(snapshot.hostDetails).slice(0, 12)
    : [];

  return (
    <>
      <KpiStrip>
        <KpiCard
          label="Connector Health"
          value={snapshot.healthy ? "Healthy" : "Degraded"}
          meta={snapshot.ready ? "Ready for traffic" : "Not ready"}
        />
        <KpiCard
          label="Published Routes"
          value={snapshot.routes.length}
          meta="Ingress rules loaded"
        />
        <KpiCard
          label="Active Connections"
          value={snapshot.connections.length}
          meta="Outbound HA links to edge"
        />
        <KpiCard
          label="Config Reload"
          value={snapshot.reloadStatus}
          meta="Hot-reload supervisor"
        />
      </KpiStrip>

      <Card title="Published Routes">
        <DataTable
          rows={snapshot.routes}
          emptyLabel={loading ? "Loading ingress table..." : "No ingress rules configured"}
          columns={[
            {
              key: "hostname",
              header: "Hostname",
              render: (r) => <span className="ot-mono">{r.hostname || r.host || "*"}</span>,
            },
            {
              key: "path",
              header: "Path",
              render: (r) => <span className="ot-mono">{r.path || "/"}</span>,
            },
            {
              key: "service",
              header: "Upstream Service",
              render: (r) => (
                <span className="ot-mono">{r.service || r.target || r.upstream || "—"}</span>
              ),
            },
            {
              key: "status",
              header: "Status",
              render: (r) => {
                const isHealthy =
                  r.healthy !== false && !(r.status ?? "").toLowerCase().includes("down");
                return (
                  <StatusPill tone={isHealthy ? "ok" : "warn"}>
                    {r.status || (isHealthy ? "Healthy" : "Degraded")}
                  </StatusPill>
                );
              },
            },
          ]}
        />
      </Card>

      <Card title="Edge Connections">
        <DataTable
          rows={snapshot.connections}
          emptyLabel={loading ? "Loading connections..." : "No active edge connections"}
          columns={[
            {
              key: "id",
              header: "Connection",
              render: (r) => (
                <span className="ot-mono">
                  {r.id || (r.index !== undefined ? `ha-${r.index}` : "—")}
                </span>
              ),
            },
            {
              key: "edge",
              header: "Edge Peer",
              render: (r) => <span className="ot-mono">{r.edge || r.peer || "—"}</span>,
            },
            {
              key: "transport",
              header: "Transport",
              render: (r) => <Badge tone="info">{r.transport || "quic"}</Badge>,
            },
            {
              key: "state",
              header: "State",
              render: (r) => (
                <StatusPill tone="ok">{r.state || r.status || "connected"}</StatusPill>
              ),
            },
          ]}
        />
      </Card>

      <Card title="Host Details">
        {hostEntries.length === 0 ? (
          <p style={{ margin: 0, color: "var(--ot-ink-muted)" }}>
            {loading ? "Loading host details..." : "No host details reported."}
          </p>
        ) : (
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))",
              gap: 12,
            }}
          >
            {hostEntries.map(([key, value]) => (
              <div
                key={key}
                style={{
                  padding: 12,
                  borderRadius: "var(--ot-radius-sm)",
                  background: "var(--ot-surface-band)",
                  border: "1px solid var(--ot-border-hairline)",
                }}
              >
                <div
                  style={{
                    fontSize: 12,
                    fontWeight: 600,
                    color: "var(--ot-ink-muted)",
                    marginBottom: 4,
                  }}
                >
                  {key}
                </div>
                <div className="ot-mono" style={{ wordBreak: "break-word" }}>
                  {formatValue(value)}
                </div>
              </div>
            ))}
          </div>
        )}
      </Card>
    </>
  );
}
