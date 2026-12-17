import { Badge, Card, DataTable, StatusPill } from "@opentun/ui";
import type { ClientSnapshot } from "./types";

export function PrivateNetworkView({ snapshot }: { snapshot: ClientSnapshot }) {
  return (
    <>
      <Card
        title="L3 TUN Interface"
        action={
          <StatusPill tone={snapshot.l3Enabled ? "ok" : "warn"}>
            {snapshot.l3Enabled ? "Active" : "Disabled"}
          </StatusPill>
        }
      >
        <div
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))",
            gap: 12,
          }}
        >
          <div>
            <div className="ot-kpi-label">Interface</div>
            <div className="ot-mono" style={{ marginTop: 4 }}>
              {snapshot.l3Iface}
            </div>
          </div>
          <div>
            <div className="ot-kpi-label">Assigned IP</div>
            <div className="ot-mono" style={{ marginTop: 4 }}>
              {snapshot.l3Ip}
            </div>
          </div>
          <div>
            <div className="ot-kpi-label">Edge Endpoint</div>
            <div className="ot-mono" style={{ marginTop: 4 }}>
              {snapshot.edge}
            </div>
          </div>
        </div>
      </Card>

      <Card title="Split-Tunnel Routes">
        <DataTable
          rows={snapshot.routes}
          emptyLabel="No split-tunnel CIDR rules loaded"
          columns={[
            {
              key: "cidr",
              header: "CIDR",
              render: (r) => <span className="ot-mono">{r.cidr || "—"}</span>,
            },
            {
              key: "mode",
              header: "Rule",
              render: (r) => (
                <Badge
                  tone={(r.mode ?? "").toLowerCase() === "exclude" ? "warn" : "ok"}
                >
                  {r.mode || "include"}
                </Badge>
              ),
            },
            {
              key: "description",
              header: "Description",
              render: (r) => r.description || "—",
            },
          ]}
        />
      </Card>
    </>
  );
}
