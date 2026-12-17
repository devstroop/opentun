import { Badge, Button, Card, DataTable, StatusPill } from "@opentun/ui";
import type { ClientApiState } from "./types";

export function PrivateNetworkView({
  state,
  busy,
  onToggle,
}: {
  state: ClientApiState;
  busy: boolean;
  onToggle: (enabled: boolean) => Promise<void>;
}) {
  const pn = state.private_network;
  const active = pn.enabled && pn.active;

  return (
    <>
      <Card
        title="L3 TUN Interface"
        action={
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <StatusPill tone={active ? "ok" : pn.last_error ? "err" : "warn"}>
              {active ? "Connected" : pn.last_error ? "Unavailable" : "Disabled"}
            </StatusPill>
            <Button
              size="sm"
              variant={active ? "danger" : "primary"}
              disabled={busy}
              onClick={() => void onToggle(!active)}
            >
              {active ? "Disconnect Private Network" : "Enable Split-Tunnel"}
            </Button>
          </div>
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
              {pn.interface_name}
            </div>
          </div>
          <div>
            <div className="ot-kpi-label">Assigned CIDR</div>
            <div className="ot-mono" style={{ marginTop: 4 }}>
              {pn.assigned_cidr}
            </div>
          </div>
          <div>
            <div className="ot-kpi-label">MTU</div>
            <div className="ot-mono" style={{ marginTop: 4 }}>
              {pn.mtu}
            </div>
          </div>
          <div>
            <div className="ot-kpi-label">Edge Endpoint</div>
            <div className="ot-mono" style={{ marginTop: 4 }}>
              {state.edge_addr}
            </div>
          </div>
        </div>
        {pn.last_error ? (
          <p
            style={{
              margin: "12px 0 0",
              color: "var(--ot-err, #dc2626)",
              fontSize: 13,
            }}
          >
            {pn.last_error}
          </p>
        ) : null}
      </Card>

      <Card title="Split-Tunnel Routes">
        <DataTable
          rows={pn.split_tunnel_routes.map((cidr) => ({ cidr }))}
          emptyLabel="No split-tunnel CIDR rules loaded"
          columns={[
            {
              key: "cidr",
              header: "CIDR",
              render: (r) => <span className="ot-mono">{r.cidr}</span>,
            },
            {
              key: "mode",
              header: "Rule",
              render: () => <Badge tone="ok">include</Badge>,
            },
          ]}
        />
      </Card>
    </>
  );
}
