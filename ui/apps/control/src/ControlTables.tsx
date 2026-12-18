import { Badge, Button, DataTable, StatusPill } from "@opentun/ui";
import {
  shortId,
  tunnelLabel,
  tunnelTone,
  formatAuditTime,
  type AuditRow,
  type TunnelRow,
} from "./types";

export function TunnelsTable({
  rows,
  loading,
  busyId,
  onDrain,
}: {
  rows: TunnelRow[];
  loading: boolean;
  busyId: string | null;
  onDrain: (tunnelId: string) => void;
}) {
  return (
    <DataTable
      rows={rows}
      emptyLabel={loading ? "Loading tunnels..." : "No active tunnels registered"}
      columns={[
        {
          key: "id",
          header: "Tunnel ID",
          render: (r) => <span className="ot-mono">{shortId(r.id)}</span>,
        },
        {
          key: "tenant",
          header: "Tenant",
          render: (r) => r.tenant || "default",
        },
        {
          key: "connections",
          header: "Connections",
          render: (r) => <span className="ot-mono">{r.connections ?? 0}</span>,
        },
        {
          key: "pops",
          header: "PoPs",
          render: (r) => (
            <span className="ot-mono">{r.pops && r.pops.length > 0 ? r.pops.join(", ") : "—"}</span>
          ),
        },
        {
          key: "remote_peer",
          header: "Remote Peer",
          render: (r) => <span className="ot-mono">{r.remote_peer || "—"}</span>,
        },
        {
          key: "status",
          header: "Status",
          render: (r) => <StatusPill tone={tunnelTone(r)}>{tunnelLabel(r)}</StatusPill>,
        },
        {
          key: "action",
          header: "Action",
          render: (r) => (
            <Button
              size="sm"
              variant={r.draining ? "default" : "danger"}
              disabled={Boolean(r.draining) || busyId === r.id}
              onClick={() => onDrain(r.id)}
            >
              {busyId === r.id ? "Draining…" : r.draining ? "Draining" : "Drain"}
            </Button>
          ),
        },
      ]}
    />
  );
}

export function AuditTable({
  rows,
  loading,
}: {
  rows: AuditRow[];
  loading: boolean;
}) {
  return (
    <DataTable
      rows={rows}
      emptyLabel={loading ? "Loading audit events..." : "No audit events recorded"}
      columns={[
        {
          key: "timestamp",
          header: "Time",
          render: (r) => <span className="ot-mono">{formatAuditTime(r)}</span>,
        },
        {
          key: "action",
          header: "Action",
          render: (r) => r.action || "—",
        },
        {
          key: "actor",
          header: "Actor",
          render: (r) => <span className="ot-mono">{r.actor || "system"}</span>,
        },
        {
          key: "target",
          header: "Target",
          render: (r) => <span className="ot-mono">{r.target || "—"}</span>,
        },
        {
          key: "detail",
          header: "Detail",
          render: (r) => <span className="ot-mono">{r.detail || "—"}</span>,
        },
        {
          key: "result",
          header: "Result",
          render: (r) => {
            const res = (r.result ?? "").toLowerCase();
            return (
              <Badge tone={res.includes("err") || res.includes("deny") ? "err" : "ok"}>
                {r.result || "ok"}
              </Badge>
            );
          },
        },
      ]}
    />
  );
}
