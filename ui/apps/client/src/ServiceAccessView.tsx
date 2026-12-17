import { useState } from "react";
import {
  Badge,
  Button,
  Card,
  DataTable,
  KpiCard,
  KpiStrip,
  StatusPill,
} from "@opentun/ui";
import type { ClientSnapshot } from "./types";

export function ServiceAccessView({
  snapshot,
  loading,
}: {
  snapshot: ClientSnapshot;
  loading: boolean;
}) {
  const [copiedAddr, setCopiedAddr] = useState<string | null>(null);

  const handleCopy = async (addr: string) => {
    try {
      await navigator.clipboard.writeText(addr);
      setCopiedAddr(addr);
      window.setTimeout(
        () => setCopiedAddr((cur) => (cur === addr ? null : cur)),
        1500,
      );
    } catch {
      setCopiedAddr(null);
    }
  };

  const totalSessions = snapshot.services.reduce(
    (sum, svc) => sum + (svc.sessions ?? 0),
    0,
  );

  return (
    <>
      <KpiStrip>
        <KpiCard
          label="Active Mounts"
          value={snapshot.services.length}
          meta="Local TCP/UDP listeners"
        />
        <KpiCard
          label="Active Sessions"
          value={totalSessions}
          meta="Across mounted services"
        />
        <KpiCard
          label="Transport"
          value={
            snapshot.transport === "—" ? "—" : snapshot.transport.toUpperCase()
          }
          meta="Auto-fallback ready"
        />
        <KpiCard
          label="L3 Interface"
          value={snapshot.l3Enabled ? "Enabled" : "Off"}
          meta={
            snapshot.l3Enabled
              ? `${snapshot.l3Iface} (${snapshot.l3Ip})`
              : "Service-only mode"
          }
        />
      </KpiStrip>

      <Card title="Service Connections">
        <DataTable
          rows={snapshot.services}
          emptyLabel={
            loading
              ? "Loading service mounts..."
              : "No local service mounts configured"
          }
          columns={[
            {
              key: "service",
              header: "Service",
              render: (r) => r.name || r.service || "—",
            },
            {
              key: "local_listen",
              header: "Local Listen",
              render: (r) => <span className="ot-mono">{r.local_listen || "—"}</span>,
            },
            {
              key: "target",
              header: "Remote Target",
              render: (r) => <span className="ot-mono">{r.target || "—"}</span>,
            },
            {
              key: "protocol",
              header: "Protocol",
              render: (r) => (
                <Badge tone="info">{(r.protocol || "tcp").toUpperCase()}</Badge>
              ),
            },
            {
              key: "state",
              header: "State",
              render: (r) => {
                const raw = (r.state || "active").toLowerCase();
                const tone =
                  raw.includes("err") || raw.includes("fail") || raw.includes("down") || raw.includes("disconn")
                    ? "err"
                    : raw.includes("pend") || raw.includes("warn") || raw.includes("retry")
                      ? "warn"
                      : "ok";
                return <StatusPill tone={tone}>{r.state || "active"}</StatusPill>;
              },
            },
            {
              key: "action",
              header: "Action",
              render: (r) =>
                r.local_listen ? (
                  <Button
                    size="sm"
                    onClick={() => void handleCopy(r.local_listen!)}
                  >
                    {copiedAddr === r.local_listen ? "Copied" : "Copy"}
                  </Button>
                ) : (
                  "—"
                ),
            },
          ]}
        />
      </Card>
    </>
  );
}
