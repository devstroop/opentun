import { useState, type FormEvent } from "react";
import {
  Badge,
  Button,
  Card,
  DataTable,
  KpiCard,
  KpiStrip,
  StatusPill,
} from "@opentun/ui";
import type { ClientApiState, ConnectServiceInput } from "./types";

export function ServiceAccessView({
  state,
  loading,
  busy,
  onConnect,
  onDisconnect,
}: {
  state: ClientApiState;
  loading: boolean;
  busy: boolean;
  onConnect: (input: ConnectServiceInput) => Promise<boolean>;
  onDisconnect: (id: string) => Promise<void>;
}) {
  const [copiedAddr, setCopiedAddr] = useState<string | null>(null);
  const [name, setName] = useState("Private Service");
  const [target, setTarget] = useState("");
  const [localListen, setLocalListen] = useState("127.0.0.1:18080");
  const [protocol, setProtocol] = useState<"tcp" | "udp">("tcp");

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

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const trimmedTarget = target.trim();
    if (!trimmedTarget) return;
    const ok = await onConnect({
      name: name.trim() || "Private Service",
      target: trimmedTarget,
      local_listen: localListen.trim() || "127.0.0.1:18080",
      protocol,
    });
    if (ok) {
      setTarget("");
    }
  };

  const connectedCount = state.service_connections.filter(
    (svc) => svc.connected,
  ).length;
  const l3Active =
    state.private_network.enabled && state.private_network.active;

  return (
    <>
      <KpiStrip>
        <KpiCard
          label="Service Mounts"
          value={state.service_connections.length}
          meta="Local TCP/UDP listeners"
        />
        <KpiCard
          label="Connected"
          value={connectedCount}
          meta="Active authenticated mounts"
        />
        <KpiCard
          label="Transport"
          value={
            state.transport === "—"
              ? "—"
              : state.transport === "web_socket_fallback"
                ? "WS FALLBACK"
                : state.transport.toUpperCase()
          }
          meta="Auto-fallback ready"
        />
        <KpiCard
          label="L3 Interface"
          value={l3Active ? "Enabled" : "Off"}
          meta={
            l3Active
              ? `${state.private_network.interface_name} (${state.private_network.assigned_cidr})`
              : "Service-only mode"
          }
        />
      </KpiStrip>

      <Card title="Connect to Private Service">
        <form
          onSubmit={(e) => void handleSubmit(e)}
          style={{
            display: "flex",
            flexWrap: "wrap",
            gap: 8,
            alignItems: "center",
          }}
        >
          <input
            className="ot-input"
            aria-label="Service Name"
            placeholder="Service Name"
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
          <input
            className="ot-input"
            aria-label="Remote Target"
            placeholder="db.internal:5432"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            required
          />
          <input
            className="ot-input"
            aria-label="Local Listen"
            placeholder="127.0.0.1:18080"
            value={localListen}
            onChange={(e) => setLocalListen(e.target.value)}
          />
          <select
            className="ot-input"
            aria-label="Protocol"
            value={protocol}
            onChange={(e) =>
              setProtocol(e.target.value === "udp" ? "udp" : "tcp")
            }
          >
            <option value="tcp">TCP</option>
            <option value="udp">UDP</option>
          </select>
          <Button
            type="submit"
            variant="primary"
            size="sm"
            disabled={busy || !target.trim()}
          >
            + Connect Service
          </Button>
        </form>
      </Card>

      <Card title="Service Connections">
        <DataTable
          rows={state.service_connections}
          emptyLabel={
            loading
              ? "Loading service mounts..."
              : "No active Service Connections."
          }
          columns={[
            {
              key: "service",
              header: "Service",
              render: (r) => r.name || "—",
            },
            {
              key: "local_listen",
              header: "Local Listen",
              render: (r) => (
                <span className="ot-mono">{r.local_listen || "—"}</span>
              ),
            },
            {
              key: "target",
              header: "Remote Target",
              render: (r) => (
                <span className="ot-mono">{r.target || "—"}</span>
              ),
            },
            {
              key: "protocol",
              header: "Protocol",
              render: (r) => (
                <Badge tone="info">
                  {(r.protocol || "tcp").toUpperCase()}
                </Badge>
              ),
            },
            {
              key: "state",
              header: "State",
              render: (r) => {
                if (!r.acl_allowed) {
                  return <StatusPill tone="err">Denied (ACL)</StatusPill>;
                }
                if (r.connected) {
                  return <StatusPill tone="ok">Connected</StatusPill>;
                }
                return <StatusPill tone="warn">Allowed (No Session)</StatusPill>;
              },
            },
            {
              key: "action",
              header: "Action",
              render: (r) => (
                <div style={{ display: "flex", gap: 6 }}>
                  <Button
                    size="sm"
                    onClick={() => void handleCopy(r.local_listen)}
                  >
                    {copiedAddr === r.local_listen ? "Copied" : "Copy"}
                  </Button>
                  <Button
                    size="sm"
                    variant="danger"
                    disabled={busy}
                    onClick={() => void onDisconnect(r.id)}
                  >
                    Disconnect
                  </Button>
                </div>
              ),
            },
          ]}
        />
      </Card>
    </>
  );
}
