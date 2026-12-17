import { useEffect, useState } from "react";
import {
  Badge,
  Button,
  Card,
  DataTable,
  EmptyState,
  KpiCard,
  KpiStrip,
  SidebarShell,
  StatusPill,
  type NavGroup,
} from "@opentun/ui";
import { AuthGate } from "./AuthGate";
import { AuditTable, TunnelsTable } from "./ControlTables";
import { shortId, type NavSection } from "./types";
import { useControlData } from "./useControlData";

const TITLES: Record<NavSection, string> = {
  overview: "Control Overview",
  tunnels: "Tunnels & Connections",
  routing: "Hostname Routing",
  tenants: "Tenants & Usage",
  audit: "Audit Log",
  system: "Cordon & Node Health",
};

export function App() {
  const [section, setSection] = useState<NavSection>("overview");
  const [dark, setDark] = useState(false);
  const {
    token,
    authRequired,
    loading,
    error,
    busyId,
    snapshot,
    refresh,
    signIn,
    signOut,
    drainTunnel,
    toggleCordon,
  } = useControlData();

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", dark ? "dark" : "light");
  }, [dark]);

  if (authRequired) {
    return (
      <AuthGate
        dark={dark}
        onToggleTheme={() => setDark((d) => !d)}
        onSubmitToken={signIn}
      />
    );
  }

  const navGroups: NavGroup[] = [
    {
      label: "Operations",
      items: [
        { id: "overview", label: "Overview" },
        { id: "tunnels", label: "Tunnels", count: snapshot.tunnels.length },
        { id: "routing", label: "Hostname Routing" },
      ],
    },
    {
      label: "Governance",
      items: [
        { id: "tenants", label: "Tenants", count: snapshot.tenants.length },
        { id: "audit", label: "Audit Log", count: snapshot.audit.length },
      ],
    },
    {
      label: "System",
      items: [{ id: "system", label: "Cordon & Health" }],
    },
  ];

  const drainingCount = snapshot.tunnels.filter(
    (t) => t.draining || (t.status ?? "").toLowerCase().includes("drain"),
  ).length;

  return (
    <SidebarShell
      brandTitle="opentun"
      brandSubtitle="Control Plane"
      groups={navGroups}
      activeId={section}
      onSelect={(id) => setSection(id as NavSection)}
      topbarTitle={TITLES[section]}
      topbarRight={
        <>
          <StatusPill tone={snapshot.cordon.cordoned ? "warn" : snapshot.healthy ? "ok" : "err"}>
            {snapshot.cordon.cordoned ? "Cordoned" : snapshot.healthy ? "Healthy" : "Degraded"}
          </StatusPill>
          <Button size="sm" onClick={() => setDark((d) => !d)}>
            {dark ? "Light" : "Dark"}
          </Button>
          <Button size="sm" onClick={refresh} disabled={loading}>
            {loading ? "Refreshing…" : "Refresh"}
          </Button>
          {token ? (
            <Button size="sm" onClick={signOut}>
              Sign out
            </Button>
          ) : null}
        </>
      }
      sidebarFooter={
        <>
          <span>Version: {snapshot.version}</span>
          <span>Auth: {token ? "Bearer Token" : "Loopback"}</span>
        </>
      }
    >
      {error ? (
        <Card>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12 }}>
            <span style={{ color: "var(--ot-err-text)", fontWeight: 500 }}>{error}</span>
            <Button size="sm" onClick={refresh}>
              Retry
            </Button>
          </div>
        </Card>
      ) : null}

      {section === "overview" ? (
        <>
          <KpiStrip>
            <KpiCard
              label="Active Tunnels"
              value={snapshot.tunnels.length}
              meta={`${drainingCount} draining`}
            />
            <KpiCard
              label="Connections"
              value={snapshot.connections.length}
              meta="Live edge/origin sessions"
            />
            <KpiCard
              label="Tenants"
              value={snapshot.tenants.length}
              meta="Isolated namespaces"
            />
            <KpiCard
              label="Control State"
              value={snapshot.cordon.cordoned ? "Cordoned" : "Active"}
              meta={snapshot.cordon.cordoned ? "New registrations paused" : "Accepting origins"}
            />
          </KpiStrip>

          <Card
            title="Active Tunnels"
            action={
              <Button size="sm" onClick={() => setSection("tunnels")}>
                View all
              </Button>
            }
          >
            <TunnelsTable
              rows={snapshot.tunnels}
              loading={loading}
              busyId={busyId}
              onDrain={(id) => void drainTunnel(id)}
            />
          </Card>

          <Card
            title="Recent Audit Events"
            action={
              <Button size="sm" onClick={() => setSection("audit")}>
                Open log
              </Button>
            }
          >
            <AuditTable rows={snapshot.audit} loading={loading} />
          </Card>
        </>
      ) : null}

      {section === "tunnels" ? (
        <>
          <Card title="Registered Tunnels">
            <TunnelsTable
              rows={snapshot.tunnels}
              loading={loading}
              busyId={busyId}
              onDrain={(id) => void drainTunnel(id)}
            />
          </Card>
          <Card title="Active Connections">
            <DataTable
              rows={snapshot.connections}
              emptyLabel="No live connections reported"
              columns={[
                {
                  key: "id",
                  header: "Connection",
                  render: (r) => <span className="ot-mono">{shortId(r.id)}</span>,
                },
                {
                  key: "tunnel_id",
                  header: "Tunnel",
                  render: (r) => <span className="ot-mono">{shortId(r.tunnel_id)}</span>,
                },
                {
                  key: "peer",
                  header: "Peer",
                  render: (r) => <span className="ot-mono">{r.peer || "—"}</span>,
                },
                {
                  key: "transport",
                  header: "Transport",
                  render: (r) => <Badge tone="info">{r.transport || "quic"}</Badge>,
                },
                {
                  key: "state",
                  header: "State",
                  render: (r) => <StatusPill tone="ok">{r.state || "active"}</StatusPill>,
                },
              ]}
            />
          </Card>
        </>
      ) : null}

      {section === "routing" ? (
        <Card title="Hostname Routing & Mappings">
          <EmptyState
            title="Hostname mapping management"
            description="Changes sync to thin edges via signed EdgeSnapshot deltas over mTLS ControlSync."
          />
        </Card>
      ) : null}

      {section === "tenants" ? (
        <Card title="Tenants & Usage">
          <DataTable
            rows={snapshot.tenants}
            emptyLabel="No tenants configured"
            columns={[
              {
                key: "id",
                header: "Tenant ID",
                render: (r) => <span className="ot-mono">{r.id || r.name || "—"}</span>,
              },
              {
                key: "tunnels",
                header: "Tunnels",
                render: (r) => <span className="ot-mono">{r.tunnels ?? 0}</span>,
              },
              {
                key: "connections",
                header: "Connections",
                render: (r) => <span className="ot-mono">{r.connections ?? 0}</span>,
              },
              {
                key: "status",
                header: "Status",
                render: (r) => <StatusPill tone="ok">{r.status || "active"}</StatusPill>,
              },
            ]}
          />
        </Card>
      ) : null}

      {section === "audit" ? (
        <Card title="Audit Log">
          <AuditTable rows={snapshot.audit} loading={loading} />
        </Card>
      ) : null}

      {section === "system" ? (
        <Card
          title="Cordon Control"
          action={
            <Button
              size="sm"
              variant={snapshot.cordon.cordoned ? "primary" : "danger"}
              disabled={busyId === "cordon"}
              onClick={() => void toggleCordon()}
            >
              {busyId === "cordon"
                ? "Updating…"
                : snapshot.cordon.cordoned
                  ? "Lift cordon"
                  : "Cordon node"}
            </Button>
          }
        >
          <p style={{ margin: 0, color: "var(--ot-ink-secondary)" }}>
            {snapshot.cordon.cordoned
              ? `Control plane is currently cordoned${snapshot.cordon.reason ? `: ${snapshot.cordon.reason}` : "."}`
              : "Control plane is accepting new tunnel registrations and snapshot fan-out."}
          </p>
        </Card>
      ) : null}
    </SidebarShell>
  );
}
