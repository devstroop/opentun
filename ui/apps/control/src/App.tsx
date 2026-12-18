import { useEffect, useRef, useState } from "react";
import {
  Badge,
  Button,
  Card,
  ConfirmDialog,
  DataTable,
  Dialog,
  KpiCard,
  KpiStrip,
  SidebarShell,
  StatusPill,
  type NavGroup,
} from "@opentun/ui";
import { AuthGate } from "./AuthGate";
import { AuditTable, TunnelsTable } from "./ControlTables";
import {
  shortId,
  type CreatedTunnelResult,
  type EdgeDetail,
  type EdgeRow,
  type NavSection,
} from "./types";
import { useControlData } from "./useControlData";

const TITLES: Record<NavSection, string> = {
  overview: "Control Overview",
  tunnels: "Tunnels & Connections",
  edges: "Edge PoPs",
  routing: "Hostname Routing",
  tenants: "Tenants & Usage",
  audit: "Audit Log",
  system: "Cordon & Node Health",
};

const SECTION_PATHS: Record<NavSection, string> = {
  overview: "/overview",
  tunnels: "/tunnels",
  edges: "/edges",
  routing: "/routing",
  tenants: "/tenants",
  audit: "/audit",
  system: "/system",
};

function sectionFromPathname(pathname: string): NavSection {
  const normalized = pathname.replace(/\/+$/, "") || "/";
  switch (normalized) {
    case "/tunnels":
      return "tunnels";
    case "/edges":
      return "edges";
    case "/routing":
      return "routing";
    case "/tenants":
      return "tenants";
    case "/audit":
      return "audit";
    case "/system":
      return "system";
    default:
      return "overview";
  }
}

function edgeTone(status: string): "ok" | "warn" | "err" {
  const s = status.toLowerCase();
  if (s === "online") return "ok";
  if (s === "draining" || s === "cordoned" || s === "pending") return "warn";
  return "err";
}

export function App() {
  const [section, setSection] = useState<NavSection>(() =>
    sectionFromPathname(window.location.pathname),
  );
  const headingRef = useRef<HTMLHeadingElement>(null);
  const [navSeq, setNavSeq] = useState(0);
  const navigateSection = (next: NavSection) => {
    const targetPath = SECTION_PATHS[next];
    if (window.location.pathname !== targetPath) {
      window.history.pushState(null, "", targetPath);
    }
    setSection(next);
    setNavSeq((n) => n + 1);
  };
  const [dark, setDark] = useState(false);
  const [provisionOpen, setProvisionOpen] = useState(false);
  const [mappingOpen, setMappingOpen] = useState(false);
  const [tunName, setTunName] = useState("");
  const [tunTenant, setTunTenant] = useState("");
  const [createdTunnel, setCreatedTunnel] = useState<CreatedTunnelResult | null>(null);
  const [copiedField, setCopiedField] = useState<string | null>(null);
  const [mapHost, setMapHost] = useState("");
  const [mapTid, setMapTid] = useState("");
  const [edgeModalOpen, setEdgeModalOpen] = useState(false);
  const [editingEdge, setEditingEdge] = useState<EdgeRow | null>(null);
  const [edgeName, setEdgeName] = useState("");
  const [edgePopId, setEdgePopId] = useState("");
  const [edgeAdminUrl, setEdgeAdminUrl] = useState("");
  const [edgeAdminToken, setEdgeAdminToken] = useState("");
  const [edgeEnabled, setEdgeEnabled] = useState(true);
  const [edgeDetail, setEdgeDetail] = useState<EdgeDetail | null>(null);
  const [confirmAction, setConfirmAction] = useState<
    | { kind: "drain"; id: string }
    | { kind: "unmap"; host: string }
    | { kind: "cordon"; targetCordoned: boolean }
    | { kind: "delete-edge"; id: string; name: string }
    | { kind: "cordon-edge"; id: string; name: string; targetCordoned: boolean }
    | { kind: "drain-edge"; id: string; name: string; targetDraining: boolean }
    | null
  >(null);

  const markCopied = (key: string) => {
    setCopiedField(key);
    window.setTimeout(() => setCopiedField((prev) => (prev === key ? null : prev)), 1500);
  };

  const copyText = (key: string, value: string) => {
    const fallbackCopy = () => {
      try {
        const el = document.createElement("textarea");
        el.value = value;
        el.setAttribute("readonly", "");
        el.style.position = "fixed";
        el.style.opacity = "0";
        document.body.appendChild(el);
        el.select();
        const ok = document.execCommand("copy");
        document.body.removeChild(el);
        if (ok) markCopied(key);
      } catch {
        // Ignore clipboard errors in restricted contexts.
      }
    };

    if (navigator.clipboard?.writeText) {
      void navigator.clipboard
        .writeText(value)
        .then(() => markCopied(key))
        .catch(fallbackCopy);
    } else {
      fallbackCopy();
    }
  };
  const {
    token,
    authRequired,
    loading,
    error,
    clearError,
    busyId,
    snapshot,
    refresh,
    signIn,
    signOut,
    createTunnel,
    drainTunnel,
    toggleCordon,
    upsertMapping,
    removeMapping,
    createEdge,
    updateEdge,
    deleteEdge,
    getEdgeDetail,
    edgeAction,
    downloadDiagnostics,
  } = useControlData();

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", dark ? "dark" : "light");
  }, [dark]);

  useEffect(() => {
    const onPopState = () => {
      setSection(sectionFromPathname(window.location.pathname));
      setNavSeq((n) => n + 1);
    };
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  useEffect(() => {
    document.title = `${TITLES[section]} — OpenTun Control Plane`;
  }, [section]);

  useEffect(() => {
    if (navSeq > 0) {
      headingRef.current?.focus({ preventScroll: true });
    }
  }, [navSeq]);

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
        { id: "overview", label: "Overview", href: SECTION_PATHS.overview },
        { id: "tunnels", label: "Tunnels", href: SECTION_PATHS.tunnels, count: snapshot.tunnels.length },
        { id: "edges", label: "Edges", href: SECTION_PATHS.edges, count: snapshot.edges.length },
        { id: "routing", label: "Hostname Routing", href: SECTION_PATHS.routing },
      ],
    },
    {
      label: "Governance",
      items: [
        { id: "tenants", label: "Tenants", href: SECTION_PATHS.tenants, count: snapshot.tenants.length },
        { id: "audit", label: "Audit Log", href: SECTION_PATHS.audit, count: snapshot.audit.length },
      ],
    },
    {
      label: "System",
      items: [{ id: "system", label: "Cordon & Health", href: SECTION_PATHS.system }],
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
      onSelect={(id) => navigateSection(id as NavSection)}
      topbarTitle={TITLES[section]}
      topbarHeadingRef={headingRef}
      topbarRight={
        <>
          <StatusPill tone={snapshot.cordon.cordoned ? "warn" : snapshot.healthy ? "ok" : "err"}>
            {snapshot.cordon.cordoned ? "Cordoned" : snapshot.healthy ? "Healthy" : "Degraded"}
          </StatusPill>
          <Button size="sm" onClick={() => setDark((d) => !d)}>
            {dark ? "Light" : "Dark"}
          </Button>
          <Button size="sm" onClick={refresh} disabled={loading} style={{ minWidth: 88 }}>
            {loading ? "Refreshing…" : "Refresh"}
          </Button>
          <Button
            size="sm"
            onClick={() => void downloadDiagnostics()}
            disabled={busyId === "diagnostics"}
          >
            {busyId === "diagnostics" ? "Bundling…" : "Diagnostics"}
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
              <Button size="sm" onClick={() => navigateSection("tunnels")}>
                View all
              </Button>
            }
          >
            <TunnelsTable
              rows={snapshot.tunnels}
              loading={loading}
              busyId={busyId}
              onDrain={(id) => setConfirmAction({ kind: "drain", id })}
            />
          </Card>

          <Card
            title="Recent Audit Events"
            action={
              <Button size="sm" onClick={() => navigateSection("audit")}>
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
          <Card
            title="Registered Tunnels"
            action={
              <Button size="sm" variant="primary" onClick={() => setProvisionOpen(true)}>
                Create Tunnel
              </Button>
            }
          >
            <TunnelsTable
              rows={snapshot.tunnels}
              loading={loading}
              busyId={busyId}
              onDrain={(id) => setConfirmAction({ kind: "drain", id })}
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
                  key: "pop_id",
                  header: "PoP",
                  render: (r) => <span className="ot-mono">{r.pop_id || "—"}</span>,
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

      {section === "edges" ? (
        <Card
          title="Registered Edge PoPs"
          action={
            <Button
              size="sm"
              variant="primary"
              onClick={() => {
                clearError();
                setEditingEdge(null);
                setEdgeName("");
                setEdgePopId("");
                setEdgeAdminUrl("");
                setEdgeAdminToken("");
                setEdgeEnabled(true);
                setEdgeModalOpen(true);
              }}
            >
              Add Edge
            </Button>
          }
        >
          <DataTable
            rows={snapshot.edges}
            emptyLabel={loading ? "Loading edges..." : "No edge PoPs registered yet"}
            columns={[
              {
                key: "name",
                header: "Edge",
                render: (r) => (
                  <div>
                    <div style={{ fontWeight: 500 }}>{r.name}</div>
                    <div className="ot-mono" style={{ fontSize: 11, color: "var(--ot-ink-secondary)" }}>
                      {r.id}
                    </div>
                  </div>
                ),
              },
              {
                key: "pop_id",
                header: "PoP",
                render: (r) => <span className="ot-mono">{r.pop_id}</span>,
              },
              {
                key: "admin_url",
                header: "Admin URL",
                render: (r) => <span className="ot-mono">{r.admin_url}</span>,
              },
              {
                key: "version",
                header: "Version",
                render: (r) => <span className="ot-mono">{r.version || "—"}</span>,
              },
              {
                key: "tunnels",
                header: "Tunnels / Conns",
                render: (r) => (
                  <span className="ot-mono">
                    {r.tunnel_count ?? 0} / {r.connection_count ?? 0}
                  </span>
                ),
              },
              {
                key: "status",
                header: "Status",
                render: (r) => <StatusPill tone={edgeTone(r.status)}>{r.status}</StatusPill>,
              },
              {
                key: "actions",
                header: "Actions",
                render: (r) => (
                  <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                    <Button
                      size="sm"
                      disabled={busyId === `edge-detail:${r.id}`}
                      onClick={() => {
                        clearError();
                        void getEdgeDetail(r.id).then((d) => {
                          if (d) setEdgeDetail(d);
                        });
                      }}
                    >
                      Detail
                    </Button>
                    <Button
                      size="sm"
                      onClick={() => {
                        clearError();
                        setEditingEdge(r);
                        setEdgeName(r.name);
                        setEdgePopId(r.pop_id);
                        setEdgeAdminUrl(r.admin_url);
                        setEdgeAdminToken("");
                        setEdgeEnabled(r.enabled);
                        setEdgeModalOpen(true);
                      }}
                    >
                      Edit
                    </Button>
                    <Button
                      size="sm"
                      disabled={!r.enabled || busyId === `edge:${r.id}`}
                      onClick={() => void edgeAction(r.id, "sync")}
                    >
                      Sync
                    </Button>
                    <Button
                      size="sm"
                      disabled={!r.enabled || busyId === `edge:${r.id}`}
                      onClick={() =>
                        setConfirmAction({
                          kind: "cordon-edge",
                          id: r.id,
                          name: r.name,
                          targetCordoned: !r.cordoned,
                        })
                      }
                    >
                      {r.cordoned ? "Uncordon" : "Cordon"}
                    </Button>
                    <Button
                      size="sm"
                      variant="danger"
                      disabled={busyId === `edge:${r.id}`}
                      onClick={() =>
                        setConfirmAction({
                          kind: "delete-edge",
                          id: r.id,
                          name: r.name,
                        })
                      }
                    >
                      Delete
                    </Button>
                  </div>
                ),
              },
            ]}
          />
        </Card>
      ) : null}

      {section === "routing" ? (
        <Card
          title="Hostname Routing & Mappings"
          action={
            <Button size="sm" variant="primary" onClick={() => setMappingOpen(true)}>
              Add Mapping
            </Button>
          }
        >
          <DataTable
            rows={snapshot.mappings}
            emptyLabel={loading ? "Loading mappings..." : "No hostname mappings registered"}
            columns={[
              {
                key: "host",
                header: "Hostname",
                render: (r) => <span className="ot-mono">{r.host}</span>,
              },
              {
                key: "tunnel_id",
                header: "Tunnel ID",
                render: (r) => <span className="ot-mono">{shortId(r.tunnel_id)}</span>,
              },
              {
                key: "tenant",
                header: "Tenant",
                render: (r) => r.tenant || "default",
              },
              {
                key: "action",
                header: "Action",
                render: (r) => (
                  <Button
                    size="sm"
                    variant="danger"
                    disabled={busyId === `unmap:${r.host}`}
                    onClick={() => setConfirmAction({ kind: "unmap", host: r.host })}
                  >
                    Remove
                  </Button>
                ),
              },
            ]}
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
              onClick={() =>
                setConfirmAction({
                  kind: "cordon",
                  targetCordoned: !snapshot.cordon.cordoned,
                })
              }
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

      <Dialog
        open={provisionOpen}
        onClose={() => setProvisionOpen(false)}
        title="Provision Tunnel"
        subtitle="Create a tunnel ID and one-time origin token."
        footer={
          <>
            <Button size="sm" onClick={() => setProvisionOpen(false)}>
              Cancel
            </Button>
            <Button
              type="submit"
              form="provision-tunnel-form"
              size="sm"
              variant="primary"
              disabled={busyId === "create-tunnel"}
            >
              {busyId === "create-tunnel" ? "Provisioning…" : "Create Tunnel"}
            </Button>
          </>
        }
      >
        <form
          id="provision-tunnel-form"
          onSubmit={(e) => {
            e.preventDefault();
            void createTunnel(tunName, tunTenant).then((res) => {
              if (res) {
                setProvisionOpen(false);
                setCreatedTunnel(res);
                setTunName("");
                setTunTenant("");
              }
            });
          }}
          style={{ display: "flex", flexDirection: "column", gap: 12 }}
        >
          <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
            <span className="ot-kpi-label">Tunnel Name</span>
            <input
              aria-label="Tunnel name"
              className="ot-input"
              placeholder="e.g. prod-api"
              value={tunName}
              onChange={(e) => setTunName(e.target.value)}
            />
          </label>
          <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
            <span className="ot-kpi-label">Tenant</span>
            <input
              aria-label="Tenant"
              className="ot-input"
              placeholder="default"
              value={tunTenant}
              onChange={(e) => setTunTenant(e.target.value)}
            />
          </label>
          {error ? (
            <div role="alert" style={{ color: "var(--ot-err-text)", fontSize: 13 }}>
              {error}
            </div>
          ) : null}
        </form>
      </Dialog>

      <Dialog
        open={createdTunnel !== null}
        onClose={() => setCreatedTunnel(null)}
        dismissible={false}
        title="Tunnel Provisioned"
        subtitle="Copy the origin token and CLI command now — the token is only shown once."
        maxWidth={560}
        footer={
          <Button size="sm" variant="primary" onClick={() => setCreatedTunnel(null)}>
            Done
          </Button>
        }
      >
        {createdTunnel ? (
          <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <div>
              <div className="ot-kpi-label">Tunnel ID</div>
              <div
                className="ot-mono"
                style={{
                  marginTop: 4,
                  padding: 10,
                  borderRadius: 6,
                  background: "var(--ot-surface-band)",
                  border: "1px solid var(--ot-border-hairline)",
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  gap: 8,
                  wordBreak: "break-all",
                }}
              >
                <span>{createdTunnel.tunnel_id}</span>
                <Button size="sm" onClick={() => copyText("tid", createdTunnel.tunnel_id)}>
                  {copiedField === "tid" ? "Copied" : "Copy"}
                </Button>
              </div>
            </div>
            {createdTunnel.origin_token || createdTunnel.token ? (
              <div>
                <div className="ot-kpi-label">Origin Token</div>
                <div
                  className="ot-mono"
                  style={{
                    marginTop: 4,
                    padding: 10,
                    borderRadius: 6,
                    background: "var(--ot-surface-band)",
                    border: "1px solid var(--ot-border-hairline)",
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "center",
                    gap: 8,
                    wordBreak: "break-all",
                  }}
                >
                  <span>{createdTunnel.origin_token || createdTunnel.token}</span>
                  <Button
                    size="sm"
                    onClick={() =>
                      copyText("tok", createdTunnel.origin_token || createdTunnel.token || "")
                    }
                  >
                    {copiedField === "tok" ? "Copied" : "Copy"}
                  </Button>
                </div>
              </div>
            ) : null}
            {createdTunnel.cli_command || createdTunnel.run_command ? (
              <div>
                <div className="ot-kpi-label">CLI Command</div>
                <div
                  className="ot-mono"
                  style={{
                    marginTop: 4,
                    padding: 10,
                    borderRadius: 6,
                    background: "var(--ot-surface-band)",
                    border: "1px solid var(--ot-border-hairline)",
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "center",
                    gap: 8,
                    wordBreak: "break-all",
                  }}
                >
                  <span>{createdTunnel.cli_command || createdTunnel.run_command}</span>
                  <Button
                    size="sm"
                    onClick={() =>
                      copyText(
                        "cmd",
                        createdTunnel.cli_command || createdTunnel.run_command || "",
                      )
                    }
                  >
                    {copiedField === "cmd" ? "Copied" : "Copy"}
                  </Button>
                </div>
              </div>
            ) : null}
          </div>
        ) : null}
      </Dialog>

      <Dialog
        open={mappingOpen}
        onClose={() => setMappingOpen(false)}
        title="Add / Update Hostname Mapping"
        subtitle="Route a public hostname to a 32-hex tunnel ID."
        footer={
          <>
            <Button size="sm" onClick={() => setMappingOpen(false)}>
              Cancel
            </Button>
            <Button
              type="submit"
              form="add-mapping-form"
              size="sm"
              variant="primary"
              disabled={!mapHost.trim() || !mapTid.trim() || busyId === `map:${mapHost}`}
            >
              Save Mapping
            </Button>
          </>
        }
      >
        <form
          id="add-mapping-form"
          onSubmit={(e) => {
            e.preventDefault();
            void upsertMapping(mapHost, mapTid).then((ok) => {
              if (ok) {
                setMappingOpen(false);
                setMapHost("");
                setMapTid("");
              }
            });
          }}
          style={{ display: "flex", flexDirection: "column", gap: 12 }}
        >
          <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
            <span className="ot-kpi-label">Hostname</span>
            <input
              aria-label="Hostname"
              className="ot-input ot-input--mono"
              placeholder="app.example.com"
              value={mapHost}
              onChange={(e) => setMapHost(e.target.value)}
            />
          </label>
          <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
            <span className="ot-kpi-label">Tunnel ID (32-hex)</span>
            <input
              aria-label="Tunnel ID (32-hex)"
              className="ot-input ot-input--mono"
              placeholder="32-hex tunnel ID"
              value={mapTid}
              onChange={(e) => setMapTid(e.target.value)}
            />
          </label>
          {error ? (
            <div role="alert" style={{ color: "var(--ot-err-text)", fontSize: 13 }}>
              {error}
            </div>
          ) : null}
        </form>
      </Dialog>

      <Dialog
        open={edgeModalOpen}
        onClose={() => {
          clearError();
          setEdgeModalOpen(false);
        }}
        title={editingEdge ? `Edit Edge: ${editingEdge.name}` : "Add Edge PoP"}
        footer={
          <>
            <Button onClick={() => setEdgeModalOpen(false)}>Cancel</Button>
            <Button
              type="submit"
              form="edge-modal-form"
              variant="primary"
              disabled={
                !edgeName.trim() ||
                !edgeAdminUrl.trim() ||
                busyId === "create-edge" ||
                (editingEdge ? busyId === `edge:${editingEdge.id}` : false)
              }
            >
              {editingEdge ? "Save Changes" : "Add Edge"}
            </Button>
          </>
        }
      >
        <form
          id="edge-modal-form"
          style={{ display: "flex", flexDirection: "column", gap: 12 }}
          onSubmit={(e) => {
            e.preventDefault();
            if (!edgeName.trim() || !edgeAdminUrl.trim()) return;
            void (async () => {
              const ok = editingEdge
                ? await updateEdge(editingEdge.id, {
                    name: edgeName.trim(),
                    pop_id: edgePopId.trim() || undefined,
                    admin_url: edgeAdminUrl.trim(),
                    admin_token: edgeAdminToken.trim() || undefined,
                    enabled: edgeEnabled,
                  })
                : await createEdge({
                    name: edgeName.trim(),
                    pop_id: edgePopId.trim() || undefined,
                    admin_url: edgeAdminUrl.trim(),
                    admin_token: edgeAdminToken.trim() || undefined,
                    enabled: edgeEnabled,
                  });
              if (ok) {
                setEdgeModalOpen(false);
              }
            })();
          }}
        >
          <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
            <span className="ot-kpi-label">Name</span>
            <input
              id="edge-name"
              className="ot-input"
              placeholder="e.g. bom-edge"
              value={edgeName}
              onChange={(e) => setEdgeName(e.target.value)}
            />
          </label>
          <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
            <span className="ot-kpi-label">PoP ID</span>
            <input
              id="edge-pop"
              className="ot-input ot-input--mono"
              placeholder="e.g. bom2 (optional, defaults to name)"
              value={edgePopId}
              onChange={(e) => setEdgePopId(e.target.value)}
            />
          </label>
          <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
            <span className="ot-kpi-label">Admin URL</span>
            <input
              id="edge-url"
              className="ot-input ot-input--mono"
              placeholder="https://edge-admin.internal or http://127.0.0.1:17842"
              value={edgeAdminUrl}
              onChange={(e) => setEdgeAdminUrl(e.target.value)}
            />
          </label>
          <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
            <span className="ot-kpi-label">
              {editingEdge ? "Admin Token (leave blank to keep existing)" : "Admin Token"}
            </span>
            <input
              id="edge-token"
              type="password"
              className="ot-input ot-input--mono"
              placeholder="Edge --admin-token bearer secret"
              value={edgeAdminToken}
              onChange={(e) => setEdgeAdminToken(e.target.value)}
            />
          </label>
          <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 13 }}>
            <input
              type="checkbox"
              checked={edgeEnabled}
              onChange={(e) => setEdgeEnabled(e.target.checked)}
            />
            Enabled for outbound snapshot sync and health polling
          </label>
          {error ? (
            <div role="alert" style={{ color: "var(--ot-err-text)", fontSize: 13 }}>
              {error}
            </div>
          ) : null}
        </form>
      </Dialog>

      <Dialog
        open={Boolean(edgeDetail)}
        onClose={() => {
          clearError();
          setEdgeDetail(null);
        }}
        title={edgeDetail ? `Edge Detail: ${edgeDetail.name}` : "Edge Detail"}
        footer={
          edgeDetail ? (
            <>
              <Button
                disabled={!edgeDetail.enabled || busyId === `edge:${edgeDetail.id}`}
                onClick={() => {
                  void edgeAction(edgeDetail.id, "discover").then((ok) => {
                    if (ok) {
                      void getEdgeDetail(edgeDetail.id).then((d) => {
                        if (d) setEdgeDetail(d);
                      });
                    }
                  });
                }}
              >
                Discover Peers
              </Button>
              <Button
                variant="primary"
                onClick={() => {
                  void getEdgeDetail(edgeDetail.id).then((d) => {
                    if (d) setEdgeDetail(d);
                  });
                }}
              >
                Refresh
              </Button>
              <Button onClick={() => setEdgeDetail(null)}>Close</Button>
            </>
          ) : null
        }
      >
        {edgeDetail ? (
          <div style={{ display: "grid", gap: 12, fontSize: 13 }}>
            <div
              style={{
                display: "grid",
                gridTemplateColumns: "minmax(100px, auto) minmax(0, 1fr)",
                gap: "6px 12px",
              }}
            >
              <span style={{ color: "var(--ot-ink-secondary)" }}>Status</span>
              <span>
                <StatusPill tone={edgeTone(edgeDetail.status)}>{edgeDetail.status}</StatusPill>
              </span>
              <span style={{ color: "var(--ot-ink-secondary)" }}>PoP ID</span>
              <span className="ot-mono" style={{ overflowWrap: "anywhere" }}>
                {edgeDetail.pop_id}
              </span>
              <span style={{ color: "var(--ot-ink-secondary)" }}>Admin URL</span>
              <span className="ot-mono" style={{ overflowWrap: "anywhere" }}>
                {edgeDetail.admin_url}
              </span>
              <span style={{ color: "var(--ot-ink-secondary)" }}>Version</span>
              <span className="ot-mono">{edgeDetail.version || "—"}</span>
              <span style={{ color: "var(--ot-ink-secondary)" }}>Snapshot Version</span>
              <span className="ot-mono">{edgeDetail.applied_snapshot_version ?? "—"}</span>
              <span style={{ color: "var(--ot-ink-secondary)" }}>Tunnels / Conns</span>
              <span className="ot-mono">
                {edgeDetail.tunnel_count ?? 0} / {edgeDetail.connection_count ?? 0}
              </span>
            </div>
            {edgeDetail.last_error ? (
              <div role="alert" style={{ color: "var(--ot-err-text)" }}>
                Last error: {edgeDetail.last_error}
              </div>
            ) : null}
            {error ? (
              <div role="alert" style={{ color: "var(--ot-err-text)" }}>
                {error}
              </div>
            ) : null}
            <div>
              <strong style={{ display: "block", marginBottom: 6 }}>
                Live Connections ({edgeDetail.connections?.length ?? 0})
              </strong>
              <DataTable
                rows={(edgeDetail.connections ?? []).slice(0, 50).map((c, idx) => ({
                  id: String(c.id ?? idx),
                  tunnel_id: typeof c.tunnel_id === "string" ? c.tunnel_id : undefined,
                  peer: typeof c.peer === "string" ? c.peer : undefined,
                  pop_id: typeof c.pop_id === "string" ? c.pop_id : undefined,
                }))}
                emptyLabel="No active origin connections on this edge"
                columns={[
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
                    key: "pop_id",
                    header: "PoP",
                    render: (r) => <span className="ot-mono">{r.pop_id || "—"}</span>,
                  },
                ]}
              />
            </div>
          </div>
        ) : null}
      </Dialog>

      <ConfirmDialog
        open={confirmAction !== null}
        busy={
          confirmAction?.kind === "drain"
            ? busyId === confirmAction.id
            : confirmAction?.kind === "unmap"
              ? busyId === `unmap:${confirmAction.host}`
              : confirmAction?.kind === "cordon"
                ? busyId === "cordon"
                : confirmAction
                  ? busyId === `edge:${confirmAction.id}`
                  : false
        }
        onClose={() => setConfirmAction(null)}
        onConfirm={() => {
          if (!confirmAction) return;
          const act = confirmAction;
          void (async () => {
            let ok = false;
            if (act.kind === "drain") {
              ok = await drainTunnel(act.id);
            } else if (act.kind === "unmap") {
              ok = await removeMapping(act.host);
            } else if (act.kind === "cordon") {
              ok = await toggleCordon(act.targetCordoned);
            } else if (act.kind === "delete-edge") {
              ok = await deleteEdge(act.id);
            } else if (act.kind === "cordon-edge") {
              ok = await edgeAction(act.id, "cordon", { cordoned: act.targetCordoned });
            } else if (act.kind === "drain-edge") {
              ok = await edgeAction(act.id, "drain", { draining: act.targetDraining });
            }
            if (ok) {
              setConfirmAction(null);
            }
          })();
        }}
        title={
          confirmAction?.kind === "drain"
            ? "Drain Tunnel"
            : confirmAction?.kind === "unmap"
              ? "Remove Hostname Mapping"
              : confirmAction?.kind === "delete-edge"
                ? "Delete Edge PoP"
                : confirmAction?.kind === "cordon-edge"
                  ? confirmAction.targetCordoned
                    ? "Cordon Edge PoP"
                    : "Uncordon Edge PoP"
                  : confirmAction?.kind === "drain-edge"
                    ? "Drain Edge PoP"
                    : confirmAction?.kind === "cordon" && !confirmAction.targetCordoned
                      ? "Lift Control Plane Cordon"
                      : "Cordon Control Plane"
        }
        confirmLabel={
          confirmAction?.kind === "drain"
            ? "Drain Tunnel"
            : confirmAction?.kind === "unmap"
              ? "Remove Mapping"
              : confirmAction?.kind === "delete-edge"
                ? "Delete Edge"
                : confirmAction?.kind === "cordon-edge"
                  ? confirmAction.targetCordoned
                    ? "Cordon Edge"
                    : "Uncordon Edge"
                  : confirmAction?.kind === "drain-edge"
                    ? "Drain Edge"
                    : confirmAction?.kind === "cordon" && !confirmAction.targetCordoned
                      ? "Lift Cordon"
                      : "Cordon Node"
        }
        variant={
          (confirmAction?.kind === "cordon" && !confirmAction.targetCordoned) ||
          (confirmAction?.kind === "cordon-edge" && !confirmAction.targetCordoned)
            ? "primary"
            : "danger"
        }
        description={
          <>
            {confirmAction?.kind === "drain" ? (
              <>
                Drain tunnel <span className="ot-mono">{shortId(confirmAction.id)}</span>? New
                registrations for this tunnel will be rejected while active streams finish.
              </>
            ) : confirmAction?.kind === "unmap" ? (
              <>
                Remove hostname mapping for{" "}
                <span className="ot-mono">{confirmAction.host}</span>? Edge PoPs will stop
                routing traffic for this host after sync.
              </>
            ) : confirmAction?.kind === "delete-edge" ? (
              <>
                Remove edge <span className="ot-mono">{confirmAction.name}</span> from Control?
                Control will stop syncing snapshots and polling this edge.
              </>
            ) : confirmAction?.kind === "cordon-edge" ? (
              <>
                {confirmAction.targetCordoned ? "Cordon" : "Uncordon"} edge{" "}
                <span className="ot-mono">{confirmAction.name}</span>?
              </>
            ) : confirmAction?.kind === "drain-edge" ? (
              <>
                Drain edge <span className="ot-mono">{confirmAction.name}</span>?
              </>
            ) : confirmAction?.kind === "cordon" && !confirmAction.targetCordoned ? (
              "Lift the control plane cordon? Origin tunnel registrations will resume."
            ) : (
              "Cordon the control plane? New origin tunnel registrations will be paused until the cordon is lifted."
            )}
            {error ? (
              <div
                role="alert"
                style={{ color: "var(--ot-err-text)", fontSize: 13, marginTop: 10 }}
              >
                {error}
              </div>
            ) : null}
          </>
        }
      />
    </SidebarShell>
  );
}
