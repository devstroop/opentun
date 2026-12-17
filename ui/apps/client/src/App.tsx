import { useEffect, useState } from "react";
import {
  Badge,
  Button,
  Card,
  DataTable,
  SidebarShell,
  StatusPill,
  type NavGroup,
} from "@opentun/ui";
import { PrivateNetworkView } from "./PrivateNetworkView";
import { ServiceAccessView } from "./ServiceAccessView";
import type { ClientSection } from "./types";
import { useClientData } from "./useClientData";

const TITLES: Record<ClientSection, string> = {
  services: "Service Access",
  network: "Private Network (L3 TUN)",
  profiles: "Profiles & Access Rules",
};

export function App() {
  const [section, setSection] = useState<ClientSection>("services");
  const [dark, setDark] = useState(false);
  const {
    loading,
    busy,
    error,
    state,
    refresh,
    connectService,
    disconnectService,
    togglePrivateNetwork,
    startSsoLogin,
    dismissOnboarding,
  } = useClientData();

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", dark ? "dark" : "light");
  }, [dark]);

  const activeProfile =
    state.profiles.find((p) => p.active)?.name ??
    state.profiles[0]?.name ??
    "default";

  const hasConnectedService = state.service_connections.some(
    (svc) => svc.connected,
  );
  const l3Active =
    state.private_network.enabled && state.private_network.active;

  const navGroups: NavGroup[] = [
    {
      label: "Workspace",
      items: [
        {
          id: "services",
          label: "Service Access",
          count: state.service_connections.length,
        },
        {
          id: "network",
          label: "Private Network",
          count: state.private_network.split_tunnel_routes.length,
        },
        {
          id: "profiles",
          label: "Profiles & Rules",
          count: state.profiles.length,
        },
      ],
    },
  ];

  return (
    <SidebarShell
      brandTitle="opentun"
      brandSubtitle="Client Access"
      groups={navGroups}
      activeId={section}
      onSelect={(id) => setSection(id as ClientSection)}
      topbarTitle={TITLES[section]}
      topbarRight={
        <>
          <StatusPill tone={hasConnectedService || l3Active ? "ok" : "warn"}>
            {hasConnectedService || l3Active ? "Connected" : "Standby"}
          </StatusPill>
          <Button size="sm" onClick={() => setDark((d) => !d)}>
            {dark ? "Light" : "Dark"}
          </Button>
          <Button size="sm" onClick={refresh} disabled={loading}>
            {loading ? "Refreshing…" : "Refresh"}
          </Button>
        </>
      }
      sidebarFooter={
        <>
          <span>Edge: {state.edge_addr}</span>
          <span>Profile: {activeProfile}</span>
          <span>v{state.version}</span>
        </>
      }
    >
      {state.first_run_onboarding_pending ? (
        <Card
          title="Welcome to OpenTun Client"
          action={
            <div style={{ display: "flex", gap: 8 }}>
              <Button
                size="sm"
                variant="primary"
                disabled={busy}
                onClick={() => void startSsoLogin()}
              >
                Sign in with SSO
              </Button>
              <Button
                size="sm"
                disabled={busy}
                onClick={() => void dismissOnboarding()}
              >
                Dismiss
              </Button>
            </div>
          }
        >
          <p style={{ margin: 0, color: "var(--ot-ink-secondary)" }}>
            Authenticate with your organization SSO provider to unlock private
            service access and split-tunnel routing.
          </p>
        </Card>
      ) : null}

      {error ? (
        <Card>
          <div
            role="alert"
            aria-live="assertive"
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 12,
            }}
          >
            <span style={{ color: "var(--ot-ink-secondary)", fontWeight: 500 }}>
              {error}
            </span>
            <Button size="sm" onClick={refresh}>
              Retry
            </Button>
          </div>
        </Card>
      ) : null}

      {section === "services" ? (
        <ServiceAccessView
          state={state}
          loading={loading}
          busy={busy}
          onConnect={connectService}
          onDisconnect={disconnectService}
        />
      ) : null}

      {section === "network" ? (
        <PrivateNetworkView
          state={state}
          busy={busy}
          onToggle={togglePrivateNetwork}
        />
      ) : null}

      {section === "profiles" ? (
        <>
          <Card
            title="Identity & SSO"
            action={
              <Button
                size="sm"
                variant="primary"
                disabled={busy}
                onClick={() => void startSsoLogin()}
              >
                Sign in with SSO
              </Button>
            }
          >
            <div style={{ display: "flex", gap: 16, flexWrap: "wrap" }}>
              <div>
                <div className="ot-kpi-label">Authenticated User</div>
                <div className="ot-mono" style={{ marginTop: 4 }}>
                  {state.authenticated_user ?? "Not signed in"}
                </div>
              </div>
              <div>
                <div className="ot-kpi-label">Allowed Targets</div>
                <div className="ot-mono" style={{ marginTop: 4 }}>
                  {state.allowed_targets.length > 0
                    ? state.allowed_targets.join(", ")
                    : "None (fail-closed)"}
                </div>
              </div>
            </div>
          </Card>

          <Card title="Organization Profiles">
            <DataTable
              rows={state.profiles}
              emptyLabel="No profiles configured"
              columns={[
                {
                  key: "name",
                  header: "Organization",
                  render: (r) => r.name,
                },
                {
                  key: "edge_addr",
                  header: "Edge Endpoint",
                  render: (r) => <span className="ot-mono">{r.edge_addr}</span>,
                },
                {
                  key: "sso_provider",
                  header: "SSO Provider",
                  render: (r) => r.sso_provider,
                },
                {
                  key: "active",
                  header: "Status",
                  render: (r) => (
                    <Badge tone={r.active ? "ok" : "info"}>
                      {r.active ? "Active" : "Saved"}
                    </Badge>
                  ),
                },
              ]}
            />
          </Card>
        </>
      ) : null}
    </SidebarShell>
  );
}
