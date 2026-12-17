import { useEffect, useState } from "react";
import {
  Button,
  Card,
  EmptyState,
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
  const { loading, error, snapshot, refresh } = useClientData();

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", dark ? "dark" : "light");
  }, [dark]);

  const navGroups: NavGroup[] = [
    {
      label: "Workspace",
      items: [
        { id: "services", label: "Service Access", count: snapshot.services.length },
        { id: "network", label: "Private Network", count: snapshot.routes.length },
        { id: "profiles", label: "Profiles & Rules" },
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
          <StatusPill tone={snapshot.connected ? "ok" : "warn"}>
            {snapshot.connected ? "Edge Connected" : "Disconnected"}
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
          <span>Edge: {snapshot.edge}</span>
          <span>Profile: {snapshot.profile}</span>
        </>
      }
    >
      {error ? (
        <Card>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12 }}>
            <span style={{ color: "var(--ot-ink-secondary)", fontWeight: 500 }}>{error}</span>
            <Button size="sm" onClick={refresh}>
              Retry
            </Button>
          </div>
        </Card>
      ) : null}

      {section === "services" ? (
        <ServiceAccessView snapshot={snapshot} loading={loading} />
      ) : null}

      {section === "network" ? <PrivateNetworkView snapshot={snapshot} /> : null}

      {section === "profiles" ? (
        <Card title="Active Profile & Access">
          <EmptyState
            title={`Profile: ${snapshot.profile}`}
            description="SSO sign-in, token renewal, and profile switching will connect here once client daemon auth endpoints are exposed."
          />
        </Card>
      ) : null}
    </SidebarShell>
  );
}
