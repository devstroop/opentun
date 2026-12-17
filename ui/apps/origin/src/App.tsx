import { useEffect, useState } from "react";
import {
  AppShell,
  Button,
  Card,
  LogViewer,
  StatusPill,
  Tabs,
  TraceFooter,
} from "@opentun/ui";
import { OriginOverview } from "./OriginOverview";
import type { OriginTab } from "./types";
import { useOriginData } from "./useOriginData";
import { useOriginLogs } from "./useOriginLogs";

export function App() {
  const [tab, setTab] = useState<OriginTab>("overview");
  const [dark, setDark] = useState(false);
  const [tokenInput, setTokenInput] = useState("");
  const { token, authRequired, loading, error, snapshot, signIn, refresh } =
    useOriginData();
  const { logs, wsState, paused, togglePaused, clearLogs } = useOriginLogs(
    tab === "logs",
    token,
  );

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", dark ? "dark" : "light");
  }, [dark]);

  return (
    <AppShell
      title="Origin Connector"
      subtitle={window.location.host || "127.0.0.1:20241"}
      headerRight={
        <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
          <Tabs
            tabs={[
              { id: "overview", label: "Overview & Routes" },
              { id: "logs", label: "Live Logs" },
            ]}
            activeId={tab}
            onChange={(id) => setTab(id as OriginTab)}
          />
          <StatusPill tone={snapshot.healthy ? "ok" : "err"}>
            {snapshot.healthy ? "Healthy" : "Degraded"}
          </StatusPill>
          <Button size="sm" onClick={() => setDark((d) => !d)}>
            {dark ? "Light" : "Dark"}
          </Button>
          <Button size="sm" onClick={refresh} disabled={loading}>
            {loading ? "Refreshing…" : "Refresh"}
          </Button>
        </div>
      }
      footer={
        <TraceFooter
          items={[
            `Ready: ${snapshot.ready ? "yes" : "no"}`,
            `Reload: ${snapshot.reloadStatus}`,
            `Logs WS: ${wsState}`,
          ]}
          right={<span>Opentun Origin Management</span>}
        />
      }
    >
      {authRequired ? (
        <Card title="Management Token Required">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              signIn(tokenInput);
            }}
            style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}
          >
            <input
              type="password"
              className="ot-input ot-input--mono"
              placeholder="Enter management admin token"
              value={tokenInput}
              onChange={(e) => setTokenInput(e.target.value)}
              style={{ maxWidth: 340 }}
            />
            <Button type="submit" variant="primary" size="sm">
              Authenticate
            </Button>
          </form>
        </Card>
      ) : null}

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

      {tab === "overview" ? (
        <OriginOverview snapshot={snapshot} loading={loading} />
      ) : (
        <Card
          title="Live Log Stream (/logs)"
          action={
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <StatusPill
                tone={
                  wsState === "connected" ? "ok" : wsState === "error" ? "err" : "warn"
                }
              >
                {wsState === "connected"
                  ? paused
                    ? "Paused"
                    : "Streaming"
                  : wsState === "error"
                    ? "Error"
                    : "Disconnected"}
              </StatusPill>
              <Button size="sm" onClick={togglePaused}>
                {paused ? "Resume" : "Pause"}
              </Button>
              <Button size="sm" onClick={clearLogs}>
                Clear
              </Button>
            </div>
          }
        >
          <LogViewer
            lines={logs}
            emptyLabel={
              wsState === "connected"
                ? "Connected — waiting for log lines..."
                : "Waiting to connect to /logs WebSocket..."
            }
          />
        </Card>
      )}
    </AppShell>
  );
}
