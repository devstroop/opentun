import { useEffect, useState } from "react";
import {
  AppShell,
  Button,
  Card,
  fetchJson,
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
  const [logLevel, setLogLevel] = useState("");
  const [logTarget, setLogTarget] = useState("");
  const [logSearch, setLogSearch] = useState("");
  const [diagBusy, setDiagBusy] = useState(false);
  const [diagError, setDiagError] = useState<string | null>(null);
  const { token, authRequired, loading, error, snapshot, signIn, refresh } =
    useOriginData();
  const { logs, wsState, paused, togglePaused, clearLogs } = useOriginLogs(
    tab === "logs",
    token,
    { level: logLevel, target: logTarget, search: logSearch },
  );

  const downloadDiagnostics = async () => {
    setDiagBusy(true);
    setDiagError(null);
    try {
      const bundle = await fetchJson<unknown>(
        "/diagnostics/bundle",
        {},
        token ? { token } : {},
      );
      const blob = new Blob([JSON.stringify(bundle, null, 2)], {
        type: "application/json",
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "opentun-origin-diagnostics.json";
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setDiagError(
        err instanceof Error ? err.message : "Failed to download diagnostic bundle.",
      );
    } finally {
      setDiagBusy(false);
    }
  };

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
          <Button
            size="sm"
            onClick={() => void downloadDiagnostics()}
            disabled={diagBusy}
          >
            {diagBusy ? "Bundling…" : "Diagnostics"}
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
            <span style={{ color: "var(--ot-err-text)", fontWeight: 500 }}>
              {error}
            </span>
            <Button size="sm" onClick={refresh}>
              Retry
            </Button>
          </div>
        </Card>
      ) : null}

      {diagError ? (
        <Card>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12 }}>
            <span style={{ color: "var(--ot-err-text)", fontWeight: 500 }}>
              {diagError}
            </span>
            <div style={{ display: "flex", gap: 8 }}>
              <Button size="sm" onClick={() => void downloadDiagnostics()}>
                Retry Diagnostics
              </Button>
              <Button size="sm" onClick={() => setDiagError(null)}>
                Dismiss
              </Button>
            </div>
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
          <div
            style={{
              display: "flex",
              gap: 8,
              flexWrap: "wrap",
              marginBottom: 12,
            }}
          >
            <select
              aria-label="Log level filter"
              className="ot-input"
              value={logLevel}
              onChange={(e) => setLogLevel(e.target.value)}
              style={{ maxWidth: 140 }}
            >
              <option value="">All levels</option>
              <option value="error">ERROR</option>
              <option value="warn">WARN</option>
              <option value="info">INFO</option>
              <option value="debug">DEBUG</option>
            </select>
            <input
              aria-label="Log target filter"
              className="ot-input ot-input--mono"
              placeholder="Target (e.g. opentun::proxy)"
              value={logTarget}
              onChange={(e) => setLogTarget(e.target.value)}
              style={{ maxWidth: 240 }}
            />
            <input
              aria-label="Log text search"
              className="ot-input"
              placeholder="Search message…"
              value={logSearch}
              onChange={(e) => setLogSearch(e.target.value)}
              style={{ maxWidth: 240 }}
            />
          </div>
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
