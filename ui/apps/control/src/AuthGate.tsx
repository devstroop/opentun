import { useState, type FormEvent } from "react";
import { AppShell, Badge, Button, Card, TraceFooter } from "@opentun/ui";

export function AuthGate({
  dark,
  onToggleTheme,
  onSubmitToken,
}: {
  dark: boolean;
  onToggleTheme: () => void;
  onSubmitToken: (token: string) => void;
}) {
  const [tokenInput, setTokenInput] = useState("");

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    onSubmitToken(tokenInput);
    setTokenInput("");
  };

  return (
    <AppShell
      title="opentun"
      subtitle="Control Plane"
      headerRight={
        <Button size="sm" onClick={onToggleTheme}>
          {dark ? "Light mode" : "Dark mode"}
        </Button>
      }
      footer={
        <TraceFooter
          items={["API: /api/v1/*", "Auth: Bearer Token"]}
          right={<span>Opentun Control Console</span>}
        />
      }
    >
      <div
        style={{
          flex: 1,
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          padding: "48px 0",
        }}
      >
        <div style={{ width: "100%", maxWidth: 440 }}>
          <Card>
            <form
              onSubmit={handleSubmit}
              style={{ display: "flex", flexDirection: "column", gap: 16, padding: 8 }}
            >
              <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                <Badge tone="info">Admin Authentication</Badge>
                <h1 style={{ margin: "6px 0 0", fontSize: 22, fontWeight: 600 }}>
                  Sign in to Control Console
                </h1>
                <p style={{ margin: 0, color: "var(--ot-ink-secondary)", fontSize: 13 }}>
                  Enter your admin bearer token to inspect tunnels, tenants, cordon state,
                  and audit logs.
                </p>
              </div>

              <label style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                <span style={{ fontSize: 13, fontWeight: 500 }}>Admin token</span>
                <input
                  className="ot-input ot-input--mono"
                  type="password"
                  value={tokenInput}
                  onChange={(e) => setTokenInput(e.target.value)}
                  placeholder="Enter bearer token"
                  autoFocus
                  required
                />
              </label>

              <Button type="submit" variant="primary">
                Unlock console
              </Button>
            </form>
          </Card>
        </div>
      </div>
    </AppShell>
  );
}
