import { useCallback, useEffect, useRef, useState } from "react";
import { fetchJson } from "@opentun/ui";
import {
  asArray,
  type AuditRow,
  type ConnectionRow,
  type ControlSnapshot,
  type TenantRow,
  type TunnelRow,
} from "./types";

const TOKEN_KEY = "opentun_control_token";

export function useControlData() {
  const [token, setToken] = useState<string>(
    () => sessionStorage.getItem(TOKEN_KEY) ?? "",
  );
  const [signedOut, setSignedOut] = useState(false);
  const [authNonce, setAuthNonce] = useState(0);
  const [authRequired, setAuthRequired] = useState(false);
  const requestSeqRef = useRef(0);
  const signedOutRef = useRef(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [snapshot, setSnapshot] = useState<ControlSnapshot>({
    version: "—",
    healthy: true,
    tunnels: [],
    connections: [],
    tenants: [],
    audit: [],
    cordon: { cordoned: false },
  });

  const loadData = useCallback(async (activeToken: string) => {
    const reqSeq = ++requestSeqRef.current;
    setLoading(true);
    setError(null);
    const opts = activeToken ? { token: activeToken } : {};

    try {
      const tunnelsRaw = await fetchJson<unknown>("/admin/tunnels", {}, opts);
      if (reqSeq !== requestSeqRef.current || signedOutRef.current) {
        return;
      }
      setAuthRequired(false);

      const [connsRes, tenantsRes, auditRes, cordonRes, versionRes, healthRes] =
        await Promise.allSettled([
          fetchJson<unknown>("/admin/connections", {}, opts),
          fetchJson<unknown>("/admin/tenants", {}, opts),
          fetchJson<unknown>("/admin/audit", {}, opts),
          fetchJson<unknown>("/admin/cordon", {}, opts),
          fetchJson<unknown>("/version", {}, opts),
          fetchJson<unknown>("/healthz", {}, opts),
        ]);

      if (reqSeq !== requestSeqRef.current || signedOutRef.current) {
        return;
      }

      const versionVal =
        versionRes.status === "fulfilled" &&
        versionRes.value &&
        typeof versionRes.value === "object"
          ? String((versionRes.value as Record<string, unknown>).version ?? "—")
          : "—";

      const cordonObj =
        cordonRes.status === "fulfilled" &&
        cordonRes.value &&
        typeof cordonRes.value === "object"
          ? (cordonRes.value as Record<string, unknown>)
          : {};

      setSnapshot({
        version: versionVal,
        healthy: healthRes.status === "fulfilled",
        tunnels: asArray<TunnelRow>(tunnelsRaw, ["tunnels", "items", "data"]),
        connections:
          connsRes.status === "fulfilled"
            ? asArray<ConnectionRow>(connsRes.value, ["connections", "items", "data"])
            : [],
        tenants:
          tenantsRes.status === "fulfilled"
            ? asArray<TenantRow>(tenantsRes.value, ["tenants", "items", "data"])
            : [],
        audit:
          auditRes.status === "fulfilled"
            ? asArray<AuditRow>(auditRes.value, ["entries", "audit", "items", "events"])
            : [],
        cordon: {
          cordoned: Boolean(cordonObj.cordoned ?? cordonObj.enabled ?? false),
          reason:
            typeof cordonObj.reason === "string" ? cordonObj.reason : undefined,
        },
      });
    } catch (err) {
      if (reqSeq !== requestSeqRef.current || signedOutRef.current) {
        return;
      }
      const msg = err instanceof Error ? err.message : String(err);
      if (
        msg.includes("401") ||
        msg.includes("403") ||
        msg.toLowerCase().includes("unauthorized")
      ) {
        setAuthRequired(true);
        setError(null);
      } else {
        setError(msg || "Unable to reach opentun-control admin API.");
      }
    } finally {
      if (reqSeq === requestSeqRef.current) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    if (!signedOut) {
      void loadData(token);
    }
  }, [loadData, token, signedOut, authNonce]);

  const signIn = (rawToken: string) => {
    const cleaned = rawToken.trim();
    sessionStorage.setItem(TOKEN_KEY, cleaned);
    signedOutRef.current = false;
    setSignedOut(false);
    setToken(cleaned);
    setAuthNonce((n) => n + 1);
  };

  const signOut = () => {
    sessionStorage.removeItem(TOKEN_KEY);
    signedOutRef.current = true;
    requestSeqRef.current += 1;
    setSignedOut(true);
    setToken("");
    setLoading(false);
    setAuthRequired(true);
  };

  const drainTunnel = async (tunnelId: string) => {
    setBusyId(tunnelId);
    setError(null);
    try {
      await fetchJson(
        `/admin/tunnels/${encodeURIComponent(tunnelId)}/drain`,
        { method: "POST" },
        token ? { token } : {},
      );
      await loadData(token);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to drain tunnel");
    } finally {
      setBusyId(null);
    }
  };

  const toggleCordon = async () => {
    setBusyId("cordon");
    setError(null);
    try {
      await fetchJson(
        "/admin/cordon",
        {
          method: "POST",
          body: JSON.stringify({ cordoned: !snapshot.cordon.cordoned }),
        },
        token ? { token } : {},
      );
      await loadData(token);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update cordon state");
    } finally {
      setBusyId(null);
    }
  };

  return {
    token,
    authRequired,
    loading,
    error,
    busyId,
    snapshot,
    refresh: () => void loadData(token),
    signIn,
    signOut,
    drainTunnel,
    toggleCordon,
  };
}
