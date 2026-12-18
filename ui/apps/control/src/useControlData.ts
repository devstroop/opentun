import { useCallback, useEffect, useRef, useState } from "react";
import { fetchJson } from "@opentun/ui";
import {
  asArray,
  type AuditRow,
  type ConnectionRow,
  type ControlSnapshot,
  type CreatedTunnelResult,
  type HostnameMappingRow,
  type TenantRow,
  type TunnelRow,
} from "./types";

const TOKEN_KEY = "opentun_control_token";

function deepEqual(
  a: unknown,
  b: unknown,
  seen = new WeakMap<object, WeakSet<object>>(),
): boolean {
  if (Object.is(a, b)) return true;
  if (typeof a !== typeof b || a === null || b === null || typeof a !== "object") {
    return false;
  }
  const objA = a as object;
  const objB = b as object;
  let visitedForA = seen.get(objA);
  if (visitedForA?.has(objB)) return true;
  if (!visitedForA) {
    visitedForA = new WeakSet<object>();
    seen.set(objA, visitedForA);
  }
  visitedForA.add(objB);

  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) {
      return false;
    }
    return a.every((item, idx) => deepEqual(item, b[idx], seen));
  }
  const recA = a as Record<string, unknown>;
  const recB = b as Record<string, unknown>;
  const keysA = Object.keys(recA);
  const keysB = Object.keys(recB);
  if (keysA.length !== keysB.length) return false;
  return keysA.every(
    (k) =>
      Object.prototype.hasOwnProperty.call(recB, k) &&
      deepEqual(recA[k], recB[k], seen),
  );
}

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
    mappings: [],
    tenants: [],
    audit: [],
    cordon: { cordoned: false },
  });

  const loadData = useCallback(async (activeToken: string, silent = false) => {
    const reqSeq = ++requestSeqRef.current;
    if (!silent) {
      setLoading(true);
      setError(null);
    }
    const opts = activeToken ? { token: activeToken } : {};

    try {
      const tunnelsRaw = await fetchJson<unknown>("/admin/tunnels", {}, opts);
      if (reqSeq !== requestSeqRef.current || signedOutRef.current) {
        return;
      }
      setAuthRequired(false);

      const [
        connsRes,
        mappingsRes,
        tenantsRes,
        auditRes,
        cordonRes,
        versionRes,
        healthRes,
      ] = await Promise.allSettled([
        fetchJson<unknown>("/admin/connections", {}, opts),
        fetchJson<unknown>("/admin/hostname-mappings", {}, opts),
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

      const normalizedTunnels: TunnelRow[] = asArray<Record<string, unknown>>(
        tunnelsRaw,
        ["tunnels", "items", "data"],
      ).map((raw, idx) => {
        const rawConns = raw.connections;
        const connList = Array.isArray(rawConns)
          ? (rawConns as Record<string, unknown>[])
          : null;
        const firstPeer =
          connList && connList.length > 0 && typeof connList[0]?.remote === "string"
            ? connList[0].remote
            : undefined;
        return {
          id: String(raw.id ?? raw.tunnel_id ?? `unknown-${idx}`),
          name: typeof raw.name === "string" ? raw.name : undefined,
          tenant: typeof raw.tenant === "string" ? raw.tenant : undefined,
          connections: connList
            ? connList.length
            : typeof raw.connection_count === "number"
              ? raw.connection_count
              : typeof rawConns === "number"
                ? rawConns
                : 0,
          remote_peer:
            typeof raw.remote_peer === "string" ? raw.remote_peer : firstPeer,
          status: typeof raw.status === "string" ? raw.status : undefined,
          draining: Boolean(raw.draining),
        };
      });

      const normalizedConnections: ConnectionRow[] =
        connsRes.status === "fulfilled"
          ? asArray<Record<string, unknown>>(connsRes.value, [
              "connections",
              "items",
              "data",
            ]).map((raw) => ({
              id:
                typeof raw.id === "string"
                  ? raw.id
                  : typeof raw.conn_uuid === "string"
                    ? raw.conn_uuid
                    : undefined,
              tunnel_id:
                typeof raw.tunnel_id === "string" ? raw.tunnel_id : undefined,
              peer:
                typeof raw.peer === "string"
                  ? raw.peer
                  : typeof raw.remote === "string"
                    ? raw.remote
                    : undefined,
              transport:
                typeof raw.transport === "string" ? raw.transport : undefined,
              state: typeof raw.state === "string" ? raw.state : undefined,
            }))
          : [];

      const nextSnapshot: ControlSnapshot = {
        version: versionVal,
        healthy: healthRes.status === "fulfilled",
        tunnels: normalizedTunnels,
        connections: normalizedConnections,
        mappings:
          mappingsRes.status === "fulfilled"
            ? asArray<HostnameMappingRow>(mappingsRes.value, ["mappings", "items", "data"])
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
      };
      setSnapshot((prev) => (deepEqual(prev, nextSnapshot) ? prev : nextSnapshot));
      setError(null);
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

  useEffect(() => {
    if (signedOut || authRequired) {
      return;
    }
    const timer = window.setInterval(() => {
      void loadData(token, true);
    }, 5000);
    return () => window.clearInterval(timer);
  }, [loadData, token, signedOut, authRequired]);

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

  const createTunnel = async (
    name: string,
    tenant: string,
  ): Promise<CreatedTunnelResult | null> => {
    setBusyId("create-tunnel");
    setError(null);
    try {
      const res = await fetchJson<CreatedTunnelResult>(
        "/admin/tunnels",
        {
          method: "POST",
          body: JSON.stringify({
            name: name.trim() || undefined,
            tenant: tenant.trim() || undefined,
          }),
        },
        token ? { token } : {},
      );
      await loadData(token);
      return res;
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create tunnel");
      return null;
    } finally {
      setBusyId(null);
    }
  };

  const upsertMapping = async (host: string, tunnelId: string): Promise<boolean> => {
    setBusyId(`map:${host}`);
    setError(null);
    try {
      const res = await fetchJson<{ applied?: number }>(
        "/admin/hostname-mappings",
        {
          method: "POST",
          body: JSON.stringify({
            mappings: [{ host: host.trim(), tunnel_id: tunnelId.trim() }],
          }),
        },
        token ? { token } : {},
      );
      if ((res.applied ?? 0) < 1) {
        setError("Mapping was rejected (check hostname and 32-hex tunnel ID).");
        return false;
      }
      await loadData(token);
      return true;
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save mapping");
      return false;
    } finally {
      setBusyId(null);
    }
  };

  const removeMapping = async (host: string) => {
    setBusyId(`unmap:${host}`);
    setError(null);
    try {
      await fetchJson(
        "/admin/hostname-mappings",
        {
          method: "POST",
          body: JSON.stringify({ remove: [host] }),
        },
        token ? { token } : {},
      );
      await loadData(token);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to remove mapping");
    } finally {
      setBusyId(null);
    }
  };

  const downloadDiagnostics = async () => {
    setBusyId("diagnostics");
    setError(null);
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
      a.download = "opentun-control-diagnostics.json";
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to download diagnostics");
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
    createTunnel,
    drainTunnel,
    toggleCordon,
    upsertMapping,
    removeMapping,
    downloadDiagnostics,
  };
}
