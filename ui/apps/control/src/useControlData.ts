import { useCallback, useEffect, useRef, useState } from "react";
import { fetchJson } from "@opentun/ui";
import {
  asArray,
  type AuditRow,
  type ConnectionRow,
  type ControlSnapshot,
  type CreatedTunnelResult,
  type EdgeDetail,
  type EdgeRow,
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
  const errorSourceRef = useRef<"load" | "action" | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [snapshot, setSnapshot] = useState<ControlSnapshot>({
    version: "—",
    healthy: true,
    tunnels: [],
    connections: [],
    edges: [],
    mappings: [],
    tenants: [],
    audit: [],
    cordon: { cordoned: false },
  });

  const loadData = useCallback(async (activeToken: string, silent = false) => {
    const reqSeq = ++requestSeqRef.current;
    if (!silent) {
      setLoading(true);
      errorSourceRef.current = null;
      setError(null);
    }
    const opts = activeToken ? { token: activeToken } : {};

    try {
      const tunnelsRaw = await fetchJson<unknown>("/api/v1/tunnels", {}, opts);
      if (reqSeq !== requestSeqRef.current || signedOutRef.current) {
        return;
      }
      setAuthRequired(false);

      const [
        connsRes,
        edgesRes,
        mappingsRes,
        tenantsRes,
        auditRes,
        cordonRes,
        versionRes,
        healthRes,
      ] = await Promise.allSettled([
        fetchJson<unknown>("/api/v1/connections", {}, opts),
        fetchJson<unknown>("/api/v1/edges", {}, opts),
        fetchJson<unknown>("/api/v1/hostname-mappings", {}, opts),
        fetchJson<unknown>("/api/v1/tenants", {}, opts),
        fetchJson<unknown>("/api/v1/audit", {}, opts),
        fetchJson<unknown>("/api/v1/cordon", {}, opts),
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
          pops: Array.isArray(raw.pops)
            ? raw.pops.filter((p): p is string => typeof p === "string")
            : undefined,
          status: typeof raw.status === "string" ? raw.status : undefined,
          draining: Boolean(raw.draining),
        };
      });

      const normalizedEdges: EdgeRow[] =
        edgesRes.status === "fulfilled"
          ? asArray<EdgeRow>(edgesRes.value, ["edges", "items", "data"])
          : [];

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
              pop_id:
                typeof raw.pop_id === "string" ? raw.pop_id : undefined,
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
        edges: normalizedEdges,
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
      if (!silent || errorSourceRef.current === "load") {
        errorSourceRef.current = null;
        setError(null);
      }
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
        errorSourceRef.current = null;
        setError(null);
      } else {
        errorSourceRef.current = "load";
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

  const clearError = useCallback(() => {
    errorSourceRef.current = null;
    setError(null);
  }, []);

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

  const drainTunnel = async (tunnelId: string): Promise<boolean> => {
    setBusyId(tunnelId);
    errorSourceRef.current = null;
    setError(null);
    try {
      await fetchJson(
        `/api/v1/tunnels/${encodeURIComponent(tunnelId)}/drain`,
        { method: "POST" },
        token ? { token } : {},
      );
      await loadData(token);
      return true;
    } catch (err) {
      errorSourceRef.current = "action";
      setError(err instanceof Error ? err.message : "Failed to drain tunnel");
      return false;
    } finally {
      setBusyId(null);
    }
  };

  const toggleCordon = async (targetCordoned?: boolean): Promise<boolean> => {
    setBusyId("cordon");
    errorSourceRef.current = null;
    setError(null);
    const nextCordoned = targetCordoned ?? !snapshot.cordon.cordoned;
    try {
      await fetchJson(
        "/api/v1/cordon",
        {
          method: "POST",
          body: JSON.stringify({ cordoned: nextCordoned }),
        },
        token ? { token } : {},
      );
      await loadData(token);
      return true;
    } catch (err) {
      errorSourceRef.current = "action";
      setError(err instanceof Error ? err.message : "Failed to update cordon state");
      return false;
    } finally {
      setBusyId(null);
    }
  };

  const createTunnel = async (
    name: string,
    tenant: string,
  ): Promise<CreatedTunnelResult | null> => {
    setBusyId("create-tunnel");
    errorSourceRef.current = null;
    setError(null);
    try {
      const res = await fetchJson<CreatedTunnelResult>(
        "/api/v1/tunnels",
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
      errorSourceRef.current = "action";
      setError(err instanceof Error ? err.message : "Failed to create tunnel");
      return null;
    } finally {
      setBusyId(null);
    }
  };

  const upsertMapping = async (host: string, tunnelId: string): Promise<boolean> => {
    setBusyId(`map:${host}`);
    errorSourceRef.current = null;
    setError(null);
    try {
      const res = await fetchJson<{ applied?: number }>(
        "/api/v1/hostname-mappings",
        {
          method: "POST",
          body: JSON.stringify({
            mappings: [{ host: host.trim(), tunnel_id: tunnelId.trim() }],
          }),
        },
        token ? { token } : {},
      );
      if ((res.applied ?? 0) < 1) {
        errorSourceRef.current = "action";
        setError("Mapping was rejected (check hostname and 32-hex tunnel ID).");
        return false;
      }
      await loadData(token);
      return true;
    } catch (err) {
      errorSourceRef.current = "action";
      setError(err instanceof Error ? err.message : "Failed to save mapping");
      return false;
    } finally {
      setBusyId(null);
    }
  };

  const removeMapping = async (host: string): Promise<boolean> => {
    setBusyId(`unmap:${host}`);
    errorSourceRef.current = null;
    setError(null);
    try {
      await fetchJson(
        "/api/v1/hostname-mappings",
        {
          method: "POST",
          body: JSON.stringify({ remove: [host] }),
        },
        token ? { token } : {},
      );
      await loadData(token);
      return true;
    } catch (err) {
      errorSourceRef.current = "action";
      setError(err instanceof Error ? err.message : "Failed to remove mapping");
      return false;
    } finally {
      setBusyId(null);
    }
  };

  const createEdge = async (payload: {
    id?: string;
    name: string;
    pop_id?: string;
    admin_url: string;
    admin_token?: string;
    ca_pem?: string;
    enabled?: boolean;
  }): Promise<boolean> => {
    setBusyId("create-edge");
    errorSourceRef.current = null;
    setError(null);
    try {
      await fetchJson(
        "/api/v1/edges",
        {
          method: "POST",
          body: JSON.stringify(payload),
        },
        token ? { token } : {},
      );
      await loadData(token);
      return true;
    } catch (err) {
      errorSourceRef.current = "action";
      setError(err instanceof Error ? err.message : "Failed to add edge");
      return false;
    } finally {
      setBusyId(null);
    }
  };

  const updateEdge = async (
    id: string,
    payload: {
      name?: string;
      pop_id?: string;
      admin_url?: string;
      admin_token?: string;
      ca_pem?: string;
      enabled?: boolean;
    },
  ): Promise<boolean> => {
    setBusyId(`edge:${id}`);
    errorSourceRef.current = null;
    setError(null);
    try {
      await fetchJson(
        `/api/v1/edges/${encodeURIComponent(id)}`,
        {
          method: "PATCH",
          body: JSON.stringify(payload),
        },
        token ? { token } : {},
      );
      await loadData(token);
      return true;
    } catch (err) {
      errorSourceRef.current = "action";
      setError(err instanceof Error ? err.message : "Failed to update edge");
      return false;
    } finally {
      setBusyId(null);
    }
  };

  const deleteEdge = async (id: string): Promise<boolean> => {
    setBusyId(`edge:${id}`);
    errorSourceRef.current = null;
    setError(null);
    try {
      await fetchJson(
        `/api/v1/edges/${encodeURIComponent(id)}`,
        { method: "DELETE" },
        token ? { token } : {},
      );
      await loadData(token);
      return true;
    } catch (err) {
      errorSourceRef.current = "action";
      setError(err instanceof Error ? err.message : "Failed to delete edge");
      return false;
    } finally {
      setBusyId(null);
    }
  };

  const getEdgeDetail = async (id: string): Promise<EdgeDetail | null> => {
    setBusyId(`edge-detail:${id}`);
    errorSourceRef.current = null;
    setError(null);
    try {
      return await fetchJson<EdgeDetail>(
        `/api/v1/edges/${encodeURIComponent(id)}`,
        {},
        token ? { token } : {},
      );
    } catch (err) {
      errorSourceRef.current = "action";
      setError(err instanceof Error ? err.message : "Failed to load edge detail");
      return null;
    } finally {
      setBusyId(null);
    }
  };

  const edgeAction = async (
    id: string,
    action: "cordon" | "drain" | "sync" | "discover",
    body?: Record<string, unknown>,
  ): Promise<boolean> => {
    setBusyId(`edge:${id}`);
    errorSourceRef.current = null;
    setError(null);
    try {
      await fetchJson(
        `/api/v1/edges/${encodeURIComponent(id)}/${action}`,
        {
          method: "POST",
          body: body ? JSON.stringify(body) : "{}",
        },
        token ? { token } : {},
      );
      await loadData(token);
      return true;
    } catch (err) {
      errorSourceRef.current = "action";
      setError(err instanceof Error ? err.message : `Failed to ${action} edge`);
      return false;
    } finally {
      setBusyId(null);
    }
  };

  const downloadDiagnostics = async () => {
    setBusyId("diagnostics");
    errorSourceRef.current = null;
    setError(null);
    try {
      const bundle = await fetchJson<unknown>(
        "/api/v1/diagnostics/bundle",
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
    clearError,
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
    createEdge,
    updateEdge,
    deleteEdge,
    getEdgeDetail,
    edgeAction,
    downloadDiagnostics,
  };
}
