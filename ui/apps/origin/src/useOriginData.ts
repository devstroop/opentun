import { useCallback, useEffect, useState } from "react";
import { fetchJson } from "@opentun/ui";
import {
  asArray,
  type ConnectionRow,
  type OriginSnapshot,
  type RouteRow,
} from "./types";

const ORIGIN_TOKEN_KEY = "opentun_origin_token";

function isAuthErr(reason: unknown): boolean {
  const msg = reason instanceof Error ? reason.message : String(reason ?? "");
  return (
    msg.includes("401") ||
    msg.includes("403") ||
    msg.toLowerCase().includes("unauthorized")
  );
}

export function useOriginData() {
  const [token, setToken] = useState<string>(
    () => sessionStorage.getItem(ORIGIN_TOKEN_KEY) ?? "",
  );
  const [authNonce, setAuthNonce] = useState(0);
  const [authRequired, setAuthRequired] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [snapshot, setSnapshot] = useState<OriginSnapshot>({
    healthy: true,
    ready: true,
    routes: [],
    connections: [],
    hostDetails: null,
    reloadStatus: "idle",
  });

  const loadSnapshot = useCallback(async (activeToken: string) => {
    setLoading(true);
    setError(null);
    const opts = activeToken ? { token: activeToken } : {};
    try {
      const [healthRes, readyRes, ingressRes, connsRes, hostRes, reloadRes] =
        await Promise.allSettled([
          fetchJson<unknown>("/healthz", {}, opts),
          fetchJson<unknown>("/readyz", {}, opts),
          fetchJson<unknown>("/ingress", {}, opts),
          fetchJson<unknown>("/connections", {}, opts),
          fetchJson<unknown>("/host_details", {}, opts),
          fetchJson<unknown>("/reload", {}, opts),
        ]);

      const anyUnauthorized = [
        healthRes,
        readyRes,
        ingressRes,
        connsRes,
        hostRes,
        reloadRes,
      ].some((r) => r.status === "rejected" && isAuthErr(r.reason));

      if (anyUnauthorized) {
        setAuthRequired(true);
      } else {
        setAuthRequired(false);
      }

      const reloadObj =
        reloadRes.status === "fulfilled" &&
        reloadRes.value &&
        typeof reloadRes.value === "object"
          ? (reloadRes.value as Record<string, unknown>)
          : null;

      setSnapshot({
        healthy: healthRes.status === "fulfilled",
        ready: readyRes.status === "fulfilled",
        routes:
          ingressRes.status === "fulfilled"
            ? asArray<RouteRow>(ingressRes.value, ["rules", "ingress", "routes", "items"])
            : [],
        connections:
          connsRes.status === "fulfilled"
            ? asArray<ConnectionRow>(connsRes.value, ["connections", "ha_connections", "items"])
            : [],
        hostDetails:
          hostRes.status === "fulfilled" &&
          hostRes.value &&
          typeof hostRes.value === "object"
            ? (hostRes.value as Record<string, unknown>)
            : null,
        reloadStatus: reloadObj
          ? String(reloadObj.status ?? reloadObj.state ?? "idle")
          : "idle",
      });

      const allFailed =
        healthRes.status === "rejected" &&
        ingressRes.status === "rejected" &&
        connsRes.status === "rejected";
      if (allFailed && !anyUnauthorized) {
        setError("Unable to reach opentun-origin management API.");
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadSnapshot(token);
  }, [loadSnapshot, token, authNonce]);

  const signIn = (rawToken: string) => {
    const cleaned = rawToken.trim();
    if (cleaned) {
      sessionStorage.setItem(ORIGIN_TOKEN_KEY, cleaned);
    } else {
      sessionStorage.removeItem(ORIGIN_TOKEN_KEY);
    }
    setToken(cleaned);
    setAuthNonce((n) => n + 1);
  };

  return {
    token,
    authRequired,
    loading,
    error,
    snapshot,
    signIn,
    refresh: () => void loadSnapshot(token),
  };
}
