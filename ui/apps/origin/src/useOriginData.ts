import { useCallback, useEffect, useState } from "react";
import { fetchJson } from "@opentun/ui";
import {
  asArray,
  type ConnectionRow,
  type OriginSnapshot,
  type RouteRow,
} from "./types";

export function useOriginData() {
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

  const loadSnapshot = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [healthRes, readyRes, ingressRes, connsRes, hostRes, reloadRes] =
        await Promise.allSettled([
          fetchJson<unknown>("/healthz"),
          fetchJson<unknown>("/readyz"),
          fetchJson<unknown>("/ingress"),
          fetchJson<unknown>("/connections"),
          fetchJson<unknown>("/host_details"),
          fetchJson<unknown>("/reload"),
        ]);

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
      if (allFailed) {
        setError("Unable to reach opentun-origin management API.");
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadSnapshot();
  }, [loadSnapshot]);

  return { loading, error, snapshot, refresh: () => void loadSnapshot() };
}
