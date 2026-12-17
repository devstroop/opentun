import { useCallback, useEffect, useState } from "react";
import { fetchJson } from "@opentun/ui";
import {
  asArray,
  type ClientSnapshot,
  type RouteRule,
  type ServiceMount,
} from "./types";

export function useClientData() {
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [snapshot, setSnapshot] = useState<ClientSnapshot>({
    connected: false,
    edge: "—",
    transport: "—",
    l3Enabled: false,
    l3Iface: "tun-opentun",
    l3Ip: "—",
    services: [],
    routes: [],
    profile: "default",
  });

  const loadSnapshot = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [statusRes, servicesRes, routesRes] = await Promise.allSettled([
        fetchJson<unknown>("/status"),
        fetchJson<unknown>("/services"),
        fetchJson<unknown>("/routes"),
      ]);

      const statusObj =
        statusRes.status === "fulfilled" &&
        statusRes.value &&
        typeof statusRes.value === "object"
          ? (statusRes.value as Record<string, unknown>)
          : null;

      setSnapshot({
        connected: statusObj
          ? Boolean(statusObj.connected ?? statusObj.healthy ?? true)
          : servicesRes.status === "fulfilled",
        edge: statusObj ? String(statusObj.edge ?? statusObj.edge_url ?? "—") : "—",
        transport: statusObj ? String(statusObj.transport ?? "quic") : "—",
        l3Enabled: statusObj ? Boolean(statusObj.l3_enabled ?? false) : false,
        l3Iface: statusObj ? String(statusObj.l3_iface ?? "tun-opentun") : "tun-opentun",
        l3Ip: statusObj ? String(statusObj.l3_ip ?? "—") : "—",
        services:
          servicesRes.status === "fulfilled"
            ? asArray<ServiceMount>(servicesRes.value, ["services", "mounts", "items"])
            : [],
        routes:
          routesRes.status === "fulfilled"
            ? asArray<RouteRule>(routesRes.value, ["routes", "rules", "items"])
            : [],
        profile: statusObj ? String(statusObj.profile ?? "default") : "default",
      });

      if (
        statusRes.status === "rejected" &&
        servicesRes.status === "rejected" &&
        routesRes.status === "rejected"
      ) {
        setError("Local client daemon API is not reachable yet.");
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
