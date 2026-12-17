import { useCallback, useEffect, useRef, useState } from "react";
import { fetchJson } from "@opentun/ui";
import type { ClientApiState, ConnectServiceInput } from "./types";

const EMPTY_STATE: ClientApiState = {
  version: "—",
  first_run_onboarding_pending: false,
  authenticated_user: null,
  sso_login_url: null,
  edge_addr: "—",
  transport: "—",
  allowed_targets: [],
  service_connections: [],
  private_network: {
    enabled: false,
    active: false,
    last_error: null,
    interface_name: "tun-opentun",
    assigned_cidr: "10.0.0.2/24",
    mtu: 1500,
    split_tunnel_routes: [],
  },
  profiles: [],
};

export function useClientData() {
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const busyRef = useRef(false);
  const [error, setError] = useState<string | null>(null);
  const [state, setState] = useState<ClientApiState>(EMPTY_STATE);

  const loadState = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await fetchJson<ClientApiState>("/api/state");
      setState(data);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Local client daemon API is not reachable yet.",
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadState();
  }, [loadState]);

  const connectService = useCallback(
    async (input: ConnectServiceInput): Promise<boolean> => {
      if (busyRef.current) return false;
      busyRef.current = true;
      setBusy(true);
      setError(null);
      try {
        await fetchJson("/api/services", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(input),
        });
        await loadState();
        return true;
      } catch (err) {
        setError(
          err instanceof Error ? err.message : "Failed to connect service",
        );
        return false;
      } finally {
        busyRef.current = false;
        setBusy(false);
      }
    },
    [loadState],
  );

  const disconnectService = useCallback(
    async (id: string) => {
      if (busyRef.current) return;
      busyRef.current = true;
      setBusy(true);
      setError(null);
      try {
        await fetchJson(`/api/services/${encodeURIComponent(id)}/disconnect`, {
          method: "POST",
        });
        await loadState();
      } catch (err) {
        setError(
          err instanceof Error ? err.message : "Failed to disconnect service",
        );
      } finally {
        busyRef.current = false;
        setBusy(false);
      }
    },
    [loadState],
  );

  const togglePrivateNetwork = useCallback(
    async (enabled: boolean) => {
      if (busyRef.current) return;
      busyRef.current = true;
      setBusy(true);
      setError(null);
      try {
        await fetchJson("/api/private-network", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ enabled }),
        });
        await loadState();
      } catch (err) {
        await loadState();
        setError(
          err instanceof Error
            ? err.message
            : "Failed to update private network state",
        );
      } finally {
        busyRef.current = false;
        setBusy(false);
      }
    },
    [loadState],
  );

  const startSsoLogin = useCallback(async () => {
    if (busyRef.current) return;
    busyRef.current = true;
    setBusy(true);
    setError(null);
    try {
      const res = await fetchJson<{ auth_url?: string }>("/api/sso/login", {
        method: "POST",
      });
      if (res.auth_url) {
        window.location.assign(res.auth_url);
      }
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "SSO login URL is not configured.",
      );
    } finally {
      busyRef.current = false;
      setBusy(false);
    }
  }, []);

  const dismissOnboarding = useCallback(async () => {
    if (busyRef.current) return;
    busyRef.current = true;
    setBusy(true);
    setError(null);
    try {
      await fetchJson("/api/onboarding/dismiss", { method: "POST" });
      await loadState();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Failed to dismiss onboarding",
      );
    } finally {
      busyRef.current = false;
      setBusy(false);
    }
  }, [loadState]);

  return {
    loading,
    busy,
    error,
    state,
    refresh: () => void loadState(),
    connectService,
    disconnectService,
    togglePrivateNetwork,
    startSsoLogin,
    dismissOnboarding,
  };
}
