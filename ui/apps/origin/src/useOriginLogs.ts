import { useEffect, useRef, useState } from "react";
import { wsUrlForPath } from "@opentun/ui";

const MAX_LOG_LINES = 200;

export interface LogFilterState {
  level: string;
  target: string;
  search: string;
}

export function useOriginLogs(
  active: boolean,
  token?: string,
  filters: LogFilterState = { level: "", target: "", search: "" },
) {
  const [logs, setLogs] = useState<string[]>([]);
  const [wsState, setWsState] = useState<"disconnected" | "connected" | "error">(
    "disconnected",
  );
  const [paused, setPaused] = useState(false);
  const pausedRef = useRef(false);
  pausedRef.current = paused;
  const wsRef = useRef<WebSocket | null>(null);
  const filtersRef = useRef(filters);
  filtersRef.current = filters;

  const sendFilters = (ws: WebSocket, f: LogFilterState) => {
    if (ws.readyState !== WebSocket.OPEN) return;
    ws.send(
      JSON.stringify({
        level: f.level.trim() || null,
        target: f.target.trim() || null,
        search: f.search.trim() || null,
      }),
    );
  };

  useEffect(() => {
    if (!active) {
      wsRef.current = null;
      setWsState("disconnected");
      return;
    }

    let closed = false;
    const ws = new WebSocket(wsUrlForPath("/logs", token || undefined));
    wsRef.current = ws;

    ws.onopen = () => {
      if (closed) return;
      setWsState("connected");
      sendFilters(ws, filtersRef.current);
    };
    ws.onmessage = (event) => {
      if (closed || pausedRef.current) return;
      const line = typeof event.data === "string" ? event.data : String(event.data);
      setLogs((prev) => {
        const next = [...prev, line];
        return next.length > MAX_LOG_LINES ? next.slice(next.length - MAX_LOG_LINES) : next;
      });
    };
    ws.onerror = () => {
      if (!closed) setWsState("error");
    };
    ws.onclose = () => {
      if (!closed) {
        wsRef.current = null;
        setWsState("disconnected");
      }
    };

    return () => {
      closed = true;
      wsRef.current = null;
      ws.close();
    };
  }, [active, token]);

  useEffect(() => {
    if (wsRef.current) {
      sendFilters(wsRef.current, filters);
    }
  }, [filters.level, filters.target, filters.search]);

  return {
    logs,
    wsState,
    paused,
    togglePaused: () => setPaused((p) => !p),
    clearLogs: () => setLogs([]),
  };
}
