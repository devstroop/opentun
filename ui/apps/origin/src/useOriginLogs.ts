import { useEffect, useRef, useState } from "react";
import { wsUrlForPath } from "@opentun/ui";

const MAX_LOG_LINES = 200;

export function useOriginLogs(active: boolean, token?: string) {
  const [logs, setLogs] = useState<string[]>([]);
  const [wsState, setWsState] = useState<"disconnected" | "connected" | "error">(
    "disconnected",
  );
  const [paused, setPaused] = useState(false);
  const pausedRef = useRef(false);
  pausedRef.current = paused;

  useEffect(() => {
    if (!active) {
      setWsState("disconnected");
      return;
    }

    let closed = false;
    const ws = new WebSocket(wsUrlForPath("/logs", token || undefined));

    ws.onopen = () => {
      if (!closed) setWsState("connected");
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
      if (!closed) setWsState("disconnected");
    };

    return () => {
      closed = true;
      ws.close();
    };
  }, [active, token]);

  return {
    logs,
    wsState,
    paused,
    togglePaused: () => setPaused((p) => !p),
    clearLogs: () => setLogs([]),
  };
}
