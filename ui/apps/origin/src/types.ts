export type OriginTab = "overview" | "logs";

export interface RouteRow {
  hostname?: string;
  host?: string;
  path?: string;
  service?: string;
  target?: string;
  upstream?: string;
  healthy?: boolean;
  status?: string;
}

export interface ConnectionRow {
  id?: string;
  index?: number;
  edge?: string;
  peer?: string;
  transport?: string;
  state?: string;
  status?: string;
}

export interface OriginSnapshot {
  healthy: boolean;
  ready: boolean;
  routes: RouteRow[];
  connections: ConnectionRow[];
  hostDetails: Record<string, unknown> | null;
  reloadStatus: string;
}

export function asArray<T>(payload: unknown, keys: string[]): T[] {
  if (Array.isArray(payload)) {
    return payload as T[];
  }
  if (payload && typeof payload === "object") {
    const rec = payload as Record<string, unknown>;
    for (const key of keys) {
      if (Array.isArray(rec[key])) {
        return rec[key] as T[];
      }
    }
  }
  return [];
}

export function formatValue(value: unknown): string {
  if (value === null || value === undefined) return "—";
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}
