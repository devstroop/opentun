export type NavSection =
  | "overview"
  | "tunnels"
  | "routing"
  | "tenants"
  | "audit"
  | "system";

export interface TunnelRow {
  id: string;
  name?: string;
  tenant?: string;
  connections?: number;
  remote_peer?: string;
  status?: string;
  draining?: boolean;
}

export interface ConnectionRow {
  id?: string;
  conn_uuid?: string;
  tunnel_id?: string;
  peer?: string;
  remote?: string;
  transport?: string;
  state?: string;
}

export interface TenantRow {
  id?: string;
  name?: string;
  tunnels?: number;
  connections?: number;
  status?: string;
}

export interface AuditRow {
  id?: string | number;
  timestamp?: string;
  timestamp_secs?: number;
  action?: string;
  actor?: string;
  target?: string;
  detail?: string;
  result?: string;
}

export interface CordonState {
  cordoned: boolean;
  reason?: string;
}

export interface HostnameMappingRow {
  host: string;
  tunnel_id: string;
  tenant?: string;
}

export interface CreatedTunnelResult {
  tunnel_id: string;
  origin_token?: string;
  cli_command?: string;
  token?: string;
  run_command?: string;
  name?: string;
  tenant?: string;
}

export interface ControlSnapshot {
  version: string;
  healthy: boolean;
  tunnels: TunnelRow[];
  connections: ConnectionRow[];
  mappings: HostnameMappingRow[];
  tenants: TenantRow[];
  audit: AuditRow[];
  cordon: CordonState;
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

export function shortId(value: string | undefined): string {
  if (!value) return "—";
  if (value.length <= 16) return value;
  return `${value.slice(0, 8)}…${value.slice(-4)}`;
}

export function tunnelTone(row: TunnelRow): "ok" | "warn" | "err" {
  const s = (row.status ?? "").toLowerCase();
  if (row.draining || s.includes("drain")) return "warn";
  if (s.includes("err") || s.includes("off") || s.includes("down")) return "err";
  return "ok";
}

export function tunnelLabel(row: TunnelRow): string {
  if (row.draining) return "Draining";
  return row.status || "Connected";
}

export function formatAuditTime(row: AuditRow): string {
  if (row.timestamp) return row.timestamp;
  if (
    typeof row.timestamp_secs === "number" &&
    Number.isFinite(row.timestamp_secs) &&
    row.timestamp_secs > 0
  ) {
    return new Date(row.timestamp_secs * 1000).toISOString().replace("T", " ").slice(0, 19);
  }
  return "—";
}
