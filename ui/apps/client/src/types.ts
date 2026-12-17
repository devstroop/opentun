export type ClientSection = "services" | "network" | "profiles";

export interface ServiceMount {
  id?: string;
  name?: string;
  service?: string;
  local_listen?: string;
  target?: string;
  protocol?: string;
  sessions?: number;
  state?: string;
}

export interface RouteRule {
  cidr?: string;
  mode?: string;
  description?: string;
}

export interface ClientSnapshot {
  connected: boolean;
  edge: string;
  transport: string;
  l3Enabled: boolean;
  l3Iface: string;
  l3Ip: string;
  services: ServiceMount[];
  routes: RouteRule[];
  profile: string;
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
