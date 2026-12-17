export type ClientSection = "services" | "network" | "profiles";

export interface ServiceConnectionRow {
  id: string;
  name: string;
  target: string;
  local_listen: string;
  protocol: "tcp" | "udp" | string;
  acl_allowed: boolean;
  connected: boolean;
}

export interface PrivateNetworkStatus {
  enabled: boolean;
  active: boolean;
  last_error?: string | null;
  interface_name: string;
  assigned_cidr: string;
  mtu: number;
  split_tunnel_routes: string[];
}

export interface ClientProfileRow {
  id: string;
  name: string;
  edge_addr: string;
  sso_provider: string;
  active: boolean;
}

export interface ClientApiState {
  version: string;
  first_run_onboarding_pending: boolean;
  authenticated_user: string | null;
  sso_login_url: string | null;
  edge_addr: string;
  transport: string;
  allowed_targets: string[];
  service_connections: ServiceConnectionRow[];
  private_network: PrivateNetworkStatus;
  profiles: ClientProfileRow[];
}

export interface ConnectServiceInput {
  name: string;
  target: string;
  local_listen: string;
  protocol: "tcp" | "udp";
}
