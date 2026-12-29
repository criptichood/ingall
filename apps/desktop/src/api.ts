import { invoke } from "@tauri-apps/api/core";

export type Protocol = "tcp" | "udp" | "any";
export type Direction = "outbound" | "inbound" | "both";
export type RuleAction = "allow" | "block" | "ask";
export type RuleScope =
  | "app"
  | "bundle"
  | "domain"
  | "ip"
  | "cidr"
  | "country"
  | "port"
  | "listening_port"
  | "global";

export type PromptDecision =
  | "allow_once"
  | "always_allow"
  | "block_once"
  | "always_block";

export interface BackendCapabilities {
  backend_name: string;
  os: string;
  live_packet_enforcement: boolean;
  tcp_v4: boolean;
  tcp_v6: boolean;
  udp_v4: boolean;
  udp_v6: boolean;
  direction_outbound: boolean;
  direction_inbound: boolean;
  existing_flow_revoke: boolean;
  byte_accounting: boolean;
  process_attribution: boolean;
  native_firewall_observe: boolean;
  native_firewall_coexist: boolean;
  listening_ports_observe: boolean;
}

export interface DaemonStatus {
  version: string;
  api_version: string;
  pid: number;
  uptime_secs: number;
  panic_mode: boolean;
  default_policy: RuleAction;
  active_rules_count: number;
  isolated_apps_count: number;
  blocked_events_count: number;
  capabilities: BackendCapabilities;
}

export interface DaemonSettings {
  default_policy: RuleAction;
  panic_mode: boolean;
  panic_allow_loopback: boolean;
  panic_allow_dhcp_ndp: boolean;
  prompt_timeout_secs: number;
  native_firewall_mode: "observe" | "coexist" | "manage";
  retention_days: number;
}

export interface AppIdentity {
  app_id: string;
  display_name: string;
  canonical_path: string;
  bundle_id: string | null;
  signer: string | null;
  isolated: boolean;
  signature_mismatch: boolean;
  last_seen_ts: number;
}

export interface LocalLocation {
  lat: number;
  lon: number;
  countryCode: string | null;
  timezone: string;
  city: string | null;
  /** Public egress IP used for the location lookup (reflects VPN). */
  egressIp?: string | null;
  /** "network" for public IP lookup, "system_timezone" for offline fallback. */
  source?: string | null;
  region?: string | null;
  asn?: string | null;
  org?: string | null;
  isp?: string | null;
  hostname?: string | null;
  systemTimezone?: string | null;
  systemCountryCode?: string | null;
  defaultRouteInterface?: string | null;
  defaultRouteInterfaceV6?: string | null;
  vpnServices?: string[] | null;
  systemProxy?: string | null;
  dnsServers?: string[] | null;
}

export interface IpGeo {
  ip: string;
  countryCode: string | null;
  countryName: string | null;
  asn: number | null;
  asOrg: string | null;
  source: string;
}

export async function getLocalLocation(): Promise<LocalLocation | null> {
  try {
    return await invoke<LocalLocation | null>("get_local_location");
  } catch {
    return null;
  }
}

/** Reveal an app/binary path in Finder / Explorer. */
export async function revealPath(path: string): Promise<void> {
  await invoke("reveal_path", { path });
}

/** Tail of the installer + daemon logs (for the in-app protection log viewer). */
export async function readProtectionLog(): Promise<string> {
  return invoke<string>("read_protection_log");
}

/** Open the system installer for the privileged background daemon (macOS: bundled protection .pkg). */
export async function installProtection(): Promise<string> {
  return invoke<string>("install_protection");
}

/** Change the system timezone (macOS prompts for administrator approval). */
export async function setSystemTimezone(timezone: string): Promise<string> {
  return invoke<string>("set_system_timezone", { timezone });
}

export interface McpGrant {
  grantId: string;
  name: string;
  endpoint: string | null;
  token: string;
  createdAtMs: number;
  expiresAtMs: number;
  remainingSecs: number;
  expired: boolean;
  suspended: boolean;
  active: boolean;
}

export interface McpSession {
  sessionId: string;
  grantId: string;
  grantName: string;
  clientName: string;
  clientVersion: string;
  connectedAtMs: number;
  lastSeenMs: number;
  callCount: number;
  suspended: boolean;
  lastTool: string | null;
}

export interface McpAuditEntry {
  tsMs: number;
  grantId: string | null;
  grantName: string | null;
  sessionId: string | null;
  clientName: string | null;
  tool: string;
  detail: string;
  ok: boolean;
}

export interface McpStatus {
  port: number | null;
  grants: McpGrant[];
  sessions: McpSession[];
  audit: McpAuditEntry[];
}

export async function mcpStatus(): Promise<McpStatus> {
  return invoke<McpStatus>("mcp_status");
}

export async function mcpCreateGrant(name: string, durationSecs: number): Promise<McpStatus> {
  return invoke<McpStatus>("mcp_create_grant", { name, durationSecs });
}

export async function mcpExtendGrant(grantId: string, extraSecs: number): Promise<McpStatus> {
  return invoke<McpStatus>("mcp_extend_grant", { grantId, extraSecs });
}

export async function mcpSuspendGrant(grantId: string, suspended: boolean): Promise<McpStatus> {
  return invoke<McpStatus>("mcp_suspend_grant", { grantId, suspended });
}

export async function mcpRemoveGrant(grantId: string): Promise<McpStatus> {
  return invoke<McpStatus>("mcp_remove_grant", { grantId });
}

export async function mcpSuspendSession(sessionId: string, suspended: boolean): Promise<McpStatus> {
  return invoke<McpStatus>("mcp_suspend_session", { sessionId, suspended });
}

export async function lookupIps(ips: string[]): Promise<IpGeo[]> {
  try {
    return await invoke<IpGeo[]>("lookup_ips", { ips });
  } catch {
    return [];
  }
}

export interface RuleMatch {
  app_id?: string | null;
  bundle_id?: string | null;
  domain?: string | null;
  ip?: string | null;
  cidr?: string | null;
  country?: string | null;
  port?: number | null;
  protocol?: Protocol | null;
  localhost_only?: boolean;
  admin_isolation_exception?: boolean;
}

export interface Rule {
  id: string;
  name: string;
  enabled: boolean;
  priority: number;
  scope: RuleScope;
  action: RuleAction;
  direction: Direction;
  match_criteria: RuleMatch;
  source: string;
  created_ts: number;
  updated_ts: number;
}

export interface BlockedEvent {
  id: number | null;
  ts_ms: number;
  direction: Direction;
  pid: number;
  app_id: string | null;
  app_name: string;
  binary_path: string;
  dest_host: string | null;
  dest_ip: string;
  dest_port: number;
  proto: Protocol;
  country: string | null;
  rule_id: string | null;
  rule_snapshot_json: string | null;
  severity: string;
  dedup_count: number;
}

export interface UsageHourly {
  bucket_ts: number;
  app_id: string;
  app_name: string;
  proto: Protocol;
  bytes_in: number;
  bytes_out: number;
}

export interface ListeningPort {
  protocol: Protocol;
  bind_addr: string;
  port: number;
  pid: number;
  process_name: string;
  exposed: boolean;
}

export interface NativeFirewallRule {
  source: string;
  owner: string;
  target: string;
  action: string;
  enabled: boolean;
  ingall_owned: boolean;
}

export interface NativeFirewallStatus {
  mode: "observe" | "coexist" | "manage";
  alf_enabled: boolean | null;
  pf_accessible: boolean;
  extension_activated: boolean;
  rules: NativeFirewallRule[];
  notes: string[];
}

export interface ActiveFlow {
  flow_id: string;
  app_id: string | null;
  app_name: string;
  direction: Direction;
  protocol: Protocol;
  dest_ip: string;
  dest_port: number;
  dest_host: string | null;
  country: string | null;
  bytes_in: number;
  bytes_out: number;
  started_ts_ms: number;
  last_seen_ts_ms: number;
}

export interface AppThroughput {
  app_name: string;
  bytes_in_per_sec: number;
  bytes_out_per_sec: number;
}

export interface ThroughputSample {
  ts_ms: number;
  bytes_in_per_sec: number;
  bytes_out_per_sec: number;
  blocked_per_sec: number;
  per_app?: AppThroughput[];
}

export interface PendingPrompt {
  prompt_id: string;
  app_name: string;
  created_ts_ms: number;
  expires_ts_ms: number;
  flow: {
    direction: Direction;
    protocol: Protocol;
    dest_ip: string;
    dest_port: number;
    dest_host: string | null;
  };
}

export interface ThreatFinding {
  id: string;
  severity: string;
  category: string;
  title: string;
  detail: string;
  app_name: string;
  pid: number | null;
  remediation: string;
  ts_ms: number;
}

export interface RuleJournalEntry {
  id: number;
  ts_ms: number;
  operation: string;
  target_id: string;
}

export interface DiagnosticsSnapshot {
  daemon_version: string;
  api_version: string;
  uptime_secs: number;
  db_journal_entries: number;
  active_flows: number;
  pending_prompts: number;
  recent_logs: string[];
}

interface IpcResponseEnvelope {
  api_version: string;
  request_id: string;
  ok: boolean;
  data?: { type: string; payload: unknown };
  error?: { code: string; message: string };
}

export async function callDaemon<T>(command: Record<string, unknown>): Promise<T> {
  const resp = await invoke<IpcResponseEnvelope>("daemon_request", { command });
  if (!resp.ok || !resp.data) {
    throw new Error(resp.error?.message ?? "Daemon returned an unknown error");
  }
  return resp.data.payload as T;
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}
