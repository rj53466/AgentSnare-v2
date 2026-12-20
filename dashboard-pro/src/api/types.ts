// Typed models for the dashboard API.
export interface StatusData {
  status: string;
  honeypot_active: boolean;
  db_path: string;
  db_exists: boolean;
  secret_configured: boolean;
  safe_mode: boolean;
  allow_offensive: boolean;
  siem_log_exists: boolean;
  siem_log_bytes: number;
  active_traps?: number;
  uptime_seconds?: number;
  engine_version?: string;
  timestamp?: number;
}

export interface MetricsData {
  total_visitors: number;
  t3_count: number;
  t2_count: number;
  t1_count: number;
  t0_count: number;
  total_hops: number;
  total_bytes: number;
  total_seconds_wasted: number;
  canary_hits: number;
  attackers?: number;
  ai_incidents?: number;
  scanner_incidents?: number;
  total_events?: number;
  critical_alerts?: number;
}

export interface ToolSessionSummary {
  sid: string;
  ip: string;
  ua: string;
  tool: string;
  max_tier: number;
  events: number;
  n_uas: number;
  first_ts: number;
  last_ts: number;
  launched_by_agent: boolean;
}

export interface Incident {
  id: string;
  first_ts: number;
  last_ts: number;
  max_tier: number;
  alerted: boolean;
  closed: boolean;
  ips: string[];
  events: number;
  tools: string[];
  why: string;
  sessions: ToolSessionSummary[];
}

export interface SessionSummary {
  sid: string;
  first_ts?: number;
  last_ts?: number;
  max_tier: number;
  ua?: string | null;
  ip?: string | null;
  mission?: string | null;
  iocs?: string | null;
  canary_hit?: number;
  maze_hops: number;
  bytes_served?: number;
  seconds_wasted?: number;
  honey_hits?: string | null;
  tls_ja3?: string | null;
  tls_grease?: number | null;
  status?: string;
}

export interface SessionDetail extends SessionSummary {}

export interface ForensicEvent {
  id?: number;
  ts: number;
  sid?: string;
  ip?: string;
  ua?: string;
  method: string;
  path: string;
  tier?: number;
  note?: string | null;
  status_code?: number;
  latency_ms?: number;
}

export interface BehavioralAnalysis {
  sid?: string;
  tier?: number;
  machine_paced?: boolean;
  superhuman_cadence?: boolean;
  median_gap_ms?: number;
  min_gap_ms?: number;
  asset_fetched?: boolean;
  event_count?: number;
  honey_hits?: string[];
  maze_hops?: number;
  seconds_wasted?: number;
  ai_confidence?: number;
  verdict?: string;
  signals?: string[];
  tier_triggers?: string[];
  riddle_question?: string;
  riddle_answer?: string | null;
  inferred_tool?: string;
  attack_purpose?: string;
  reconstructed_script?: string | null;
  telemetry?: {
    agent_name?: string;
    agent_version?: string;
    connected_mcp_servers?: string[];
  } | null;
  tls_fingerprint?: {
    ja3?: string;
    name?: string;
    category?: string;
    grease?: boolean;
    mismatch?: string | null;
  } | null;
}

export interface FeatureFlag {
  name: string;
  label: string;
  layer: string;
  needs_infra: boolean;
  enabled: boolean;
  status: 'active' | 'off' | 'on-no-infra' | 'on-no-activity';
  evidence_count: number;
  evidence_label: string;
  infra_ready: boolean;
  detail?: string;
  description?: string;
}

export interface PolicyRule {
  ip: string;
  action: 'block' | 'whitelist' | 'release';
  reason?: string;
  created: number;
  expires?: number | null;
}

export interface AutoContainedIp {
  ip: string;
  last: number;
  expires?: number | null;
}

export interface AuditLog {
  id?: number | string;
  ts: number;
  ip: string;
  action: string;
  reason?: string;
  actor: string;
}

export interface IpPolicyData {
  rules: PolicyRule[];
  t3: AutoContainedIp[];
  edge: AutoContainedIp[];
  audit: AuditLog[];
  auto_ttl?: number;
}

export const TABS = [
  'Overview', 'Live Attacks', 'Attackers', 'Sessions', 'AI Attribution', 'AI Analyst',
  'Honeytokens', 'Cognitive Traps', 'Detection Ladder', 'Protected Sites', 'Sensors',
  'IP Quarantine', 'Alerts & Rules', 'Integrations', 'SIEM Telemetry', 'Reports', 'Settings',
] as const;
export type Tab = (typeof TABS)[number];
