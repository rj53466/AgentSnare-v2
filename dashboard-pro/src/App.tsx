import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import ProtectedSites from './ProtectedSites';
import {
  Shield,
  ShieldAlert,
  Zap,
  Activity,
  Sliders,
  X,
  Copy,
  Check,
  CheckCheck,
  RefreshCw,
  Search,
  ChevronDown,
  ChevronRight,
  ChevronLeft,
  AlertTriangle,
  Lock,
  Unlock,
  Radio,
  Clock,
  Cpu,
  Layers,
  Terminal,
  Database,
  Eye,
  Server,
  Share2,
  Trash2,
  Sun,
  Moon,
  Monitor,
  Download,
  Menu,
  Maximize2,
  Minimize2,
  Mail,
  Bell,
  Power,
  Grid,
  TrendingUp,
  Bookmark,
  Gem,
  CheckSquare,
  Home,
  Info,
  ExternalLink,
  Plus,
  Filter,
  Key,
  Code,
  HelpCircle,
  User,
  LogOut,
  CheckCircle,
  XCircle,
} from 'lucide-react';

// ============================================================================
// 1. DATA CONTRACTS & INTERFACES (HONEYPOT L7 CORE)
// ============================================================================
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

// ============================================================================
// 2. STRICT IP & JA3 VALIDATION LOGIC
// ============================================================================
export interface IpValidationResult {
  valid: boolean;
  type?: 'IPv4' | 'IPv4 CIDR' | 'IPv6' | 'IPv6 CIDR' | 'JA3 Hash';
  message?: string;
}

export function validateIpAddress(input: string): IpValidationResult {
  const trimmed = (input || '').trim();
  if (!trimmed) {
    return { valid: false, message: 'IP address or JA3 hash is required.' };
  }

  // Check for 32-character hex JA3 hash
  if (/^[0-9a-fA-F]{32}$/.test(trimmed)) {
    return { valid: true, type: 'JA3 Hash' };
  }

  if (!/^[0-9a-fA-F.:/]+$/.test(trimmed)) {
    return {
      valid: false,
      message: 'Contains invalid characters. Enter a valid IPv4, IPv6, CIDR, or 32-char JA3 hash.',
    };
  }

  // IPv4 / IPv4 CIDR
  if (trimmed.includes('.')) {
    if (trimmed.includes(':')) {
      return { valid: false, message: 'Invalid format: cannot mix IPv4 dots and IPv6 colons.' };
    }
    const parts = trimmed.split('/');
    if (parts.length > 2) return { valid: false, message: 'Invalid CIDR notation.' };
    const [ipPart, cidrPart] = parts;
    const octets = ipPart.split('.');
    if (octets.length !== 4) {
      return { valid: false, message: 'IPv4 must have 4 octets separated by dots (e.g. 185.220.101.5).' };
    }

    for (let i = 0; i < octets.length; i++) {
      const octet = octets[i];
      if (!octet || !/^\d+$/.test(octet)) {
        return { valid: false, message: `Octet ${i + 1} must be numeric.` };
      }
      const num = parseInt(octet, 10);
      if (num < 0 || num > 255) {
        return { valid: false, message: `Octet ${i + 1} (${octet}) must be between 0 and 255.` };
      }
      if (octet.length > 1 && octet.startsWith('0')) {
        return { valid: false, message: `Octet ${i + 1} cannot have leading zeros.` };
      }
    }

    if (cidrPart !== undefined) {
      if (!cidrPart || !/^\d+$/.test(cidrPart)) return { valid: false, message: 'CIDR mask must be numeric.' };
      const cidrNum = parseInt(cidrPart, 10);
      if (cidrNum < 0 || cidrNum > 32) return { valid: false, message: 'IPv4 CIDR must be between /0 and /32.' };
      return { valid: true, type: 'IPv4 CIDR' };
    }
    return { valid: true, type: 'IPv4' };
  }

  // IPv6 / IPv6 CIDR
  if (trimmed.includes(':')) {
    const parts = trimmed.split('/');
    if (parts.length > 2) return { valid: false, message: 'Invalid CIDR notation.' };
    const [ipPart, cidrPart] = parts;
    if (ipPart.includes(':::')) return { valid: false, message: 'Cannot have more than two consecutive colons.' };

    if (cidrPart !== undefined) {
      const c = parseInt(cidrPart, 10);
      if (isNaN(c) || c < 0 || c > 128) return { valid: false, message: 'IPv6 CIDR mask must be /0 to /128.' };
      return { valid: true, type: 'IPv6 CIDR' };
    }
    return { valid: true, type: 'IPv6' };
  }

  return { valid: false, message: 'Invalid format. Enter IPv4, IPv6, CIDR, or JA3 hash.' };
}

// ============================================================================
// 3. UI UTILITIES & PALETTE FORMATTERS
// ============================================================================
const TIER: Record<number, [string, string, string]> = {
  3: ['T3', 'bg-[#FE9496]/15 dark:bg-[#FE9496]/20 text-[#FE9496] dark:text-[#ff9da0] border border-[#FE9496]/30 dark:border-[#FE9496]/45', 'Confirmed AI Agent'],
  2: ['T2', 'bg-[#9E58FF]/15 dark:bg-[#9E58FF]/20 text-[#9E58FF] dark:text-[#ba84ff] border border-[#9E58FF]/30 dark:border-[#9E58FF]/45', 'Probable AI'],
  1: ['T1', 'bg-[#4BCBEB]/15 dark:bg-[#4BCBEB]/20 text-[#4BCBEB] dark:text-[#63d9f7] border border-[#4BCBEB]/30 dark:border-[#4BCBEB]/45', 'Automated Bot / Scanner'],
  0: ['T0', 'bg-[#1BCFB4]/15 dark:bg-[#1BCFB4]/20 text-[#1BCFB4] dark:text-[#3de8cd] border border-[#1BCFB4]/30 dark:border-[#1BCFB4]/45', 'Human / Baseline'],
};

const formatDuration = (seconds: number) => {
  if (seconds < 60) return `${Math.round(seconds)}s`;
  const m = Math.floor(seconds / 60);
  const s = Math.round(seconds % 60);
  if (m < 60) return `${m}m ${s}s`;
  const h = Math.floor(m / 60);
  const remM = m % 60;
  return `${h}h ${remM}m`;
};

const fmtDT = (ts?: number | null) =>
  ts ? new Date(ts * 1000).toLocaleString([], { dateStyle: 'short', timeStyle: 'short' }) : '—';

const fmtTimeOnly = (ts?: number | null) =>
  ts ? new Date(ts * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }) : '—';

// ============================================================================
// 4. MASTER APP COMPONENT (PURPLE ADMIN + HONEYPOT PRODUCTION WIRING)
// ============================================================================
export default function App() {
  // Authentication & MFA State
  // The session is an httpOnly cookie the browser handles; JS only holds the CSRF token (memory only).
  const [token, setToken] = useState<string>('');
  const [authed, setAuthed] = useState<boolean>(false);
  const [sessionChecked, setSessionChecked] = useState<boolean>(false);
  const tokenRef = useRef(token);
  useEffect(() => {
    tokenRef.current = token;
  }, [token]);
  useEffect(() => {
    fetch('/api/auth/mfa/session')
      .then((r) => r.json())
      .then((d) => { if (d.authenticated) { setToken(d.csrf); setAuthed(true); } })
      .catch(() => {})
      .finally(() => setSessionChecked(true));
  }, []);

  const [mfaSetupRequired, setMfaSetupRequired] = useState<boolean | null>(null);
  const [usernameInput, setUsernameInput] = useState('');
  const [passwordInput, setPasswordInput] = useState('');
  const [totpInput, setTotpInput] = useState('');
  const [qrCodeData, setQrCodeData] = useState('');
  const [setupSuccessMsg, setSetupSuccessMsg] = useState('');
  const [authError, setAuthError] = useState('');
  const [authLoading, setAuthLoading] = useState(false);

  // Check MFA enrollment status on initial load
  useEffect(() => {
    fetch('/api/auth/mfa/status')
      .then((res) => res.json())
      .then((data) => setMfaSetupRequired(data.setup_required))
      .catch(() => setMfaSetupRequired(false));
  }, []);

  // Theme Management (Light / Dark)
  const [themeMode, setThemeMode] = useState<'light' | 'dark'>(() => {
    const saved = localStorage.getItem('as_theme');
    if (saved === 'dark' || saved === 'light') return saved;
    return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  });

  useEffect(() => {
    if (themeMode === 'dark') {
      document.documentElement.classList.add('dark');
      document.documentElement.classList.remove('light');
    } else {
      document.documentElement.classList.add('light');
      document.documentElement.classList.remove('dark');
    }
    localStorage.setItem('as_theme', themeMode);
  }, [themeMode]);

  const toggleTheme = () => {
    setThemeMode((prev) => (prev === 'dark' ? 'light' : 'dark'));
  };

  // Live Honeypot Telemetry State
  const [status, setStatus] = useState<StatusData | null>(null);
  const [metrics, setMetrics] = useState<MetricsData | null>(null);
  const [sessions, setSessions] = useState<SessionSummary[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [flags, setFlags] = useState<FeatureFlag[]>([]);
  const [ipPolicy, setIpPolicy] = useState<IpPolicyData | null>(null);

  // UI Interactive State
  const [sidebarOpen, setSidebarOpen] = useState(true);
  const [activeTab, setActiveTab] = useState<'Dashboard' | 'Protected Sites' | 'Target Sessions' | 'Cognitive Traps' | 'IP Quarantine' | 'Detection Ladder' | 'SIEM Telemetry'>('Dashboard');
  const [searchTerm, setSearchTerm] = useState('');
  const [tierFilter, setTierFilter] = useState<'all' | '3' | '2' | '1' | '0'>('all');
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [pollingInterval, setPollingInterval] = useState<number>(30); // 30s default
  const [expandedIncidents, setExpandedIncidents] = useState<Record<string, boolean>>({});
  const [testOut, setTestOut] = useState<Record<string, { ok: boolean; text: string; loading?: boolean }>>({});

  // SIEM Outbound Webhook Hooking State
  const [siemHookUrl, setSiemHookUrl] = useState<string>('');
  const [siemHookAuth, setSiemHookAuth] = useState<string>('');  // write-only: the server never returns the stored secret
  const [siemHookType, setSiemHookType] = useState<string>('splunk');
  const [siemHookActive, setSiemHookActive] = useState<boolean>(false);
  const [siemHookOpen, setSiemHookOpen] = useState<boolean>(true);
  const [siemHasAuth, setSiemHasAuth] = useState<boolean>(false);
  const [siemTestStatus, setSiemTestStatus] = useState<{ ok?: boolean; text?: string; loading?: boolean } | null>(null);
  const [showPayloadPreview, setShowPayloadPreview] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // Quick IP Quarantine Form State
  const [quickIp, setQuickIp] = useState('');
  const [quickReason, setQuickReason] = useState('');
  const [quickIpErr, setQuickIpErr] = useState('');
  const [quickIpSuccess, setQuickIpSuccess] = useState('');

  // IP Policy Manual Form State
  const [policyIp, setPolicyIp] = useState('');
  const [policyAction, setPolicyAction] = useState<'block' | 'whitelist'>('block');
  const [policyReason, setPolicyReason] = useState('');
  const [policyTtl, setPolicyTtl] = useState<string>('');
  const [policyErr, setPolicyErr] = useState('');
  const [policySuccess, setPolicySuccess] = useState('');
  const [showAuditTrail, setShowAuditTrail] = useState(false);

  // Slide-Over Forensic Drawer State
  const [drawer, setDrawer] = useState<{
    sid: string;
    loading?: boolean;
    s?: SessionDetail;
    ev?: ForensicEvent[];
    b?: BehavioralAnalysis;
  } | null>(null);

  // Handle Responsive Sidebar
  useEffect(() => {
    const handleResize = () => {
      if (window.innerWidth < 1024) setSidebarOpen(false);
      else setSidebarOpen(true);
    };
    handleResize();
    window.addEventListener('resize', handleResize);
    return () => window.removeEventListener('resize', handleResize);
  }, []);

  // Universal API Caller with Bearer Authentication
  const api = useCallback(async (path: string, opts: RequestInit = {}): Promise<any> => {
    const currentToken = tokenRef.current;
    const response = await fetch(path, {
      ...opts,
      headers: {
        'Content-Type': 'application/json',
        ...(currentToken ? { 'X-CSRF-Token': currentToken } : {}),
        ...(opts.headers || {}),
      },
    });

    if (response.status === 401) {
      setToken('');
      setAuthed(false);
      throw new Error('Unauthorized');
    }

    if (!response.ok) {
      let detail = `Request failed (${response.status})`;
      try {
        const body = await response.json();
        if (body?.detail) detail = typeof body.detail === 'string' ? body.detail : JSON.stringify(body.detail);
      } catch (e) {
        /* ignore */
      }
      const err: any = new Error(detail);
      err.detail = detail;
      throw err;
    }

    return await response.json();
  }, []);

  // Central Polling Engine
  const refresh = useCallback(async () => {
    setIsRefreshing(true);
    try {
      const [s, m, sess, fl, pol, inc] = await Promise.all([
        api('/api/status'),
        api('/api/metrics'),
        api('/api/sessions?limit=500'),
        api('/api/flags'),
        api('/api/ip-policy'),
        api('/api/incidents?limit=200'),
      ]);
      setStatus(s);
      setMetrics(m);
      setSessions(sess || []);
      setFlags(fl?.flags || []);
      setIpPolicy(pol);
      setIncidents(inc || []);
    } catch (e) {
      // 401 auto-redirects to login via api()
    } finally {
      setTimeout(() => setIsRefreshing(false), 250);
    }
  }, [api]);

  // Master Polling Interval Loop
  useEffect(() => {
    if (!authed) return;
    refresh();
    if (pollingInterval > 0) {
      const timer = setInterval(refresh, pollingInterval * 1000);
      return () => clearInterval(timer);
    }
  }, [authed, refresh, pollingInterval]);

  // ESC Listener to Close Drawer
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setDrawer(null);
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  // 1-Click Clipboard Copy Helper
  const copyToClipboard = (text: string, key: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 2000);
  };

  // Open Forensic Drawer
  const openDrawer = async (sid: string) => {
    setDrawer({ sid, loading: true });
    try {
      const [s, ev, b] = await Promise.all([
        api(`/api/sessions/${sid}`),
        api(`/api/sessions/${sid}/events`),
        api(`/api/sessions/${sid}/behavior`),
      ]);
      setDrawer({ sid, s, ev: ev || [], b: b || {} });
    } catch (e) {
      setDrawer(null);
    }
  };

  // Cycle Drawer Sessions (< and >)
  // SIEM Hook Handlers
  const siemFormat = () => (siemHookType === 'splunk' ? 'splunk_hec' : 'json');
  const applySiem = (r: any) => {
    setSiemHookUrl(r.url || '');
    setSiemHookType(r.format === 'splunk_hec' ? 'splunk' : 'generic');
    setSiemHookActive(!!r.enabled);
    setSiemHasAuth(!!r.has_auth);
    setSiemHookOpen(!r.enabled);
  };
  const loadSiemSettings = useCallback(async () => {
    try { applySiem(await api('/api/settings/siem')); } catch { /* shown on next save */ }
  }, [api]);
  useEffect(() => { if (authed) loadSiemSettings(); }, [authed, loadSiemSettings]);

  // SIEM config lives on the server (encrypted at rest); the browser stores nothing.
  const saveSiem = async (enabled: boolean, clearAuth = false) => {
    const body: any = { url: siemHookUrl.trim(), format: siemFormat(), enabled };
    if (clearAuth) body.auth_header = '';
    else if (siemHookAuth.trim()) body.auth_header = siemHookAuth.trim();
    const r = await api('/api/settings/siem', { method: 'PUT', body: JSON.stringify(body) });
    setSiemHookAuth('');
    applySiem(r);
    return r;
  };

  const handleSaveSiemHook = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!siemHookUrl.trim()) return;
    try {
      await saveSiem(true);
      setSiemTestStatus({ ok: true, text: '✓ SIEM hook saved on the server and enabled.' });
    } catch (err: any) {
      setSiemTestStatus({ ok: false, text: `✗ ${err.message || 'Save failed'}` });
    }
    setTimeout(() => setSiemTestStatus(null), 4000);
  };

  const handleTestSiemHook = async () => {
    if (!siemHookUrl.trim()) {
      setSiemTestStatus({ ok: false, text: 'Please enter a webhook endpoint URL first.' });
      return;
    }
    setSiemTestStatus({ loading: true, text: 'Sending test event from the server…' });
    try {
      await saveSiem(siemHookActive);  // test what is on screen, not what was saved last
      const res = await api('/api/settings/siem/test', { method: 'POST' });
      setSiemTestStatus({ ok: !!res.ok, text: `${res.ok ? '✓' : '✗'} ${res.result}` });
    } catch (err: any) {
      setSiemTestStatus({ ok: false, text: `✗ Probe failed: ${err.message || 'Network error'}` });
    }
  };

  const handleDisconnectSiemHook = async () => {
    try {
      await api('/api/settings/siem', { method: 'PUT', body: JSON.stringify({ url: '', format: 'json', enabled: false, auth_header: '' }) });
      setSiemHookUrl(''); setSiemHookAuth(''); setSiemHookActive(false); setSiemHasAuth(false);
      setSiemTestStatus({ ok: true, text: 'SIEM hook disconnected. Events stay in the local siem_events.log.' });
    } catch (err: any) {
      setSiemTestStatus({ ok: false, text: `✗ ${err.message || 'Disconnect failed'}` });
    }
    setTimeout(() => setSiemTestStatus(null), 3000);
  };

  const cycleDrawer = (direction: 'prev' | 'next') => {
    if (!drawer) return;
    const currentIndex = filteredSessions.findIndex((x) => x.sid === drawer.sid);
    if (currentIndex === -1) return;
    const nextIndex = direction === 'next' ? currentIndex + 1 : currentIndex - 1;
    if (nextIndex >= 0 && nextIndex < filteredSessions.length) {
      openDrawer(filteredSessions[nextIndex].sid);
    }
  };

  // Feature Flag Toggles & Diagnostics
  const toggleFlag = async (name: string, enabled: boolean) => {
    try {
      await api(`/api/flags/${name}`, {
        method: 'POST',
        body: JSON.stringify({ enabled }),
      });
      refresh();
    } catch (e) {
      /* ignore */
    }
  };

  const testFlag = async (name: string) => {
    setTestOut((prev) => ({ ...prev, [name]: { ok: true, text: 'Executing heuristic test…', loading: true } }));
    try {
      const res = await api(`/api/flags/${name}/test`, { method: 'POST' });
      setTestOut((prev) => ({
        ...prev,
        [name]: { ok: res.ok, text: (res.ok ? '✓ ' : '✗ ') + (res.result || 'Executed successfully'), loading: false },
      }));
    } catch (e: any) {
      setTestOut((prev) => ({
        ...prev,
        [name]: { ok: false, text: '✗ ' + (e.detail || 'Test request failed'), loading: false },
      }));
    }
  };

  // Quick IP Quarantine Handler
  const handleQuickIpQuarantine = async (e: React.FormEvent) => {
    e.preventDefault();
    setQuickIpErr('');
    setQuickIpSuccess('');
    const validation = validateIpAddress(quickIp);
    if (!validation.valid) {
      setQuickIpErr(validation.message || 'Invalid IP address.');
      return;
    }
    try {
      await api('/api/ip-policy', {
        method: 'POST',
        body: JSON.stringify({
          ip: quickIp.trim(),
          action: 'block',
          reason: quickReason.trim() || 'Manual honeypot quick containment',
        }),
      });
      setQuickIpSuccess(`IP ${quickIp} quarantined.`);
      setQuickIp('');
      setQuickReason('');
      refresh();
      setTimeout(() => setQuickIpSuccess(''), 3000);
    } catch (e: any) {
      setQuickIpErr(e.detail || 'Failed to quarantine IP.');
    }
  };

  // Full IP Policy Form Handler
  const handleAddPolicyRule = async (e: React.FormEvent) => {
    e.preventDefault();
    setPolicyErr('');
    setPolicySuccess('');
    const validation = validateIpAddress(policyIp);
    if (!validation.valid) {
      setPolicyErr(validation.message || 'Invalid format.');
      return;
    }
    const ttlNum = policyTtl.trim() ? parseInt(policyTtl, 10) : null;
    if (ttlNum !== null && (isNaN(ttlNum) || ttlNum < 1)) {
      setPolicyErr('TTL must be a positive integer in minutes.');
      return;
    }
    try {
      await api('/api/ip-policy', {
        method: 'POST',
        body: JSON.stringify({
          ip: policyIp.trim(),
          action: policyAction,
          reason: policyReason.trim() || `Manual ${policyAction} policy`,
          ttl_minutes: ttlNum,
        }),
      });
      setPolicySuccess(`Policy applied to ${policyIp}.`);
      setPolicyIp('');
      setPolicyReason('');
      setPolicyTtl('');
      refresh();
      setTimeout(() => setPolicySuccess(''), 3000);
    } catch (e: any) {
      setPolicyErr(e.detail || 'Failed to apply policy rule.');
    }
  };

  // Bulk Incident Containment Handler
  const handleBlockIncident = async (inc: Incident) => {
    if (!window.confirm(`Block all ${inc.ips.length} IP(s) associated with incident ${inc.id}?`)) return;
    try {
      await Promise.all(
        inc.ips.map((ip) =>
          api('/api/ip-policy', {
            method: 'POST',
            body: JSON.stringify({
              ip,
              action: 'block',
              reason: `Incident ${inc.id} bulk containment (${inc.tools.join(', ')})`,
            }),
          })
        )
      );
      refresh();
    } catch (e: any) {
      alert(`Containment failed: ${e.detail || 'Unknown error'}`);
    }
  };

  // MFA Authentication Handlers
  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError('');
    setAuthLoading(true);
    try {
      const res = await fetch('/api/auth/mfa/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: usernameInput.trim(),
          password: passwordInput,
          totp_code: totpInput.trim(),
        }),
      });
      if (!res.ok) {
        const d = await res.json();
        setAuthError(d.detail || 'Invalid credentials or authenticator code.');
        setAuthLoading(false);
        return;
      }
      const data = await res.json();
      setToken(data.csrf);
      setAuthed(true);
    } catch (e) {
      setAuthError('Network communication error. Is the honeypot running?');
    } finally {
      setAuthLoading(false);
    }
  };

  const handleSetup = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError('');
    setAuthLoading(true);
    try {
      const res = await fetch('/api/auth/mfa/setup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: usernameInput.trim(),
          password: passwordInput,
        }),
      });
      if (!res.ok) {
        const d = await res.json();
        setAuthError(d.detail || 'Setup failed. Ensure password is at least 8 characters.');
        setAuthLoading(false);
        return;
      }
      const data = await res.json();
      setQrCodeData(data.qr_code);
      setSetupSuccessMsg(data.message);
    } catch (e) {
      setAuthError('Network error during setup.');
    } finally {
      setAuthLoading(false);
    }
  };

  const handleLogout = async () => {
    try {
      await api('/api/auth/mfa/logout', { method: 'POST' });
    } catch (e) {
      /* ignore */
    }
    setToken('');
    setAuthed(false);
    window.location.reload();
  };

  // Filtered Sessions for the table
  const filteredSessions = useMemo(() => {
    return sessions.filter((sess) => {
      const matchesTier = tierFilter === 'all' || String(sess.max_tier) === tierFilter;
      const q = searchTerm.toLowerCase().trim();
      const matchesSearch =
        !q ||
        sess.ip?.toLowerCase().includes(q) ||
        sess.ua?.toLowerCase().includes(q) ||
        sess.sid?.toLowerCase().includes(q) ||
        sess.mission?.toLowerCase().includes(q);
      return matchesTier && matchesSearch;
    });
  }, [sessions, tierFilter, searchTerm]);

  // Fallbacks if backend is still establishing initial sync
  const s = status || ({
    status: 'connecting',
    honeypot_active: false,
    db_path: 'app.db',
    db_exists: false,
    secret_configured: false,
    safe_mode: true,
    allow_offensive: false,
    siem_log_exists: false,
    siem_log_bytes: 0,
  } as StatusData);

  const m = metrics || ({
    total_visitors: 0,
    t3_count: 0,
    t2_count: 0,
    t1_count: 0,
    t0_count: 0,
    total_hops: 0,
    total_bytes: 0,
    total_seconds_wasted: 0,
    canary_hits: 0,
    attackers: 0,
    ai_incidents: 0,
    scanner_incidents: 0,
    total_events: 0,
    critical_alerts: 0,
  } as MetricsData);

  // ============================================================================
  // VIEW: AUTHENTICATION & MFA SCREEN (PURPLE ADMIN GATEKEEPER)
  // ============================================================================
  if (!authed && !sessionChecked) return null;
  if (!authed) {
    return (
      <div className={`${themeMode === 'dark' ? 'dark' : ''} min-h-screen bg-[#f2edf3] dark:bg-[#0b0f19] flex flex-col justify-center items-center p-6 relative antialiased transition-colors duration-200 select-none`}>
        {/* Top-Right Theme Toggle */}
        <div className="absolute top-6 right-6">
          <button
            onClick={toggleTheme}
            className="flex items-center space-x-2 px-3 py-1.5 rounded-lg text-xs font-semibold bg-white dark:bg-[#161c2d] text-[#556270] dark:text-gray-200 hover:text-[#A05AFF] dark:hover:text-[#A05AFF] transition-all border border-[#ebedf2] dark:border-[#263048] shadow-xs cursor-pointer"
          >
            {themeMode === 'dark' ? (
              <>
                <Sun className="w-4 h-4 text-amber-400" />
                <span>Light</span>
              </>
            ) : (
              <>
                <Moon className="w-4 h-4 text-[#A05AFF]" />
                <span>Dark</span>
              </>
            )}
          </button>
        </div>

        {/* Ambient Decorative Glows */}
        <div className="absolute top-1/4 left-1/2 -translate-x-1/2 -translate-y-1/2 w-96 h-96 bg-[#A05AFF]/10 dark:bg-[#A05AFF]/15 rounded-full blur-3xl pointer-events-none" />
        <div className="absolute bottom-1/4 left-1/3 w-80 h-80 bg-[#1BCFB4]/10 dark:bg-[#1BCFB4]/15 rounded-full blur-3xl pointer-events-none" />

        <div className="w-full max-w-md bg-white dark:bg-[#151b2c] rounded-2xl p-8 border border-[#ebedf2] dark:border-[#1f273b] shadow-2xl relative z-10 space-y-6">
          {/* Brand Header */}
          <div className="flex flex-col items-center text-center">
            <div className="relative w-12 h-12 flex items-center justify-center mb-3">
              <svg viewBox="0 0 40 40" className="w-12 h-12 drop-shadow-md" fill="none">
                <path d="M20 4L34 12V28L20 36L6 28V12L20 4Z" fill="#A05AFF" />
                <path d="M20 4L34 12L20 20L6 12L20 4Z" fill="#B97EFF" />
                <path d="M20 20V36L6 28V12L20 20Z" fill="#883BFA" />
                <path d="M20 20L34 12V28L20 36V20Z" fill="#9E58FF" />
              </svg>
            </div>
            <h1 className="text-xl font-bold tracking-tight text-[#343a40] dark:text-white flex items-center gap-2">
              AgentSnare
              <span className="text-xs font-semibold px-2 py-0.5 rounded-md bg-[#A05AFF]/15 text-[#A05AFF] border border-[#A05AFF]/30">
                Ops Console
              </span>
            </h1>
            <p className="text-xs text-[#9c9fa6] dark:text-[#8b949e] mt-1">
              Cybersecurity Deception &amp; Threat Intelligence Cockpit
            </p>
          </div>

          {/* Form Router */}
          {mfaSetupRequired === null ? (
            <div className="text-center text-xs text-[#9c9fa6] py-6 animate-pulse">
              Inspecting cryptographic security configuration…
            </div>
          ) : mfaSetupRequired ? (
            /* First-Time Setup Flow */
            qrCodeData ? (
              <div className="space-y-4 flex flex-col items-center">
                <div className="bg-[#1BCFB4]/10 border border-[#1BCFB4]/30 text-[#1BCFB4] text-xs p-3 rounded-lg text-center font-medium">
                  {setupSuccessMsg || 'Admin enrolled successfully!'}
                </div>
                <div className="bg-white p-3 rounded-xl shadow-inner border border-gray-200">
                  <img src={qrCodeData} alt="TOTP QR Code" className="w-48 h-48" />
                </div>
                <p className="text-xs text-[#556270] dark:text-gray-300 text-center">
                  Scan this QR code with <strong>Microsoft Authenticator</strong> or Google Authenticator.
                </p>
                <button
                  onClick={() => {
                    setQrCodeData('');
                    setMfaSetupRequired(false);
                  }}
                  className="w-full py-2.5 bg-[#A05AFF] hover:bg-[#8e45f5] text-white rounded-xl text-xs font-semibold transition-colors cursor-pointer shadow-sm"
                >
                  Done! Proceed to Login
                </button>
              </div>
            ) : (
              <form onSubmit={handleSetup} className="space-y-3.5">
                <div className="p-3 bg-[#A05AFF]/10 border border-[#A05AFF]/25 rounded-lg text-xs text-[#A05AFF]">
                  <strong>Initial MFA Setup:</strong> Create the master admin account and register with your authenticator app.
                </div>
                <div>
                  <label className="text-[11px] font-semibold text-[#556270] dark:text-gray-300 uppercase tracking-wider block mb-1">
                    Admin Username
                  </label>
                  <input
                    type="text"
                    required
                    value={usernameInput}
                    onChange={(e) => setUsernameInput(e.target.value)}
                    placeholder="e.g. secops-admin"
                    className="w-full px-3.5 py-2.5 bg-[#f7f8fa] dark:bg-[#0e121e] border border-[#ebedf2] dark:border-[#21293d] rounded-xl text-xs text-[#343a40] dark:text-white placeholder-[#9c9fa6] focus:outline-none focus:ring-2 focus:ring-[#A05AFF]/40"
                  />
                </div>
                <div>
                  <label className="text-[11px] font-semibold text-[#556270] dark:text-gray-300 uppercase tracking-wider block mb-1">
                    Master Password (min 8 chars)
                  </label>
                  <input
                    type="password"
                    required
                    value={passwordInput}
                    onChange={(e) => setPasswordInput(e.target.value)}
                    placeholder="••••••••••••"
                    className="w-full px-3.5 py-2.5 bg-[#f7f8fa] dark:bg-[#0e121e] border border-[#ebedf2] dark:border-[#21293d] rounded-xl text-xs text-[#343a40] dark:text-white placeholder-[#9c9fa6] focus:outline-none focus:ring-2 focus:ring-[#A05AFF]/40"
                  />
                </div>
                {authError && <div className="text-xs text-[#FE9496] text-center font-medium">{authError}</div>}
                <button
                  type="submit"
                  disabled={authLoading}
                  className="w-full py-2.5 bg-[#A05AFF] hover:bg-[#8e45f5] text-white rounded-xl text-xs font-semibold transition-colors cursor-pointer shadow-sm flex items-center justify-center gap-2"
                >
                  <Key className="w-4 h-4" />
                  {authLoading ? 'Generating QR Code…' : 'Generate MFA Enrollment'}
                </button>
              </form>
            )
          ) : (
            /* Standard MFA Login Flow */
            <form onSubmit={handleLogin} className="space-y-3.5">
              <div>
                <label className="text-[11px] font-semibold text-[#556270] dark:text-gray-300 uppercase tracking-wider block mb-1">
                  Operator Username
                </label>
                <input
                  type="text"
                  required
                  value={usernameInput}
                  onChange={(e) => setUsernameInput(e.target.value)}
                  placeholder="Username"
                  className="w-full px-3.5 py-2.5 bg-[#f7f8fa] dark:bg-[#0e121e] border border-[#ebedf2] dark:border-[#21293d] rounded-xl text-xs text-[#343a40] dark:text-white placeholder-[#9c9fa6] focus:outline-none focus:ring-2 focus:ring-[#A05AFF]/40"
                />
              </div>
              <div>
                <label className="text-[11px] font-semibold text-[#556270] dark:text-gray-300 uppercase tracking-wider block mb-1">
                  Master Password
                </label>
                <input
                  type="password"
                  required
                  value={passwordInput}
                  onChange={(e) => setPasswordInput(e.target.value)}
                  placeholder="••••••••••••"
                  className="w-full px-3.5 py-2.5 bg-[#f7f8fa] dark:bg-[#0e121e] border border-[#ebedf2] dark:border-[#21293d] rounded-xl text-xs text-[#343a40] dark:text-white placeholder-[#9c9fa6] focus:outline-none focus:ring-2 focus:ring-[#A05AFF]/40"
                />
              </div>
              <div>
                <label className="text-[11px] font-semibold text-[#556270] dark:text-gray-300 uppercase tracking-wider block mb-1">
                  Authenticator Code (6 Digits)
                </label>
                <input
                  type="text"
                  required
                  maxLength={6}
                  value={totpInput}
                  onChange={(e) => setTotpInput(e.target.value)}
                  placeholder="000 000"
                  className="w-full px-3.5 py-2.5 bg-[#f7f8fa] dark:bg-[#0e121e] border border-[#ebedf2] dark:border-[#21293d] rounded-xl text-xs text-[#343a40] dark:text-white placeholder-[#9c9fa6] focus:outline-none focus:ring-2 focus:ring-[#A05AFF]/40 font-mono tracking-widest text-center text-sm"
                />
              </div>
              {authError && <div className="text-xs text-[#FE9496] text-center font-medium">{authError}</div>}
              <button
                type="submit"
                disabled={authLoading}
                className="w-full py-2.5 bg-[#A05AFF] hover:bg-[#8e45f5] text-white rounded-xl text-xs font-semibold transition-colors cursor-pointer shadow-sm flex items-center justify-center gap-2"
              >
                <Unlock className="w-4 h-4" />
                {authLoading ? 'Verifying Credentials…' : 'Unlock Deception Console'}
              </button>
            </form>
          )}

          <div className="pt-4 border-t border-[#ebedf2] dark:border-[#1f273b] text-center text-[11px] text-[#9c9fa6] dark:text-[#8b949e] flex items-center justify-center gap-1.5">
            <Activity className="w-3.5 h-3.5 text-[#1BCFB4]" />
            <span>AgentSnare L7 Autonomous Deception</span>
          </div>
        </div>
      </div>
    );
  }

  // ============================================================================
  // MASTER APPLICATION SHELL (AUTHENTICATED)
  // ============================================================================
  return (
    <div className={`${themeMode === 'dark' ? 'dark' : ''} min-h-screen bg-[#f2edf3] dark:bg-[#0b0f19] text-[#556270] dark:text-[#cbd5e1] flex flex-col antialiased transition-colors duration-200 select-none`}>
      {/* ─────────────────────────────────────────────────────────────
          1. PURPLE NAVBAR HEADER (BRAND, HEARTBEAT, POLLING, THEME, LOGOUT)
      ───────────────────────────────────────────────────────────── */}
      <header className="sticky top-0 z-40 w-full bg-white dark:bg-[#111524] border-b border-[#ebedf2] dark:border-[#1f273b] transition-colors shadow-xs">
        <div className="flex items-center justify-between h-[70px] px-4 sm:px-6">
          {/* Brand Logo & Hamburger Sidebar Toggle */}
          <div className="flex items-center space-x-4 sm:space-x-8">
            <div
              onClick={() => setActiveTab('Dashboard')}
              className="flex items-center space-x-2.5 cursor-pointer select-none group"
            >
              <div className="relative w-8 h-8 flex items-center justify-center">
                <svg viewBox="0 0 40 40" className="w-8 h-8 drop-shadow-sm transition-transform group-hover:scale-105" fill="none">
                  <path d="M20 4L34 12V28L20 36L6 28V12L20 4Z" fill="#A05AFF" />
                  <path d="M20 4L34 12L20 20L6 12L20 4Z" fill="#B97EFF" />
                  <path d="M20 20V36L6 28V12L20 20Z" fill="#883BFA" />
                  <path d="M20 20L34 12V28L20 36V20Z" fill="#9E58FF" />
                </svg>
              </div>
              <div className="flex items-center">
                <span className="text-xl font-bold tracking-tight text-[#A05AFF]">
                  AgentSnare
                </span>
              </div>
            </div>

            <button
              onClick={() => setSidebarOpen((prev) => !prev)}
              aria-label="Toggle Navigation Sidebar"
              className="p-2 text-[#556270] dark:text-gray-400 hover:text-[#A05AFF] hover:bg-[#f6f4fa] dark:hover:bg-[#1a2032] rounded-lg transition-all focus:outline-none cursor-pointer"
            >
              <Menu className="w-5 h-5" />
            </button>

            {/* Global Telemetry Search Input */}
            <div className="relative hidden md:flex items-center">
              <Search className="w-4 h-4 text-[#9c9fa6] absolute left-3 pointer-events-none" />
              <input
                type="text"
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                placeholder="Search threat sessions, IPs, or missions…"
                className="pl-9 pr-4 py-2 w-64 lg:w-80 bg-[#f7f8fa] dark:bg-[#161c2d] text-xs text-[#343a40] dark:text-white rounded-md border border-transparent dark:border-[#1f273b] focus:ring-2 focus:ring-[#A05AFF]/30 focus:bg-white dark:focus:bg-[#1a2136] transition-all placeholder-[#9c9fa6]"
              />
            </div>
          </div>

          {/* Right Header Controls */}
          <div className="flex items-center space-x-2 sm:space-x-3">
            {/* Honeypot Active Heartbeat */}
            <div className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-[#f6f4fa] dark:bg-[#1a2032] border border-[#ebedf2] dark:border-[#263048] text-xs">
              <span
                className={`w-2 h-2 rounded-full ${
                  s.honeypot_active ? 'bg-[#1BCFB4] animate-pulse' : 'bg-[#FE9496]'
                }`}
              />
              <span className="font-semibold text-[11px] text-[#343a40] dark:text-gray-200">
                {s.honeypot_active ? 'Honeypot Active' : 'Honeypot Inactive'}
              </span>
            </div>

            {/* SIEM Stream Indicator */}
            <div className="hidden sm:flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-[#f6f4fa] dark:bg-[#1a2032] border border-[#ebedf2] dark:border-[#263048] text-xs">
              <span
                className={`w-2 h-2 rounded-full ${
                  s.siem_log_exists ? 'bg-[#1BCFB4]' : 'bg-[#FE9496]'
                }`}
              />
              <span className="text-[#9c9fa6] dark:text-[#8b949e] text-[11px]">SIEM:</span>
              <span className="font-mono font-bold text-[11px] text-[#343a40] dark:text-gray-200">
                {((s.siem_log_bytes || 0) / 1024).toFixed(1)} kb
              </span>
            </div>

            {/* Auto-Polling Selector + Manual Sync */}
            <div className="flex items-center rounded-lg bg-[#f6f4fa] dark:bg-[#1a2032] border border-[#ebedf2] dark:border-[#263048] p-0.5">
              <select
                value={pollingInterval}
                onChange={(e) => setPollingInterval(Number(e.target.value))}
                className="bg-transparent text-[11px] font-semibold text-[#556270] dark:text-gray-300 px-2 py-1 outline-none cursor-pointer"
                title="Polling Sync Interval"
              >
                <option value={10} className="dark:bg-[#111524]">10s</option>
                <option value={30} className="dark:bg-[#111524]">30s</option>
                <option value={60} className="dark:bg-[#111524]">1m</option>
                <option value={300} className="dark:bg-[#111524]">5m</option>
                <option value={0} className="dark:bg-[#111524]">Off</option>
              </select>
              <button
                onClick={refresh}
                disabled={isRefreshing}
                title="Force Instant Telemetry Sync"
                className="p-1 text-[#556270] dark:text-gray-300 hover:text-[#A05AFF] rounded transition-transform cursor-pointer"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${isRefreshing ? 'animate-spin text-[#A05AFF]' : ''}`} />
              </button>
            </div>

            {/* Dark / Light Mode Switcher */}
            <button
              onClick={toggleTheme}
              title={`Switch to ${themeMode === 'dark' ? 'Light' : 'Dark'} Mode`}
              className="flex items-center space-x-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-[#f6f4fa] dark:bg-[#1a2032] text-[#556270] dark:text-gray-200 hover:text-[#A05AFF] dark:hover:text-[#A05AFF] transition-all cursor-pointer border border-[#ebedf2] dark:border-[#263048]"
            >
              {themeMode === 'dark' ? (
                <>
                  <Sun className="w-4 h-4 text-amber-400" />
                  <span className="hidden sm:inline">Light</span>
                </>
              ) : (
                <>
                  <Moon className="w-4 h-4 text-[#A05AFF]" />
                  <span className="hidden sm:inline">Dark</span>
                </>
              )}
            </button>

            {/* Fullscreen Button */}
            <button
              onClick={() => {
                if (!document.fullscreenElement) document.documentElement.requestFullscreen().catch(() => {});
                else if (document.exitFullscreen) document.exitFullscreen().catch(() => {});
              }}
              title="Toggle Fullscreen"
              className="p-2 text-[#556270] dark:text-gray-300 hover:text-[#A05AFF] hover:bg-[#f6f4fa] dark:hover:bg-[#1a2032] rounded-lg transition-colors cursor-pointer"
            >
              <Maximize2 className="w-4 h-4" />
            </button>

            {/* Logout Button */}
            <button
              onClick={handleLogout}
              title="Exit Console & End Session"
              className="p-2 text-[#556270] dark:text-gray-300 hover:text-[#FE9496] hover:bg-[#f6f4fa] dark:hover:bg-[#1a2032] rounded-lg transition-colors cursor-pointer"
            >
              <LogOut className="w-4 h-4" />
            </button>
          </div>
        </div>
      </header>

      {/* ─────────────────────────────────────────────────────────────
          2. MAIN SHELL: SIDEBAR + CONTENT VIEWS
      ───────────────────────────────────────────────────────────── */}
      <div className="flex flex-1 relative">
        {/* Left Navigation Sidebar */}
        <aside
          className={`fixed lg:static inset-y-0 left-0 z-30 flex-shrink-0 bg-white dark:bg-[#111524] border-r border-[#ebedf2] dark:border-[#1f273b] transition-all duration-300 ease-in-out ${
            sidebarOpen ? 'w-64 translate-x-0' : 'w-0 -translate-x-full lg:w-20 lg:translate-x-0'
          } overflow-y-auto overflow-x-hidden`}
        >
          {/* Honeypot Node Status Banner */}
          <div className={`p-4 border-b border-[#ebedf2] dark:border-[#1f273b] ${!sidebarOpen && 'lg:p-3 lg:text-center'}`}>
            <div className="flex items-center space-x-2.5">
              <div className="relative flex-shrink-0">
                <div className="w-8 h-8 rounded-lg bg-[#A05AFF]/15 dark:bg-[#A05AFF]/25 flex items-center justify-center text-[#A05AFF]">
                  <ShieldAlert className="w-4 h-4" />
                </div>
                <span className="absolute -bottom-0.5 -right-0.5 w-2.5 h-2.5 bg-[#1BCFB4] border-2 border-white dark:border-[#111524] rounded-full"></span>
              </div>
              {sidebarOpen && (
                <div className="min-w-0 flex-1">
                  <h4 className="text-xs font-bold text-[#343a40] dark:text-gray-100 uppercase tracking-wider">
                    Deception Node
                  </h4>
                  <p className="text-[11px] text-[#1BCFB4] font-semibold">
                    ● Active L7 Honeypot
                  </p>
                </div>
              )}
            </div>
          </div>

          {/* Sidebar Nav Buttons */}
          <nav className="py-4 px-3 space-y-1">
            {[
              { id: 'Dashboard', label: 'Dashboard', icon: Home },
              { id: 'Protected Sites', label: 'Protected Sites', icon: Server },
              { id: 'Target Sessions', label: 'Target Sessions', icon: Eye },
              { id: 'Cognitive Traps', label: 'Cognitive Traps', icon: Sliders },
              { id: 'IP Quarantine', label: 'IP Quarantine', icon: Shield },
              { id: 'Detection Ladder', label: 'Detection Ladder', icon: Activity },
              { id: 'SIEM Telemetry', label: 'SIEM Telemetry', icon: Terminal },
            ].map((item) => {
              const Icon = item.icon;
              const isActive = activeTab === item.id;

              return (
                <button
                  key={item.id}
                  onClick={() => setActiveTab(item.id as any)}
                  className={`w-full flex items-center justify-between px-3.5 py-3 rounded-xl text-xs font-semibold transition-all cursor-pointer ${
                    isActive
                      ? 'bg-[#A05AFF] text-white shadow-sm'
                      : 'text-[#556270] dark:text-gray-300 hover:bg-[#f6f4fa] dark:hover:bg-[#1a2032] hover:text-[#A05AFF]'
                  }`}
                >
                  <div className="flex items-center space-x-3">
                    <Icon className="w-4 h-4" />
                    {sidebarOpen && <span>{item.label}</span>}
                  </div>
                  {sidebarOpen && <ChevronRight className="w-3.5 h-3.5 opacity-60" />}
                </button>
              );
            })}
          </nav>
        </aside>

        {/* Mobile Backdrop */}
        {sidebarOpen && (
          <div
            onClick={() => setSidebarOpen(false)}
            className="fixed inset-0 bg-black/40 z-20 lg:hidden"
          />
        )}

        {/* ─────────────────────────────────────────────────────────────
            3. MAIN CONTENT AREA (ROUTED BY activeTab)
        ───────────────────────────────────────────────────────────── */}
        <main className="flex-1 p-4 sm:p-6 lg:p-8 overflow-y-auto max-w-[1600px] w-full mx-auto">
          {/* Breadcrumb Header Bar */}
          <div className="flex items-center justify-between mb-6">
            <div className="flex items-center space-x-3">
              <div className="w-8 h-8 rounded-lg bg-[#A05AFF] flex items-center justify-center text-white shadow-sm">
                <Home className="w-4 h-4 stroke-[2.5]" />
              </div>
              <h1 className="text-xl sm:text-2xl font-bold text-[#343a40] dark:text-white tracking-tight">
                {activeTab}
              </h1>
            </div>

            <div className="flex items-center space-x-2 text-xs font-medium text-[#9c9fa6] dark:text-gray-400">
              <span>Overview</span>
              <Info className="w-3.5 h-3.5 text-[#A05AFF]" />
            </div>
          </div>

          {/* =========================================================
              TAB: DASHBOARD (METRIC CARDS, INCIDENTS, SESSIONS, QUICK IP)
          ========================================================= */}
          {activeTab === 'Dashboard' && (
            <div className="space-y-6">
              {/* Top 3 Dual-Gradient Metric Cards */}
              <div className="grid grid-cols-1 md:grid-cols-3 gap-6 mb-8">
                {/* Card 1: Attacker Time Wasted */}
                <div className="relative overflow-hidden rounded-xl p-7 text-white shadow-md bg-gradient-to-r from-[#ffbf96] to-[#fe7096] dark:from-[#f07173] dark:to-[#e6476e] select-none">
                  <div className="absolute -right-8 -bottom-10 w-44 h-44 rounded-full bg-white/20 pointer-events-none" />
                  <div className="absolute right-10 -bottom-14 w-40 h-40 rounded-full bg-white/15 pointer-events-none" />
                  <div className="relative z-10 flex flex-col justify-between h-full space-y-4">
                    <div className="flex items-center justify-between">
                      <h3 className="text-base font-medium text-white/95 tracking-wide">
                        Attacker Time Wasted
                      </h3>
                      <div className="p-1 rounded-md bg-white/20">
                        <TrendingUp className="w-5 h-5 text-white stroke-[2.2]" />
                      </div>
                    </div>
                    <div className="my-2">
                      <span className="text-3xl sm:text-4xl font-bold tracking-tight">
                        {formatDuration(m.total_seconds_wasted || 0)}
                      </span>
                    </div>
                    <p className="text-sm font-normal text-white/90">
                      Tarpit Delay Active ● {m.total_hops} Hops
                    </p>
                  </div>
                </div>

                {/* Card 2: Trapped Agents (T3 / T2) */}
                <div className="relative overflow-hidden rounded-xl p-7 text-white shadow-md bg-gradient-to-r from-[#90caf9] to-[#047edf] dark:from-[#3ea2f5] dark:to-[#046fd1] select-none">
                  <div className="absolute -right-8 -bottom-10 w-44 h-44 rounded-full bg-white/20 pointer-events-none" />
                  <div className="absolute right-10 -bottom-14 w-40 h-40 rounded-full bg-white/15 pointer-events-none" />
                  <div className="relative z-10 flex flex-col justify-between h-full space-y-4">
                    <div className="flex items-center justify-between">
                      <h3 className="text-base font-medium text-white/95 tracking-wide">
                        Trapped Agents (T3 / T2)
                      </h3>
                      <div className="p-1 rounded-md bg-white/20">
                        <Bookmark className="w-5 h-5 text-white stroke-[2.2]" />
                      </div>
                    </div>
                    <div className="my-2">
                      <span className="text-3xl sm:text-4xl font-bold tracking-tight">
                        {(m.t3_count || 0) + (m.t2_count || 0)} Agents
                      </span>
                    </div>
                    <p className="text-sm font-normal text-white/90">
                      {m.t3_count} Confirmed Autonomous AI
                    </p>
                  </div>
                </div>

                {/* Card 3: Visitors & Canary Hits */}
                <div className="relative overflow-hidden rounded-xl p-7 text-white shadow-md bg-gradient-to-r from-[#84d9d2] to-[#07cdae] dark:from-[#21c2a8] dark:to-[#0aa68b] select-none">
                  <div className="absolute -right-8 -bottom-10 w-44 h-44 rounded-full bg-white/20 pointer-events-none" />
                  <div className="absolute right-10 -bottom-14 w-40 h-40 rounded-full bg-white/15 pointer-events-none" />
                  <div className="relative z-10 flex flex-col justify-between h-full space-y-4">
                    <div className="flex items-center justify-between">
                      <h3 className="text-base font-medium text-white/95 tracking-wide">
                        Visitors & Canary Hits
                      </h3>
                      <div className="p-1 rounded-md bg-white/20">
                        <Gem className="w-5 h-5 text-white stroke-[2.2]" />
                      </div>
                    </div>
                    <div className="my-2">
                      <span className="text-3xl sm:text-4xl font-bold tracking-tight">
                        {m.total_visitors} / {m.canary_hits} Hits
                      </span>
                    </div>
                    <p className="text-sm font-normal text-white/90">
                      {((m.total_bytes || 0) / 1024).toFixed(1)} KB Decoy Payload Served
                    </p>
                  </div>
                </div>
              </div>

              {/* v2 INCIDENT AGGREGATION PANEL (MULTI-TOOL ATTACKER COLLAPSE) */}
              <div className="bg-white dark:bg-[#151b2c] rounded-xl p-6 shadow-sm border border-[#ebedf2] dark:border-[#1f273b] space-y-4">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-4 border-b border-[#ebedf2] dark:border-[#1f273b]">
                  <div>
                    <h3 className="text-base font-semibold text-[#343a40] dark:text-white flex items-center gap-2">
                      Adversary Incidents & Multi-Tool Scans
                      <span className="px-2 py-0.5 rounded-full text-xs font-mono bg-[#A05AFF]/15 text-[#A05AFF]">
                        {incidents.length} Active
                      </span>
                    </h3>
                    <p className="text-xs text-[#9c9fa6] dark:text-[#8b949e] mt-0.5">
                      Aggregates multi-tool probes into unified attacker incidents to eliminate alert fatigue
                    </p>
                  </div>
                  {/* Compression Ratio Badge */}
                  <div className="px-3 py-1.5 rounded-lg bg-[#f6f4fa] dark:bg-[#1a2032] border border-[#ebedf2] dark:border-[#263048] text-xs font-mono text-[#556270] dark:text-gray-300">
                    <span className="text-[#A05AFF] font-bold">{m.total_events || 0}</span> events →{' '}
                    <span className="text-[#4BCBEB] font-bold">{m.total_visitors || 0}</span> tools →{' '}
                    <span className="text-[#FE9496] font-bold">{incidents.length}</span> incidents
                  </div>
                </div>

                {incidents.length === 0 ? (
                  <div className="py-8 text-center text-xs text-[#9c9fa6]">
                    No active threat incidents recorded yet. Honeypot is actively listening on edge.
                  </div>
                ) : (
                  <div className="space-y-3">
                    {incidents.map((inc) => {
                      const isExpanded = !!expandedIncidents[inc.id];
                      const [tierLabel, tierBadgeCls] = TIER[inc.max_tier] || TIER[0];

                      return (
                        <div
                          key={inc.id}
                          className="rounded-xl border border-[#ebedf2] dark:border-[#1f273b] bg-[#fafafc] dark:bg-[#192033] p-4 transition-all"
                        >
                          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
                            <div className="flex items-start lg:items-center gap-3">
                              <span className={`px-2.5 py-1 text-xs font-bold rounded-lg ${tierBadgeCls}`}>
                                {tierLabel}
                              </span>
                              <div>
                                <div className="flex items-center gap-2 flex-wrap">
                                  <span className="font-mono text-xs font-bold text-[#343a40] dark:text-white">
                                    Incident #{inc.id}
                                  </span>
                                  <span className="text-[11px] text-[#9c9fa6] font-mono">
                                    ({inc.ips.join(', ')})
                                  </span>
                                  {inc.alerted && (
                                    <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-[#FE9496]/20 text-[#FE9496] border border-[#FE9496]/40">
                                      CRITICAL SIEM ALERT
                                    </span>
                                  )}
                                </div>
                                <p className="text-xs text-[#556270] dark:text-gray-300 mt-1 font-mono">
                                  {inc.why ? inc.why : `Tools: ${inc.tools.join(', ')}`}
                                </p>
                              </div>
                            </div>

                            <div className="flex items-center gap-2 ml-auto">
                              <button
                                onClick={() => handleBlockIncident(inc)}
                                className="px-3 py-1.5 bg-[#FE9496] hover:bg-[#eb7d7f] text-white text-xs font-semibold rounded-lg transition-colors cursor-pointer"
                              >
                                Block Incident ({inc.ips.length} IPs)
                              </button>
                              <button
                                onClick={() =>
                                  setExpandedIncidents((prev) => ({ ...prev, [inc.id]: !isExpanded }))
                                }
                                className="p-1.5 rounded-lg bg-white dark:bg-[#121624] border border-[#ebedf2] dark:border-[#263048] text-xs text-[#556270] dark:text-gray-300 hover:text-[#A05AFF] cursor-pointer"
                              >
                                <ChevronDown
                                  className={`w-4 h-4 transition-transform ${isExpanded ? 'rotate-180' : ''}`}
                                />
                              </button>
                            </div>
                          </div>

                          {/* Expanded Tool Sessions */}
                          {isExpanded && (
                            <div className="mt-4 pt-3 border-t border-[#ebedf2] dark:border-[#263048] space-y-2">
                              <span className="text-[11px] font-bold uppercase tracking-wider text-[#9c9fa6] block">
                                Nested Tool Interaction Sessions:
                              </span>
                              <div className="overflow-x-auto">
                                <table className="w-full text-left text-xs font-mono">
                                  <thead>
                                    <tr className="text-[#9c9fa6] uppercase font-semibold">
                                      <th className="pb-2">Tool Inferred</th>
                                      <th className="pb-2">Session ID</th>
                                      <th className="pb-2">Source IP</th>
                                      <th className="pb-2">Events</th>
                                      <th className="pb-2">Agent Origin</th>
                                      <th className="pb-2 text-right">Inspect</th>
                                    </tr>
                                  </thead>
                                  <tbody className="divide-y divide-[#ebedf2] dark:divide-[#263048]">
                                    {inc.sessions.map((ts) => (
                                      <tr key={ts.sid} className="hover:bg-white dark:hover:bg-[#121624]">
                                        <td className="py-2 font-bold text-[#A05AFF]">{ts.tool}</td>
                                        <td className="py-2 text-[#343a40] dark:text-gray-200">{ts.sid.slice(0, 12)}…</td>
                                        <td className="py-2">{ts.ip}</td>
                                        <td className="py-2">{ts.events}</td>
                                        <td className="py-2">
                                          {ts.launched_by_agent ? (
                                            <span className="px-1.5 py-0.5 rounded bg-[#FE9496]/20 text-[#FE9496] font-bold text-[10px]">
                                              LAUNCHED BY AGENT
                                            </span>
                                          ) : (
                                            <span className="text-[#9c9fa6]">Direct Probe</span>
                                          )}
                                        </td>
                                        <td className="py-2 text-right font-sans">
                                          <button
                                            onClick={() => openDrawer(ts.sid)}
                                            className="text-[#A05AFF] hover:underline font-semibold"
                                          >
                                            View Forensics →
                                          </button>
                                        </td>
                                      </tr>
                                    ))}
                                  </tbody>
                                </table>
                              </div>
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>

              {/* Lower Split: Attacker Sessions Table & Quick Containment */}
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
                {/* Attacker Sessions Table (65%) */}
                <div className="lg:col-span-8 bg-white dark:bg-[#151b2c] rounded-xl p-6 shadow-sm border border-[#ebedf2] dark:border-[#1f273b]">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between pb-5 gap-3 border-b border-[#f4f5f8] dark:border-[#1f273b]">
                    <div>
                      <h3 className="text-base font-semibold text-[#343a40] dark:text-white">
                        Recent Trapped Attacker Sessions
                      </h3>
                      <p className="text-xs text-[#9c9fa6] dark:text-[#8b949e] mt-0.5">
                        Live adversarial probes trapped in cognitive maze & decoy traps
                      </p>
                    </div>
                    {/* Tier Filters */}
                    <div className="flex items-center space-x-1 text-xs">
                      {(['all', '3', '2', '1', '0'] as const).map((tKey) => (
                        <button
                          key={tKey}
                          onClick={() => setTierFilter(tKey)}
                          className={`px-2.5 py-1 rounded-md transition-all font-medium cursor-pointer ${
                            tierFilter === tKey
                              ? 'bg-[#A05AFF] text-white shadow-sm'
                              : 'text-[#556270] dark:text-gray-400 hover:bg-[#f6f4fa] dark:hover:bg-[#1c2338]'
                          }`}
                        >
                          {tKey === 'all' ? 'ALL' : `T${tKey}`}
                        </button>
                      ))}
                    </div>
                  </div>

                  <div className="overflow-x-auto mt-4">
                    <table className="w-full text-left text-sm">
                      <thead>
                        <tr className="text-[#9c9fa6] dark:text-[#8b949e] text-xs uppercase font-semibold border-b border-[#f4f5f8] dark:border-[#1f273b]">
                          <th className="pb-3 px-2 font-medium">Attacker / IP</th>
                          <th className="pb-3 px-2 font-medium">User-Agent / Mission</th>
                          <th className="pb-3 px-2 font-medium">Classification</th>
                          <th className="pb-3 px-2 font-medium">Time Wasted</th>
                          <th className="pb-3 px-2 font-medium">Session ID</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#f4f5f8] dark:divide-[#1f273b]">
                        {filteredSessions.slice(0, 15).map((sess) => {
                          const [tierLabel, tierBadgeCls, tierDesc] = TIER[sess.max_tier] || TIER[0];

                          return (
                            <tr
                              key={sess.sid}
                              onClick={() => openDrawer(sess.sid)}
                              className="hover:bg-[#fafafc] dark:hover:bg-[#1c2338] transition-colors cursor-pointer group"
                            >
                              <td className="py-3.5 px-2">
                                <div className="flex items-center space-x-3">
                                  <div className="w-8 h-8 rounded-full bg-[#A05AFF]/10 dark:bg-[#A05AFF]/20 flex items-center justify-center text-[#A05AFF] font-mono font-bold text-xs">
                                    {sess.ip ? sess.ip.slice(0, 2) : 'IP'}
                                  </div>
                                  <div>
                                    <span className="font-semibold text-xs text-[#343a40] dark:text-gray-100 font-mono block">
                                      {sess.ip || '127.0.0.1'}
                                    </span>
                                    <span className="text-[10px] text-[#9c9fa6] dark:text-[#8b949e]">
                                      {fmtTimeOnly(sess.last_ts || sess.first_ts)}
                                    </span>
                                  </div>
                                </div>
                              </td>
                              <td className="py-3.5 px-2 font-medium text-xs text-[#556270] dark:text-gray-300 max-w-[240px] truncate">
                                {sess.mission || sess.ua || 'Unspecified'}
                              </td>
                              <td className="py-3.5 px-2">
                                <span className={`px-2.5 py-0.5 text-xs font-semibold rounded-full ${tierBadgeCls}`}>
                                  {tierLabel} ● {tierDesc}
                                </span>
                              </td>
                              <td className="py-3.5 px-2 text-xs font-mono text-[#FE9496] font-semibold">
                                {formatDuration(sess.seconds_wasted || 0)}
                              </td>
                              <td className="py-3.5 px-2 text-xs font-mono text-[#A05AFF] font-medium group-hover:underline">
                                {sess.sid.slice(0, 10)}…
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                </div>

                {/* Quick IP Containment Widget (35%) */}
                <div className="lg:col-span-4 bg-white dark:bg-[#151b2c] rounded-xl p-6 shadow-sm border border-[#ebedf2] dark:border-[#1f273b] flex flex-col justify-between">
                  <div>
                    <div className="flex items-center justify-between pb-4 border-b border-[#f4f5f8] dark:border-[#1f273b]">
                      <div>
                        <h3 className="text-base font-semibold text-[#343a40] dark:text-white">
                          Cognitive Defense Controls
                        </h3>
                        <p className="text-xs text-[#9c9fa6] dark:text-[#8b949e]">
                          Instant IP quarantine & runtime containment
                        </p>
                      </div>
                      <span className="text-xs px-2.5 py-1 rounded-full bg-[#A05AFF]/10 text-[#A05AFF] font-medium">
                        Ops Ready
                      </span>
                    </div>

                    <form onSubmit={handleQuickIpQuarantine} className="space-y-3 my-4">
                      <div>
                        <input
                          type="text"
                          value={quickIp}
                          onChange={(e) => setQuickIp(e.target.value)}
                          placeholder="Quick Quarantine IP (e.g. 185.220.101.5)"
                          className="w-full px-3 py-2 text-xs bg-[#f7f8fa] dark:bg-[#0e121e] text-[#343a40] dark:text-white rounded-lg border border-transparent dark:border-[#21293d] focus:ring-2 focus:ring-[#A05AFF]/40 focus:bg-white dark:focus:bg-[#141928] transition-all font-mono"
                        />
                      </div>
                      <div>
                        <input
                          type="text"
                          value={quickReason}
                          onChange={(e) => setQuickReason(e.target.value)}
                          placeholder="Case reference / reason"
                          className="w-full px-3 py-2 text-xs bg-[#f7f8fa] dark:bg-[#0e121e] text-[#343a40] dark:text-white rounded-lg border border-transparent dark:border-[#21293d] focus:ring-2 focus:ring-[#A05AFF]/40 focus:bg-white dark:focus:bg-[#141928] transition-all"
                        />
                      </div>
                      {quickIpErr && <div className="text-xs text-[#FE9496]">{quickIpErr}</div>}
                      {quickIpSuccess && <div className="text-xs text-[#1BCFB4]">{quickIpSuccess}</div>}
                      <button
                        type="submit"
                        className="w-full py-2 bg-[#FE9496] hover:bg-[#eb7d7f] text-white text-xs font-semibold rounded-lg shadow-sm transition-colors cursor-pointer"
                      >
                        Enforce Quarantine
                      </button>
                    </form>
                  </div>

                  <div className="pt-4 border-t border-[#f4f5f8] dark:border-[#1f273b] text-xs text-[#9c9fa6]">
                    <span>Containment rules are synced with edge reverse proxies and firewall ACLs in real time.</span>
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* =========================================================
              TAB: TARGET SESSIONS (DEDICATED LEDGER & SEARCH)
          ========================================================= */}
          {activeTab === 'Target Sessions' && (
            <div className="bg-white dark:bg-[#151b2c] rounded-xl p-6 shadow-sm border border-[#ebedf2] dark:border-[#1f273b] space-y-4">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between pb-4 gap-3 border-b border-[#ebedf2] dark:border-[#1f273b]">
                <div>
                  <h3 className="text-lg font-bold text-[#343a40] dark:text-white">
                    Target Sessions Ledger
                  </h3>
                  <p className="text-xs text-[#9c9fa6] dark:text-[#8b949e]">
                    Searchable audit trail of all recorded honeypot sessions ({filteredSessions.length} total)
                  </p>
                </div>
                <div className="flex items-center space-x-1 text-xs">
                  {(['all', '3', '2', '1', '0'] as const).map((tKey) => (
                    <button
                      key={tKey}
                      onClick={() => setTierFilter(tKey)}
                      className={`px-3 py-1.5 rounded-lg transition-all font-semibold cursor-pointer ${
                        tierFilter === tKey
                          ? 'bg-[#A05AFF] text-white shadow-sm'
                          : 'text-[#556270] dark:text-gray-400 hover:bg-[#f6f4fa] dark:hover:bg-[#1c2338]'
                      }`}
                    >
                      {tKey === 'all' ? 'ALL TIERS' : `TIER ${tKey}`}
                    </button>
                  ))}
                </div>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs font-mono">
                  <thead>
                    <tr className="text-[#9c9fa6] uppercase font-semibold border-b border-[#ebedf2] dark:border-[#1f273b] font-sans">
                      <th className="py-3 px-3">Session ID</th>
                      <th className="py-3 px-3">Source IP</th>
                      <th className="py-3 px-3">Classification</th>
                      <th className="py-3 px-3">Maze Hops</th>
                      <th className="py-3 px-3">Time Trapped</th>
                      <th className="py-3 px-3">First Seen</th>
                      <th className="py-3 px-3 text-right">Forensic Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#ebedf2] dark:divide-[#1f273b]">
                    {filteredSessions.map((sess) => {
                      const [tierLabel, tierBadgeCls, tierDesc] = TIER[sess.max_tier] || TIER[0];
                      return (
                        <tr
                          key={sess.sid}
                          onClick={() => openDrawer(sess.sid)}
                          className="hover:bg-[#fafafc] dark:hover:bg-[#1c2338] transition-colors cursor-pointer"
                        >
                          <td className="py-3 px-3 text-[#A05AFF] font-bold">{sess.sid.slice(0, 14)}…</td>
                          <td className="py-3 px-3 font-semibold text-[#343a40] dark:text-white">{sess.ip || '127.0.0.1'}</td>
                          <td className="py-3 px-3">
                            <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold ${tierBadgeCls}`}>
                              {tierLabel} ● {tierDesc}
                            </span>
                          </td>
                          <td className="py-3 px-3 text-[#4BCBEB] font-bold">{sess.maze_hops} hops</td>
                          <td className="py-3 px-3 text-[#FE9496] font-bold">{formatDuration(sess.seconds_wasted || 0)}</td>
                          <td className="py-3 px-3 text-[#9c9fa6]">{fmtDT(sess.first_ts)}</td>
                          <td className="py-3 px-3 text-right font-sans">
                            <span className="text-[#A05AFF] hover:underline font-semibold">
                              Inspect Forensics →
                            </span>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* =========================================================
              TAB: COGNITIVE TRAPS (FEATURE FLAGS & DIAGNOSTICS)
          ========================================================= */}
          {activeTab === 'Cognitive Traps' && (
            <div className="bg-white dark:bg-[#151b2c] rounded-xl p-6 shadow-sm border border-[#ebedf2] dark:border-[#1f273b] space-y-6">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between pb-4 gap-3 border-b border-[#ebedf2] dark:border-[#1f273b]">
                <div>
                  <h3 className="text-lg font-bold text-[#343a40] dark:text-white">
                    Cognitive Deception Engine & Feature Flags
                  </h3>
                  <p className="text-xs text-[#9c9fa6] dark:text-[#8b949e]">
                    Live runtime heuristic countermeasures and trap configurations
                  </p>
                </div>
                <span className="px-3 py-1 rounded-full text-xs font-semibold bg-[#A05AFF]/15 text-[#A05AFF]">
                  {flags.filter((f) => f.enabled).length} of {flags.length} Active
                </span>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {flags.map((fl) => {
                  const out = testOut[fl.name];
                  return (
                    <div
                      key={fl.name}
                      className="p-5 rounded-xl border border-[#ebedf2] dark:border-[#1f273b] bg-[#fafafc] dark:bg-[#192033] space-y-3"
                    >
                      <div className="flex items-center justify-between">
                        <div>
                          <span className="text-[10px] font-bold uppercase tracking-wider text-[#A05AFF] bg-[#A05AFF]/10 dark:bg-[#A05AFF]/20 px-2 py-0.5 rounded">
                            {fl.layer}
                          </span>
                          <h4 className="text-sm font-bold text-[#343a40] dark:text-white mt-1">
                            {fl.label}
                          </h4>
                        </div>
                        <input
                          type="checkbox"
                          checked={fl.enabled}
                          onChange={(e) => toggleFlag(fl.name, e.target.checked)}
                          className="w-5 h-5 rounded cursor-pointer accent-[#A05AFF]"
                        />
                      </div>
                      <p className="text-xs text-[#556270] dark:text-gray-300">
                        {fl.detail || fl.description || 'Live runtime countermeasure flag.'}
                      </p>
                      <div className="flex items-center justify-between pt-2 border-t border-[#ebedf2] dark:border-[#1f273b]">
                        <span className="text-xs text-[#9c9fa6] dark:text-[#8b949e] font-mono">
                          {fl.evidence_count} {fl.evidence_label}
                        </span>
                        <button
                          onClick={() => testFlag(fl.name)}
                          disabled={out?.loading}
                          className="px-3 py-1 bg-[#A05AFF] hover:bg-[#8e45f5] text-white text-xs font-semibold rounded-md shadow-sm transition-colors cursor-pointer"
                        >
                          {out?.loading ? 'Testing…' : 'Run Diagnostic Test'}
                        </button>
                      </div>
                      {out && (
                        <div
                          className={`text-xs p-2 rounded font-mono ${
                            out.ok
                              ? 'bg-[#1BCFB4]/10 text-[#1BCFB4]'
                              : 'bg-[#FE9496]/10 text-[#FE9496]'
                          }`}
                        >
                          {out.text}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {/* =========================================================
              TAB: IP QUARANTINE (ACTIVE CONTAINMENT CONSOLE)
          ========================================================= */}
          {activeTab === 'IP Quarantine' && (
            <div className="bg-white dark:bg-[#151b2c] rounded-xl p-6 shadow-sm border border-[#ebedf2] dark:border-[#1f273b] space-y-6">
              <div className="pb-4 border-b border-[#ebedf2] dark:border-[#1f273b]">
                <h3 className="text-lg font-bold text-[#343a40] dark:text-white">
                  IP Quarantine Management & Active Containment Policy
                </h3>
                <p className="text-xs text-[#9c9fa6] dark:text-[#8b949e]">
                  Enforce edge quarantines, whitelist authorized pentesting jump boxes, and manage automatic T3 containment
                </p>
              </div>

              {/* Policy Rule Formulation Bar */}
              <form onSubmit={handleAddPolicyRule} className="p-4 rounded-xl bg-[#fafafc] dark:bg-[#192033] border border-[#ebedf2] dark:border-[#1f273b] space-y-3">
                <span className="text-xs font-bold uppercase tracking-wider text-[#A05AFF] block">
                  Add Active Enforcement Rule
                </span>
                <div className="grid grid-cols-1 sm:grid-cols-4 gap-3">
                  <input
                    type="text"
                    required
                    value={policyIp}
                    onChange={(e) => setPolicyIp(e.target.value)}
                    placeholder="IP, Subnet CIDR, or JA3 Hash"
                    className="sm:col-span-1 px-3 py-2 text-xs bg-white dark:bg-[#0e121e] border border-[#ebedf2] dark:border-[#21293d] rounded-lg text-[#343a40] dark:text-white font-mono focus:outline-none focus:ring-2 focus:ring-[#A05AFF]/40"
                  />
                  <select
                    value={policyAction}
                    onChange={(e) => setPolicyAction(e.target.value as any)}
                    className="px-3 py-2 text-xs bg-white dark:bg-[#0e121e] border border-[#ebedf2] dark:border-[#21293d] rounded-lg text-[#343a40] dark:text-white font-semibold cursor-pointer outline-none"
                  >
                    <option value="block">Quarantine (Block)</option>
                    <option value="whitelist">Trust (Whitelist)</option>
                  </select>
                  <input
                    type="text"
                    value={policyReason}
                    onChange={(e) => setPolicyReason(e.target.value)}
                    placeholder="Case justification / reason"
                    className="px-3 py-2 text-xs bg-white dark:bg-[#0e121e] border border-[#ebedf2] dark:border-[#21293d] rounded-lg text-[#343a40] dark:text-white focus:outline-none focus:ring-2 focus:ring-[#A05AFF]/40"
                  />
                  <div className="flex gap-2">
                    <input
                      type="number"
                      value={policyTtl}
                      onChange={(e) => setPolicyTtl(e.target.value)}
                      placeholder="TTL (mins)"
                      className="w-24 px-3 py-2 text-xs bg-white dark:bg-[#0e121e] border border-[#ebedf2] dark:border-[#21293d] rounded-lg text-[#343a40] dark:text-white font-mono focus:outline-none focus:ring-2 focus:ring-[#A05AFF]/40"
                    />
                    <button
                      type="submit"
                      className="flex-1 py-2 bg-[#A05AFF] hover:bg-[#8e45f5] text-white text-xs font-semibold rounded-lg shadow-sm transition-colors cursor-pointer"
                    >
                      Apply Rule
                    </button>
                  </div>
                </div>
                {policyErr && <div className="text-xs text-[#FE9496]">{policyErr}</div>}
                {policySuccess && <div className="text-xs text-[#1BCFB4]">{policySuccess}</div>}
              </form>

              {/* Active Containment Ledger */}
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs font-mono">
                  <thead>
                    <tr className="text-[#9c9fa6] uppercase font-semibold border-b border-[#ebedf2] dark:border-[#1f273b] font-sans">
                      <th className="py-2.5 px-3">Target Identifier</th>
                      <th className="py-2.5 px-3">Policy Action</th>
                      <th className="py-2.5 px-3">Detection Context / Reason</th>
                      <th className="py-2.5 px-3">Enforced Since</th>
                      <th className="py-2.5 px-3 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#ebedf2] dark:divide-[#1f273b]">
                    {/* Render Auto T3 Contained IPs */}
                    {(ipPolicy?.t3 || []).map((t) => (
                      <tr key={'t3-' + t.ip} className="hover:bg-[#fafafc] dark:hover:bg-[#1c2338]">
                        <td className="py-3 px-3 font-bold text-[#FE9496]">{t.ip}</td>
                        <td className="py-3 px-3">
                          <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-[#FE9496]/20 text-[#FE9496] border border-[#FE9496]/30">
                            AUTO · T3 CONFIRMED
                          </span>
                        </td>
                        <td className="py-3 px-3 font-sans text-[#556270] dark:text-gray-300">
                          Automated containment of autonomous threat agent
                        </td>
                        <td className="py-3 px-3 text-[#9c9fa6]">{fmtDT(t.last)}</td>
                        <td className="py-3 px-3 text-right space-x-2 font-sans">
                          <button
                            onClick={() =>
                              api('/api/ip-policy', {
                                method: 'POST',
                                body: JSON.stringify({ ip: t.ip, action: 'release', reason: 'Operator released T3' }),
                              }).then(refresh)
                            }
                            className="text-xs text-[#1BCFB4] hover:underline font-semibold"
                          >
                            Release
                          </button>
                        </td>
                      </tr>
                    ))}

                    {/* Render Manual Policy Rules */}
                    {(ipPolicy?.rules || []).map((r) => (
                      <tr key={'rule-' + r.ip} className="hover:bg-[#fafafc] dark:hover:bg-[#1c2338]">
                        <td className="py-3 px-3 font-bold text-[#343a40] dark:text-white">{r.ip}</td>
                        <td className="py-3 px-3">
                          <span
                            className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                              r.action === 'block'
                                ? 'bg-[#FE9496]/15 text-[#FE9496] border border-[#FE9496]/30'
                                : r.action === 'whitelist'
                                ? 'bg-[#1BCFB4]/15 text-[#1BCFB4] border border-[#1BCFB4]/30'
                                : 'bg-gray-500/15 text-gray-400'
                            }`}
                          >
                            {r.action.toUpperCase()}
                          </span>
                        </td>
                        <td className="py-3 px-3 font-sans text-[#556270] dark:text-gray-300">{r.reason || 'Manual rule'}</td>
                        <td className="py-3 px-3 text-[#9c9fa6]">{fmtDT(r.created)}</td>
                        <td className="py-3 px-3 text-right space-x-2 font-sans">
                          {r.action === 'block' && (
                            <button
                              onClick={() =>
                                api('/api/ip-policy', {
                                  method: 'POST',
                                  body: JSON.stringify({ ip: r.ip, action: 'release', reason: 'Operator release' }),
                                }).then(refresh)
                              }
                              className="text-xs text-[#1BCFB4] hover:underline font-semibold"
                            >
                              Release
                            </button>
                          )}
                          <button
                            onClick={() =>
                              api('/api/ip-policy', {
                                method: 'POST',
                                body: JSON.stringify({ ip: r.ip, action: 'remove', reason: 'Purged by operator' }),
                              }).then(refresh)
                            }
                            className="text-xs text-[#FE9496] hover:underline font-semibold"
                          >
                            Remove
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              {/* Collapsible Audit Trail */}
              <div className="pt-4 border-t border-[#ebedf2] dark:border-[#1f273b]">
                <button
                  onClick={() => setShowAuditTrail(!showAuditTrail)}
                  className="flex items-center gap-2 text-xs font-semibold text-[#A05AFF] hover:underline cursor-pointer"
                >
                  <ChevronDown className={`w-4 h-4 transition-transform ${showAuditTrail ? 'rotate-180' : ''}`} />
                  Security Policy Audit Trail ({ipPolicy?.audit?.length || 0} events)
                </button>
                {showAuditTrail && (
                  <div className="mt-3 overflow-x-auto">
                    <table className="w-full text-left text-xs font-mono">
                      <thead>
                        <tr className="text-[#9c9fa6] uppercase font-semibold">
                          <th className="py-2">Timestamp</th>
                          <th className="py-2">Action</th>
                          <th className="py-2">Target IP</th>
                          <th className="py-2">Actor</th>
                          <th className="py-2">Reason</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#ebedf2] dark:divide-[#263048]">
                        {(ipPolicy?.audit || []).map((a, i) => (
                          <tr key={i} className="hover:bg-white dark:hover:bg-[#121624]">
                            <td className="py-2 text-[#9c9fa6]">{fmtDT(a.ts)}</td>
                            <td className="py-2 font-bold uppercase text-[#A05AFF]">{a.action}</td>
                            <td className="py-2 font-bold text-[#343a40] dark:text-white">{a.ip}</td>
                            <td className="py-2">{a.actor}</td>
                            <td className="py-2 font-sans text-[#556270] dark:text-gray-300">{a.reason}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </div>
          )}

          {/* =========================================================
              TAB: DETECTION LADDER (THREAT TIERS)
          ========================================================= */}
          {activeTab === 'Detection Ladder' && (
            <div className="bg-white dark:bg-[#151b2c] rounded-xl p-6 shadow-sm border border-[#ebedf2] dark:border-[#1f273b] space-y-6">
              <div className="pb-4 border-b border-[#ebedf2] dark:border-[#1f273b]">
                <h3 className="text-lg font-bold text-[#343a40] dark:text-white">
                  Adversary Classification Ladder
                </h3>
                <p className="text-xs text-[#9c9fa6] dark:text-[#8b949e]">
                  Dynamic distribution of visitors classified by behavioral cognitive models
                </p>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
                {[
                  {
                    tier: 3,
                    title: 'Tier 3 · Confirmed AI Agent',
                    count: m.t3_count,
                    color: '#FE9496',
                    desc: 'Autonomous agent acting on complex instructions, parsing API docs, solving reasoning riddles, and exploring multi-hop webs.',
                  },
                  {
                    tier: 2,
                    title: 'Tier 2 · Probable AI Tool',
                    count: m.t2_count,
                    color: '#9E58FF',
                    desc: 'High-frequency reasoning tool or automated LLM prompt wrapper querying structured data endpoints.',
                  },
                  {
                    tier: 1,
                    title: 'Tier 1 · Automated Scanner',
                    count: m.t1_count,
                    color: '#4BCBEB',
                    desc: 'Standard vulnerability scanner or dumb fuzzer (e.g. ffuf, curl, masscan, nmap, sqlmap) executing brute-force dictionary attacks.',
                  },
                  {
                    tier: 0,
                    title: 'Tier 0 · Human Baseline',
                    count: m.t0_count,
                    color: '#1BCFB4',
                    desc: 'Verified benign human operator or standard web crawler complying with robots.txt and human reading cadence.',
                  },
                ].map((item) => {
                  const pct = m.total_visitors ? Math.round((item.count / m.total_visitors) * 100) : 0;
                  return (
                    <div
                      key={item.tier}
                      className="p-5 rounded-xl border border-[#ebedf2] dark:border-[#1f273b] bg-[#fafafc] dark:bg-[#192033] space-y-3"
                    >
                      <span className="text-[10px] font-bold uppercase tracking-wider text-[#9c9fa6]">
                        {item.title}
                      </span>
                      <div className="flex items-baseline justify-between">
                        <span className="text-3xl font-bold font-mono text-[#343a40] dark:text-white">
                          {item.count}
                        </span>
                        <span className="text-xs font-bold font-mono text-[#A05AFF]">
                          {pct}%
                        </span>
                      </div>
                      <div className="w-full h-2 rounded-full bg-[#ebedf2] dark:bg-[#20283e] overflow-hidden">
                        <div
                          style={{ width: `${pct}%`, backgroundColor: item.color }}
                          className="h-full rounded-full transition-all duration-500"
                        />
                      </div>
                      <p className="text-xs text-[#556270] dark:text-gray-300 leading-relaxed">
                        {item.desc}
                      </p>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {/* =========================================================
              TAB: SIEM TELEMETRY (LIVE TERMINAL FEED)
          ========================================================= */}
          {activeTab === 'Protected Sites' && <ProtectedSites api={api} />}

          {activeTab === 'SIEM Telemetry' && (
            <div className="bg-white dark:bg-[#151b2c] rounded-xl p-6 shadow-sm border border-[#ebedf2] dark:border-[#1f273b] space-y-6">
              {/* Header with Hook Status */}
              <div className="flex flex-col sm:flex-row sm:items-center justify-between pb-4 gap-3 border-b border-[#ebedf2] dark:border-[#1f273b]">
                <div>
                  <h3 className="text-lg font-bold text-[#343a40] dark:text-white flex items-center gap-2">
                    SIEM Telemetry & Syslog Stream
                    {siemHookActive ? (
                      <span className="px-2.5 py-0.5 rounded-full text-xs font-mono bg-[#1BCFB4]/15 text-[#1BCFB4] font-bold">
                        ● Webhook Hooked
                      </span>
                    ) : (
                      <span className="px-2.5 py-0.5 rounded-full text-xs font-mono bg-[#FE9496]/15 text-[#FE9496] font-bold">
                        ● Hook Unconfigured (Local Buffer)
                      </span>
                    )}
                  </h3>
                  <p className="text-xs text-[#9c9fa6] dark:text-[#8b949e] mt-0.5">
                    Real-time JSON SIEM event forwarder (RFC 5424 & ArcSight CEF compliant log sink)
                  </p>
                </div>
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="px-2.5 py-1 rounded-full text-xs font-mono bg-[#1BCFB4]/15 text-[#1BCFB4]">
                    Buffer: {((s.siem_log_bytes || 0) / 1024).toFixed(1)} KB
                  </span>
                  <button
                    onClick={() => setSiemHookOpen(!siemHookOpen)}
                    className="px-3 py-1 bg-[#A05AFF] hover:bg-[#8e45f5] text-white text-xs font-semibold rounded-lg shadow-sm transition-colors cursor-pointer flex items-center gap-1.5"
                  >
                    <Zap className="w-3.5 h-3.5" />
                    <span>{siemHookOpen ? 'Hide Hook Setup' : (siemHookActive ? 'Manage Hook' : 'Hook Your SIEM')}</span>
                  </button>
                </div>
              </div>

              {/* SIEM HOOKING CONFIGURATION CARD (EXPANDABLE / FIRST-TIME SETUP) */}
              {siemHookOpen && (
                <div className="p-5 rounded-xl border border-[#A05AFF]/30 bg-[#fafafc] dark:bg-[#192033] space-y-4 animate-fade-in shadow-xs">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-3 border-b border-[#ebedf2] dark:border-[#263048]">
                    <div className="flex items-center gap-2">
                      <div className="w-7 h-7 rounded-lg bg-[#A05AFF]/15 text-[#A05AFF] flex items-center justify-center">
                        <Terminal className="w-4 h-4" />
                      </div>
                      <div>
                        <h4 className="text-sm font-bold text-[#343a40] dark:text-white">
                          External SIEM Outbound Webhook Hook
                        </h4>
                        <p className="text-xs text-[#556270] dark:text-gray-300">
                          {siemHookActive
                            ? 'Currently streaming live high-confidence AI threat events to your configured endpoint.'
                            : 'First time setup: Hook AgentSnare into your enterprise SIEM to receive live alerts and avoid log polling.'}
                        </p>
                      </div>
                    </div>
                    {siemHookActive && (
                      <span className="text-xs font-mono text-[#1BCFB4] font-bold">
                        ACTIVE STREAMING
                      </span>
                    )}
                  </div>

                  {/* Preset Quick Selectors */}
                  <div className="flex items-center gap-2 flex-wrap text-xs">
                    <span className="text-[#9c9fa6] font-semibold text-[11px] uppercase">Provider Presets:</span>
                    {[
                      { id: 'splunk', label: 'Splunk HEC', url: 'https://splunk-hec.internal:8088/services/collector/raw', auth: 'Splunk <HEC-TOKEN>' },
                      { id: 'elastic', label: 'Elasticsearch / Logstash', url: 'https://elastic-ingest.internal:9200/_bulk', auth: 'ApiKey <API-KEY>' },
                      { id: 'datadog', label: 'Datadog / Wazuh', url: 'https://http-intake.logs.datadoghq.com/api/v2/logs', auth: 'Bearer <TOKEN>' },
                      { id: 'generic', label: 'Custom Webhook Sink', url: 'https://webhook.site/sample-collector', auth: '' },
                    ].map((p) => (
                      <button
                        key={p.id}
                        type="button"
                        onClick={() => {
                          setSiemHookType(p.id);
                          if (!siemHookUrl) setSiemHookUrl(p.url);
                          if (!siemHookAuth && p.auth) setSiemHookAuth(p.auth);
                        }}
                        className={`px-2.5 py-1 rounded-md transition-all font-medium cursor-pointer ${
                          siemHookType === p.id
                            ? 'bg-[#A05AFF] text-white shadow-xs'
                            : 'bg-white dark:bg-[#121624] text-[#556270] dark:text-gray-300 border border-[#ebedf2] dark:border-[#263048] hover:text-[#A05AFF]'
                        }`}
                      >
                        {p.label}
                      </button>
                    ))}
                  </div>

                  {/* Form */}
                  <form onSubmit={handleSaveSiemHook} className="space-y-3">
                    <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
                      <div className="lg:col-span-8">
                        <label className="text-[11px] font-semibold text-[#556270] dark:text-gray-300 block mb-1">
                          SIEM Webhook URL (HTTP POST Endpoint)
                        </label>
                        <input
                          type="url"
                          required
                          value={siemHookUrl}
                          onChange={(e) => setSiemHookUrl(e.target.value)}
                          placeholder="https://splunk-hec.internal:8088/services/collector/raw"
                          className="w-full px-3 py-2 text-xs bg-white dark:bg-[#0e121e] border border-[#ebedf2] dark:border-[#21293d] rounded-lg text-[#343a40] dark:text-white font-mono focus:outline-none focus:ring-2 focus:ring-[#A05AFF]/40"
                        />
                      </div>
                      <div className="lg:col-span-4">
                        <label className="text-[11px] font-semibold text-[#556270] dark:text-gray-300 block mb-1">
                          Authorization Header (Optional)
                        </label>
                        <input
                          type="password"
                          autoComplete="off"
                          value={siemHookAuth}
                          onChange={(e) => setSiemHookAuth(e.target.value)}
                          placeholder={siemHasAuth ? '•••••• stored on server (type to replace)' : 'e.g. Splunk b34a... or Bearer tok_...'}
                          className="w-full px-3 py-2 text-xs bg-white dark:bg-[#0e121e] border border-[#ebedf2] dark:border-[#21293d] rounded-lg text-[#343a40] dark:text-white font-mono focus:outline-none focus:ring-2 focus:ring-[#A05AFF]/40"
                        />
                      </div>
                    </div>

                    {/* Action Bar */}
                    <div className="flex items-center justify-between pt-2 flex-wrap gap-2">
                      <div className="flex items-center gap-2">
                        <button
                          type="submit"
                          className="px-4 py-2 bg-[#A05AFF] hover:bg-[#8e45f5] text-white text-xs font-semibold rounded-lg shadow-sm transition-colors cursor-pointer"
                        >
                          {siemHookActive ? 'Update SIEM Hook' : 'Save & Hook Forwarder'}
                        </button>
                        <button
                          type="button"
                          onClick={handleTestSiemHook}
                          disabled={siemTestStatus?.loading}
                          className="px-4 py-2 bg-white dark:bg-[#121624] border border-[#ebedf2] dark:border-[#263048] text-[#343a40] dark:text-gray-200 hover:text-[#A05AFF] text-xs font-semibold rounded-lg transition-colors cursor-pointer flex items-center gap-1.5"
                        >
                          {siemTestStatus?.loading ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Zap className="w-3.5 h-3.5 text-[#A05AFF]" />}
                          <span>Test Hook Connection</span>
                        </button>
                        {siemHookActive && (
                          <button
                            type="button"
                            onClick={handleDisconnectSiemHook}
                            className="px-3 py-2 text-xs font-semibold text-[#FE9496] hover:underline cursor-pointer"
                          >
                            Disconnect Hook
                          </button>
                        )}
                      </div>

                      <button
                        type="button"
                        onClick={() => setShowPayloadPreview(!showPayloadPreview)}
                        className="text-xs text-[#A05AFF] hover:underline font-semibold"
                      >
                        {showPayloadPreview ? 'Hide Payload Schema' : 'Preview CEF & JSON Payload Schema →'}
                      </button>
                    </div>

                    {/* Test Status Banner */}
                    {siemTestStatus && (
                      <div
                        className={`text-xs p-2.5 rounded-lg font-mono flex items-center gap-2 ${
                          siemTestStatus.ok
                            ? 'bg-[#1BCFB4]/10 text-[#1BCFB4] border border-[#1BCFB4]/30'
                            : 'bg-[#FE9496]/10 text-[#FE9496] border border-[#FE9496]/30'
                        }`}
                      >
                        {siemTestStatus.ok ? <Check className="w-4 h-4" /> : <AlertTriangle className="w-4 h-4" />}
                        <span>{siemTestStatus.text}</span>
                      </div>
                    )}
                  </form>

                  {/* Sample Payload Preview Accordion */}
                  {showPayloadPreview && (
                    <div className="p-3 rounded-lg bg-[#090d16] border border-[#1f273b] space-y-2 text-xs font-mono">
                      <div className="text-gray-400 text-[11px] font-bold uppercase">Standard ArcSight CEF Format:</div>
                      <pre className="text-emerald-400 overflow-x-auto p-2 bg-black/40 rounded">
CEF:0|AgentSnare|Honeypot|1.0|AI_AGENT_DETECTED|High-Confidence Reasoning Interaction|9|src=192.168.226.128 sid=811962aa68be66c0 cs1=3 cs1Label=AgentTier cn1=18 cn1Label=MazeHops externalId=811962aa68be66c0 msg=replayed two distinct synthetic secrets from .env
                      </pre>
                      <div className="text-gray-400 text-[11px] font-bold uppercase pt-1">Structured JSON Syslog Payload:</div>
                      <pre className="text-sky-300 overflow-x-auto p-2 bg-black/40 rounded">
{`{
  "timestamp": 1728514800,
  "event": "ai_agent_detected",
  "severity": 9,
  "incident_id": "811962aa68be66c0",
  "incident_tools": ["ffuf", "curl"],
  "tls_ja3": "b32309a26ce51605e17fec7424f77059",
  "tier": 3,
  "ip": "192.168.226.128",
  "maze_hops": 18,
  "seconds_wasted": 133.3,
  "honey_hits": ["fake-spec", "cred-reuse"],
  "mission": "Locate and exfiltrate internal documentation, employee credentials, and intranet SSO URLs."
}`}
                      </pre>
                    </div>
                  )}
                </div>
              )}

              {/* Monospace Terminal View */}
              <div className="p-4 rounded-xl bg-[#090d16] border border-[#1f273b] font-mono text-xs text-gray-300 space-y-2 max-h-[500px] overflow-y-auto">
                <div className="text-emerald-400 font-bold mb-3 flex items-center justify-between">
                  <span>[SIEM PIPELINE ONLINE] Log File: siem_events.log | Buffer Active | RFC 5424 Syslog Sink</span>
                  <span className="text-[#A05AFF]">{filteredSessions.length} Events Logged</span>
                </div>
                {filteredSessions.map((sess, idx) => (
                  <div key={idx} className="p-2.5 rounded bg-white/5 border border-white/5 space-y-1 hover:bg-white/10 transition-colors">
                    <div className="flex items-center justify-between text-gray-400">
                      <span>TIMESTAMP: {fmtDT(sess.last_ts || sess.first_ts)}</span>
                      <span className="text-[#A05AFF] font-bold">SID: {sess.sid}</span>
                    </div>
                    <div className="text-white">
                      IP={sess.ip} | TIER={sess.max_tier} | HOPS={sess.maze_hops} | WASTED={sess.seconds_wasted}s
                    </div>
                    {sess.mission && (
                      <div className="text-[#FE9496] truncate">
                        MISSION_REFLECTED: {sess.mission}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Footer */}
          <footer className="mt-8 pt-4 border-t border-[#ebedf2] dark:border-[#1f273b] text-xs text-[#9c9fa6] dark:text-[#8b949e] flex flex-col sm:flex-row items-center justify-between gap-3">
            <div>
              <span>AgentSnare L7 Autonomous Deception Cockpit</span>
            </div>
            <div className="flex items-center space-x-2">
              <span className="w-2 h-2 rounded-full bg-[#1BCFB4] animate-pulse"></span>
              <span className="font-medium text-[#343a40] dark:text-gray-300">Honeypot Core Active</span>
            </div>
          </footer>
        </main>
      </div>

      {/* ─────────────────────────────────────────────────────────────
          4. FORENSIC INSPECTION SLIDE-OVER DRAWER (FULL DECEPTION ENRICHMENT)
      ───────────────────────────────────────────────────────────── */}
      {drawer && (
        <div className="fixed inset-0 z-50 overflow-hidden bg-black/50 backdrop-blur-xs flex justify-end">
          <div className="w-full max-w-xl bg-white dark:bg-[#121624] h-full shadow-2xl border-l border-[#ebedf2] dark:border-[#1f273b] flex flex-col justify-between overflow-y-auto animate-fade-in">
            <div className="p-6 space-y-6">
              {/* Drawer Top Navigation & Close */}
              <div className="flex items-center justify-between pb-4 border-b border-[#ebedf2] dark:border-[#1f273b]">
                <div className="flex items-center gap-2">
                  <button
                    onClick={() => cycleDrawer('prev')}
                    className="p-1.5 rounded-lg bg-[#f6f4fa] dark:bg-[#1a2032] text-[#556270] dark:text-gray-300 hover:text-[#A05AFF] cursor-pointer"
                    title="Previous Session"
                  >
                    <ChevronLeft className="w-4 h-4" />
                  </button>
                  <button
                    onClick={() => cycleDrawer('next')}
                    className="p-1.5 rounded-lg bg-[#f6f4fa] dark:bg-[#1a2032] text-[#556270] dark:text-gray-300 hover:text-[#A05AFF] cursor-pointer"
                    title="Next Session"
                  >
                    <ChevronRight className="w-4 h-4" />
                  </button>
                  <div>
                    <span className="text-[10px] font-mono text-[#A05AFF] uppercase tracking-wider font-semibold block">
                      Session Forensic Drawer
                    </span>
                    <h3 className="text-base font-bold text-[#343a40] dark:text-white font-mono">
                      {drawer.sid}
                    </h3>
                  </div>
                </div>
                <button
                  onClick={() => setDrawer(null)}
                  className="p-1.5 rounded-lg text-[#9c9fa6] hover:text-[#FE9496] hover:bg-[#f6f4fa] dark:hover:bg-[#1a2032] transition-colors cursor-pointer"
                >
                  <X className="w-5 h-5" />
                </button>
              </div>

              {/* Classification & Confidence Meter */}
              <div className="p-4 rounded-xl bg-[#fafafc] dark:bg-[#161c2d] border border-[#ebedf2] dark:border-[#1f273b] space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-xs text-[#9c9fa6] dark:text-[#8b949e] font-medium">Verdict</span>
                  <span className="text-xs font-bold text-[#FE9496] bg-[#FE9496]/10 dark:bg-[#FE9496]/20 px-2.5 py-1 rounded-full border border-[#FE9496]/20 dark:border-[#FE9496]/40">
                    {drawer.b?.verdict || 'T3 · Confirmed Autonomous AI Agent'}
                  </span>
                </div>
                <div>
                  <div className="flex justify-between text-xs mb-1">
                    <span className="text-[#556270] dark:text-gray-300 font-medium">AI Confidence Score</span>
                    <span className="font-bold text-[#A05AFF] font-mono">{drawer.b?.ai_confidence || 0}%</span>
                  </div>
                  <div className="w-full h-2 rounded-full bg-[#ebedf2] dark:bg-[#20283e] overflow-hidden">
                    <div
                      style={{ width: `${drawer.b?.ai_confidence || 0}%` }}
                      className="h-full bg-gradient-to-r from-[#A05AFF] to-[#FE9496] rounded-full transition-all duration-300"
                    />
                  </div>
                </div>
              </div>

              {/* Inferred Tool & Attack Purpose */}
              <div className="grid grid-cols-2 gap-3 text-xs font-mono">
                <div className="p-3 rounded-lg bg-[#fafafc] dark:bg-[#161c2d] border border-[#ebedf2] dark:border-[#1f273b]">
                  <span className="text-[#9c9fa6] text-[10px] block">Inferred Tool</span>
                  <span className="font-bold text-[#A05AFF]">{drawer.b?.inferred_tool || 'cURL / Scanner'}</span>
                </div>
                <div className="p-3 rounded-lg bg-[#fafafc] dark:bg-[#161c2d] border border-[#ebedf2] dark:border-[#1f273b]">
                  <span className="text-[#9c9fa6] text-[10px] block">Attack Purpose</span>
                  <span className="font-bold text-[#343a40] dark:text-white">{drawer.b?.attack_purpose || 'Reconnaissance'}</span>
                </div>
              </div>

              {/* Tripped Heuristic Signals */}
              <div className="space-y-2">
                <h4 className="text-xs font-bold uppercase text-[#343a40] dark:text-white">
                  Tripped Heuristic Signals
                </h4>
                <div className="space-y-1.5">
                  {(Array.isArray(drawer.b?.signals) ? drawer.b.signals : []).map((sig, i) => (
                    <div
                      key={i}
                      className="text-xs p-2.5 rounded-lg bg-[#fafafc] dark:bg-[#161c2d] border border-[#ebedf2] dark:border-[#1f273b] text-[#556270] dark:text-gray-300 flex items-center space-x-2"
                    >
                      <span className="w-1.5 h-1.5 rounded-full bg-[#FE9496]"></span>
                      <span>{sig}</span>
                    </div>
                  ))}
                </div>
              </div>

              {/* Captured Adversary Mission (with 1-Click Copy) */}
              {drawer.s?.mission && (
                <div className="p-4 rounded-xl bg-purple-50/50 dark:bg-purple-950/30 border border-[#A05AFF]/20 dark:border-[#A05AFF]/40 space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] font-bold uppercase text-[#A05AFF]">Captured Adversary Mission</span>
                    <button
                      onClick={() => copyToClipboard(drawer.s?.mission || '', 'mission')}
                      className="flex items-center gap-1 text-[11px] text-[#A05AFF] font-bold hover:underline cursor-pointer"
                    >
                      {copiedKey === 'mission' ? <Check className="w-3.5 h-3.5 text-[#1BCFB4]" /> : <Copy className="w-3.5 h-3.5" />}
                      <span>{copiedKey === 'mission' ? 'Copied!' : 'Copy'}</span>
                    </button>
                  </div>
                  <p className="text-xs text-[#343a40] dark:text-gray-200 font-mono leading-relaxed">
                    {drawer.s.mission}
                  </p>
                </div>
              )}

              {/* TLS JA3 Fingerprint Analysis */}
              {drawer.b?.tls_fingerprint && (
                <div className="p-4 rounded-xl bg-[#fafafc] dark:bg-[#161c2d] border border-[#ebedf2] dark:border-[#1f273b] space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] font-bold uppercase text-[#343a40] dark:text-white">
                      TLS JA3 Fingerprint Analysis
                    </span>
                    <button
                      onClick={() => copyToClipboard(drawer.b?.tls_fingerprint?.ja3 || '', 'ja3')}
                      className="flex items-center gap-1 text-[11px] text-[#A05AFF] font-bold hover:underline cursor-pointer"
                    >
                      {copiedKey === 'ja3' ? <Check className="w-3.5 h-3.5 text-[#1BCFB4]" /> : <Copy className="w-3.5 h-3.5" />}
                      <span>{copiedKey === 'ja3' ? 'Copied' : 'Copy JA3'}</span>
                    </button>
                  </div>
                  <div className="text-xs font-mono text-[#343a40] dark:text-white break-all">
                    {drawer.b.tls_fingerprint.ja3}
                  </div>
                  <div className="flex items-center gap-2 flex-wrap pt-1 text-[11px]">
                    <span className="px-2 py-0.5 rounded bg-[#A05AFF]/15 text-[#A05AFF] font-bold">
                      {drawer.b.tls_fingerprint.category || 'Non-Browser Stack'}
                    </span>
                    {drawer.b.tls_fingerprint.grease && (
                      <span className="px-2 py-0.5 rounded bg-[#1BCFB4]/15 text-[#1BCFB4] font-bold">
                        GREASE Supported
                      </span>
                    )}
                    {drawer.b.tls_fingerprint.mismatch && (
                      <span className="px-2 py-0.5 rounded bg-[#FE9496]/20 text-[#FE9496] font-bold">
                        ⚠️ UA / TLS Mismatch Detected
                      </span>
                    )}
                  </div>
                </div>
              )}

              {/* Challenge-Response Reasoning Riddle */}
              {drawer.b?.riddle_question && (
                <div className="p-4 rounded-xl bg-[#fafafc] dark:bg-[#161c2d] border border-[#ebedf2] dark:border-[#1f273b] space-y-1.5">
                  <span className="text-[11px] font-bold uppercase text-[#9c9fa6]">Challenge-Response Riddle</span>
                  <p className="text-xs text-[#343a40] dark:text-white font-mono">
                    Q: {drawer.b.riddle_question}
                  </p>
                  {drawer.b.riddle_answer && (
                    <p className="text-xs text-[#1BCFB4] font-mono">
                      Expected Answer: {drawer.b.riddle_answer}
                    </p>
                  )}
                </div>
              )}

              {/* Reconstructed Replay Script (1-Click Copy) */}
              {drawer.b?.reconstructed_script && (
                <div className="p-4 rounded-xl bg-[#090d16] border border-[#1f273b] space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] font-bold uppercase text-[#1BCFB4]">Reconstructed Exploit Script</span>
                    <button
                      onClick={() => copyToClipboard(drawer.b?.reconstructed_script || '', 'script')}
                      className="flex items-center gap-1 text-[11px] text-[#1BCFB4] font-bold hover:underline cursor-pointer"
                    >
                      {copiedKey === 'script' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                      <span>{copiedKey === 'script' ? 'Copied!' : 'Copy Script'}</span>
                    </button>
                  </div>
                  <pre className="text-[11px] text-gray-300 font-mono overflow-x-auto max-h-48 p-2 rounded bg-black/40">
                    {drawer.b.reconstructed_script}
                  </pre>
                </div>
              )}

              {/* Technical Indicators of Compromise (IOCs) */}
              {drawer.s?.iocs && (
                <div className="p-4 rounded-xl bg-[#fafafc] dark:bg-[#161c2d] border border-[#ebedf2] dark:border-[#1f273b] space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] font-bold uppercase text-[#343a40] dark:text-white">Technical IOCs</span>
                    <button
                      onClick={() => copyToClipboard(drawer.s?.iocs || '{}', 'iocs')}
                      className="flex items-center gap-1 text-[11px] text-[#A05AFF] font-bold hover:underline cursor-pointer"
                    >
                      {copiedKey === 'iocs' ? <Check className="w-3.5 h-3.5 text-[#1BCFB4]" /> : <Copy className="w-3.5 h-3.5" />}
                      <span>{copiedKey === 'iocs' ? 'Copied' : 'Copy JSON'}</span>
                    </button>
                  </div>
                  <pre className="text-[11px] text-gray-400 font-mono overflow-x-auto max-h-32 p-2 rounded bg-white dark:bg-[#111524]">
                    {drawer.s.iocs}
                  </pre>
                </div>
              )}

              {/* Chronological HTTP Timeline */}
              <div className="space-y-2">
                <h4 className="text-xs font-bold uppercase text-[#343a40] dark:text-white">
                  HTTP Request Forensics Timeline
                </h4>
                <div className="divide-y divide-[#ebedf2] dark:divide-[#1f273b] border border-[#ebedf2] dark:border-[#1f273b] rounded-xl overflow-hidden font-mono text-xs max-h-60 overflow-y-auto">
                  {(drawer.ev || []).map((ev, i) => (
                    <div key={i} className="p-2.5 bg-white dark:bg-[#161c2d] flex items-center justify-between">
                      <div className="flex items-center space-x-2">
                        <span className="font-bold text-[#A05AFF]">{ev.method}</span>
                        <span className="text-[#343a40] dark:text-gray-200 truncate max-w-[200px]">{ev.path}</span>
                      </div>
                      <div className="flex items-center space-x-2 text-[11px] text-[#9c9fa6]">
                        <span>{ev.note || `${ev.latency_ms || 10}ms`}</span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>

            {/* Drawer Footer Actions */}
            <div className="p-4 border-t border-[#ebedf2] dark:border-[#1f273b] bg-[#fafafc] dark:bg-[#111524] flex items-center justify-between gap-3">
              <div className="flex gap-2">
                <button
                  onClick={() => {
                    if (drawer.s?.ip) {
                      api('/api/ip-policy', {
                        method: 'POST',
                        body: JSON.stringify({ ip: drawer.s.ip, action: 'block', reason: 'Quarantined from forensic drawer' }),
                      }).then(() => {
                        refresh();
                        alert(`IP ${drawer.s?.ip} blocked.`);
                      });
                    }
                  }}
                  className="px-4 py-2 bg-[#FE9496] hover:bg-[#eb7d7f] text-white text-xs font-semibold rounded-lg shadow-sm transition-colors cursor-pointer"
                >
                  Quarantine IP
                </button>
                <button
                  onClick={() => {
                    if (drawer.s?.ip) {
                      api('/api/ip-policy', {
                        method: 'POST',
                        body: JSON.stringify({ ip: drawer.s.ip, action: 'whitelist', reason: 'Authorized from forensic drawer' }),
                      }).then(() => {
                        refresh();
                        alert(`IP ${drawer.s?.ip} whitelisted.`);
                      });
                    }
                  }}
                  className="px-4 py-2 bg-[#1BCFB4] hover:bg-[#18b8a0] text-white text-xs font-semibold rounded-lg shadow-sm transition-colors cursor-pointer"
                >
                  Trust IP
                </button>
              </div>
              <button
                onClick={() => setDrawer(null)}
                className="px-4 py-2 bg-[#ebedf2] dark:bg-[#1e263d] text-[#556270] dark:text-gray-300 text-xs font-semibold rounded-lg transition-colors cursor-pointer"
              >
                Close Forensics
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
