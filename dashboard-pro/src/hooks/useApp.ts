import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { request } from '../api/client';
import { validateIpAddress } from '../util';
import type { Tab, StatusData, MetricsData, ToolSessionSummary, Incident, SessionSummary, SessionDetail, ForensicEvent, BehavioralAnalysis, FeatureFlag, PolicyRule, AutoContainedIp, AuditLog, IpPolicyData } from '../api/types';

// All dashboard state and handlers. Pages receive this as `Ctx`.
export function useApp() {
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
  const [activeTab, setActiveTab] = useState<Tab>('Overview');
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

  const api = useCallback(
    (path: string, opts: RequestInit = {}) => request(path, opts, tokenRef.current, () => { setToken(''); setAuthed(false); }),
    [],
  );

  // Central Polling Engine
  const refresh = useCallback(async () => {
    setIsRefreshing(true);
    try {
      const [s, m, sess, fl, pol, inc] = await Promise.all([
        api('/api/status'),
        api('/api/metrics'),
        api('/api/sessions?limit=2000'),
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

  return { token, setToken, authed, setAuthed, sessionChecked, setSessionChecked, tokenRef, mfaSetupRequired, setMfaSetupRequired, usernameInput, setUsernameInput, passwordInput, setPasswordInput, totpInput, setTotpInput, qrCodeData, setQrCodeData, setupSuccessMsg, setSetupSuccessMsg, authError, setAuthError, authLoading, setAuthLoading, themeMode, setThemeMode, toggleTheme, status, setStatus, metrics, setMetrics, sessions, setSessions, incidents, setIncidents, flags, setFlags, ipPolicy, setIpPolicy, sidebarOpen, setSidebarOpen, activeTab, setActiveTab, searchTerm, setSearchTerm, tierFilter, setTierFilter, isRefreshing, setIsRefreshing, pollingInterval, setPollingInterval, expandedIncidents, setExpandedIncidents, testOut, setTestOut, siemHookUrl, setSiemHookUrl, siemHookAuth, setSiemHookAuth, siemHookType, setSiemHookType, siemHookActive, setSiemHookActive, siemHookOpen, setSiemHookOpen, siemHasAuth, setSiemHasAuth, siemTestStatus, setSiemTestStatus, showPayloadPreview, setShowPayloadPreview, copiedKey, setCopiedKey, quickIp, setQuickIp, quickReason, setQuickReason, quickIpErr, setQuickIpErr, quickIpSuccess, setQuickIpSuccess, policyIp, setPolicyIp, policyAction, setPolicyAction, policyReason, setPolicyReason, policyTtl, setPolicyTtl, policyErr, setPolicyErr, policySuccess, setPolicySuccess, showAuditTrail, setShowAuditTrail, drawer, setDrawer, api, refresh, copyToClipboard, openDrawer, siemFormat, applySiem, loadSiemSettings, saveSiem, handleSaveSiemHook, handleTestSiemHook, handleDisconnectSiemHook, cycleDrawer, toggleFlag, testFlag, handleQuickIpQuarantine, handleAddPolicyRule, handleBlockIncident, handleLogin, handleSetup, handleLogout, filteredSessions, s, m };
}

export type Ctx = ReturnType<typeof useApp>;
