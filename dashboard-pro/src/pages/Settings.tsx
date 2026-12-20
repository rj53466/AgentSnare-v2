import Headline from '../components/Headline';
import Card from '../components/Card';
import { useEffect, useState } from 'react';
import type { Ctx } from '../hooks/useApp';

type Intel = { enabled: boolean; scope_version: string; consented_scope: string | null; shared_fields: string[]; withheld: string[]; history: { ts: number; enabled: boolean; note: string }[]; feed_token?: string | null };

function IntelSharing({ api, row }: { api: Ctx['api']; row: string }) {
  const [st, setSt] = useState<Intel | null>(null);
  const [token, setToken] = useState('');
  const [err, setErr] = useState('');
  useEffect(() => { api('/api/intel').then(setSt).catch((e) => setErr(String(e))); }, [api]);
  const toggle = async () => {
    if (!st) return;
    const on = !st.enabled;
    if (on && !window.confirm('Share anonymised AI-agent fingerprints (no IPs, user agents, paths or identifiers) with recipients you give the feed token to?')) return;
    try {
      const r: Intel = await api('/api/intel', { method: 'PUT', body: JSON.stringify({ enabled: on, note: on ? 'operator opt-in' : 'operator withdrawal' }) });
      setSt(r); setToken(r.feed_token || '');
    } catch (e) { setErr(String(e)); }
  };
  const preview = async () => {
    const b = await api('/api/intel/preview');
    const url = URL.createObjectURL(new Blob([JSON.stringify(b, null, 1)], { type: 'application/json' }));
    const a = document.createElement('a'); a.href = url; a.download = 'agentsnare-intel-preview.json'; a.click(); URL.revokeObjectURL(url);
  };
  const btn = 'cursor-pointer rounded-lg border border-[#D9E0E8] px-3 py-1.5 text-sm font-semibold dark:border-[#27405F]';
  return (
    <Card title="Threat-intel sharing (opt-in)">
      {err && <p className="text-sm text-crit">{err}</p>}
      <div className={row}><span className="text-sm font-medium">Sharing</span>
        <span className="flex items-center gap-3"><span className={`text-sm font-bold ${st?.enabled ? 'text-crit' : 'text-ok'}`}>{st ? (st.enabled ? 'On' : 'Off') : '…'}</span>
          <button onClick={toggle} disabled={!st} className={btn}>{st?.enabled ? 'Stop sharing' : 'Opt in'}</button></span></div>
      <div className={row}><span className="text-sm font-medium">What would be shared</span><button onClick={preview} className={btn}>Download preview</button></div>
      {token && <div className="rounded-lg border border-accent/40 p-3 text-sm">Recipient feed token, shown once. Recipients read <span className="font-mono">/taxii2/</span> on this dashboard with <span className="font-mono">Authorization: Bearer &lt;token&gt;</span>:<div className="mt-1 break-all font-mono text-xs">{token}</div></div>}
      {st && <div className="space-y-1 pt-2 text-xs text-muted">
        <p>Shared: {st.shared_fields.join(', ')}.</p>
        <p>Never shared: {st.withheld.join('; ')}.</p>
        <p>Scope {st.scope_version}. Stopping revokes the token at once. Nothing is pushed; recipients pull.</p>
      </div>}
    </Card>
  );
}

export default function Settings({ status, pollingInterval, setPollingInterval, themeMode, toggleTheme, setActiveTab, handleLogout, api }: Ctx) {
  const row = 'flex flex-wrap items-center justify-between gap-3 border-t border-[#D9E0E8] py-3 first:border-t-0 dark:border-[#1E3350]';
  return (
    <>
      <Headline>{status?.safe_mode === false ? 'Offensive responses are ON. Turn them off unless you are running an authorised test.' : 'Safe mode is on: the traps never send anything harmful to visitors.'}</Headline>
      <div className="space-y-6">
        <Card title="Display and refresh">
          <div className={row}><label htmlFor="poll" className="text-sm font-medium">Refresh data every</label>
            <select id="poll" value={pollingInterval} onChange={(e) => setPollingInterval(Number(e.target.value))} className="rounded-lg border border-[#D9E0E8] bg-transparent px-3 py-1.5 text-sm dark:border-[#27405F]">
              {[[10, '10 seconds'], [30, '30 seconds'], [60, '1 minute'], [300, '5 minutes'], [0, 'Never (manual)']].map(([v, l]) => <option key={v} value={v} className="text-black">{l}</option>)}
            </select></div>
          <div className={row}><span className="text-sm font-medium">Theme</span>
            <button onClick={toggleTheme} className="cursor-pointer rounded-lg border border-[#D9E0E8] px-3 py-1.5 text-sm font-semibold dark:border-[#27405F]">Switch to {themeMode === 'dark' ? 'light' : 'dark'}</button></div>
        </Card>
        <Card title="Security and data">
          <div className={row}><span className="text-sm font-medium">Signing secret</span><span className={`text-sm font-bold ${status?.secret_configured ? 'text-ok' : 'text-crit'}`}>{status?.secret_configured ? 'Configured' : 'Missing'}</span></div>
          <div className={row}><span className="text-sm font-medium">Offensive responses</span><span className={`text-sm font-bold ${status?.allow_offensive ? 'text-crit' : 'text-ok'}`}>{status?.allow_offensive ? 'On' : 'Off (safe mode)'}</span></div>
          <div className={row}><span className="text-sm font-medium">Local database</span><span className="font-mono text-xs">{status?.db_path}</span></div>
          <div className={row}><span className="text-sm font-medium">Event log size</span><span className="text-sm">{((status?.siem_log_bytes || 0) / 1024).toFixed(1)} KB (logging pauses past the 500 MB database cap; traps keep serving)</span></div>
          <div className={row}><span className="text-sm font-medium">Operator login (MFA)</span><button onClick={handleLogout} className="cursor-pointer rounded-lg border border-[#D9E0E8] px-3 py-1.5 text-sm font-semibold dark:border-[#27405F]">Sign out</button></div>
        </Card>
        <IntelSharing api={api} row={row} />
        <Card title="Configured elsewhere">
          <ul className="list-disc space-y-1 pl-5 text-sm">
            <li><button className="cursor-pointer text-accent-text underline" onClick={() => setActiveTab('Cognitive Traps')}>Feature flags</button>: which traps are active.</li>
            <li><button className="cursor-pointer text-accent-text underline" onClick={() => setActiveTab('AI Analyst')}>AI analyst provider</button>: choose a model or skip.</li>
            <li><button className="cursor-pointer text-accent-text underline" onClick={() => setActiveTab('Integrations')}>Integrations</button>: where alerts are sent.</li>
          </ul>
        </Card>
      </div>
    </>
  );
}
