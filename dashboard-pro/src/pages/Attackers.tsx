import { useMemo, useState } from 'react';
import Headline from '../components/Headline';
import Card from '../components/Card';
import VirtualTable from '../components/VirtualTable';
import { TIER, fmtDT } from '../util';
import type { Ctx } from '../hooks/useApp';

export default function Attackers(c: Ctx) {
  const { sessions, incidents, api, refresh, ipPolicy } = c;
  const [msg, setMsg] = useState('');
  const rows = useMemo(() => {
    const by = new Map<string, { ip: string; tier: number; sessions: number; hops: number; first: number; last: number; canary: boolean; incident?: string }>();
    for (const s of sessions) {
      if (!s.ip) continue;
      const r = by.get(s.ip) || { ip: s.ip, tier: 0, sessions: 0, hops: 0, first: s.first_ts || 0, last: 0, canary: false };
      r.tier = Math.max(r.tier, s.max_tier); r.sessions++; r.hops += s.maze_hops || 0;
      r.first = Math.min(r.first || Infinity, s.first_ts || Infinity); r.last = Math.max(r.last, s.last_ts || 0); r.canary ||= !!s.canary_hit;
      by.set(s.ip, r);
    }
    for (const i of incidents) for (const ip of i.ips) { const r = by.get(ip); if (r) r.incident = i.id; }
    return [...by.values()].sort((a, b) => b.tier - a.tier || b.last - a.last);
  }, [sessions, incidents]);
  const blocked = new Set((ipPolicy?.rules || []).filter((r: any) => r.action === 'block').map((r: any) => r.ip));
  const act = async (ip: string, action: 'block' | 'whitelist') => {
    try { await api('/api/ip-policy', { method: 'POST', body: JSON.stringify({ ip, action, reason: `${action} from Attackers page` }) }); setMsg(`${ip}: ${action === 'block' ? 'blocked' : 'trusted'}.`); refresh(); }
    catch (e: any) { setMsg(`${ip}: ${e.message}`); }
  };
  const ai = rows.filter((r) => r.tier >= 3).length;
  return (
    <>
      <Headline>{rows.length} distinct attacker{rows.length === 1 ? '' : 's'} seen; {ai} confirmed AI agent{ai === 1 ? '' : 's'}. Block or trust an address from here.</Headline>
      <Card title="Attackers" sub="One row per source address, strongest verdict first.">
        {msg && <p role="status" className="mb-3 text-xs font-semibold text-accent-text">{msg}</p>}
        <VirtualTable
          label="Attackers" rows={rows} rowKey={(r) => r.ip}
          cols={[
            { header: 'Source IP', width: '1.3fr', cell: (r) => <span className="font-mono font-semibold">{r.ip}</span> },
            { header: 'Verdict', width: '2fr', cell: (r) => { const [l, cls, d] = TIER[r.tier] || TIER[0]; return <span className={`rounded-full px-2 py-0.5 text-[10px] font-bold ${cls}`}>{l} {d}</span>; } },
            { header: 'Sessions', width: '0.8fr', cell: (r) => r.sessions },
            { header: 'First seen', width: '1.3fr', cell: (r) => fmtDT(r.first) },
            { header: 'Last seen', width: '1.3fr', cell: (r) => fmtDT(r.last) },
            { header: 'Incident', width: '1fr', cell: (r) => (r.incident ? <span className="font-mono">{r.incident.slice(0, 8)}</span> : '—') },
            { header: 'Action', width: '1.4fr', cell: (r) => (
              <span className="flex gap-1">
                <button disabled={blocked.has(r.ip)} onClick={(e) => { e.stopPropagation(); act(r.ip, 'block'); }} className="cursor-pointer rounded bg-crit/15 px-2 py-1 font-semibold text-crit disabled:opacity-50">{blocked.has(r.ip) ? 'Blocked' : 'Block'}</button>
                <button onClick={(e) => { e.stopPropagation(); act(r.ip, 'whitelist'); }} className="cursor-pointer rounded bg-ok/15 px-2 py-1 font-semibold text-ok">Trust</button>
              </span>) },
          ]}
        />
      </Card>
    </>
  );
}
