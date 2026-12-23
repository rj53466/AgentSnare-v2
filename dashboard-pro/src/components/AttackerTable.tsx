import { useMemo, useState } from 'react';
import { ChevronRight } from 'lucide-react';
import VirtualTable from './VirtualTable';
import { TIER, fmtDT, formatDuration } from '../util';
import type { SessionSummary } from '../api/types';
import type { Ctx } from '../hooks/useApp';

type IpRow = { kind: 'ip'; ip: string; tier: number; sessions: SessionSummary[]; hops: number; first: number; last: number; canary: boolean; incident?: string; alerted?: boolean };
type SRow = { kind: 's'; s: SessionSummary; tool: string };
type Row = IpRow | SRow;

const badge = (t: number) => { const [l, cls, d] = TIER[t] || TIER[0]; return <span className={`rounded-full px-2 py-0.5 text-[10px] font-bold ${cls}`}>{l} {d}</span>; };

// One row per source IP. Clicking it lists that attacker's sessions right underneath;
// clicking a session opens the forensic drawer on the same page.
export default function AttackerTable({ c, sessions, actions = true }: { c: Ctx; sessions: SessionSummary[]; actions?: boolean }) {
  const { incidents, openDrawer, api, refresh, ipPolicy } = c;
  const [open, setOpen] = useState<Record<string, boolean>>({});
  const [msg, setMsg] = useState('');
  const tool = useMemo(() => {
    const t: Record<string, string> = {};
    for (const i of incidents) for (const s of i.sessions) t[s.sid] = s.tool;
    return t;
  }, [incidents]);
  const ips = useMemo(() => {
    const by = new Map<string, IpRow>();
    for (const s of sessions) {
      const ip = s.ip || 'unknown';
      const r = by.get(ip) || { kind: 'ip' as const, ip, tier: 0, sessions: [], hops: 0, first: Infinity, last: 0, canary: false };
      r.tier = Math.max(r.tier, s.max_tier); r.sessions.push(s); r.hops += s.maze_hops || 0;
      r.first = Math.min(r.first, s.first_ts || Infinity); r.last = Math.max(r.last, s.last_ts || 0); r.canary ||= !!s.canary_hit;
      by.set(ip, r);
    }
    for (const i of incidents) for (const ip of i.ips) { const r = by.get(ip); if (r) { r.incident = i.id; r.alerted = i.alerted; } }
    for (const r of by.values()) r.sessions.sort((a, b) => b.max_tier - a.max_tier || (a.first_ts || 0) - (b.first_ts || 0));
    return [...by.values()].sort((a, b) => b.tier - a.tier || b.last - a.last);
  }, [sessions, incidents]);
  const rows: Row[] = useMemo(
    () => ips.flatMap((r) => (open[r.ip] ? [r, ...r.sessions.map((s) => ({ kind: 's' as const, s, tool: tool[s.sid] || (s.ua || 'unknown').split(/[ /]/)[0] }))] : [r])),
    [ips, open, tool],
  );
  const blocked = new Set((ipPolicy?.rules || []).filter((r) => r.action === 'block').map((r) => r.ip));
  const act = async (ip: string, action: 'block' | 'whitelist') => {
    try { await api('/api/ip-policy', { method: 'POST', body: JSON.stringify({ ip, action, reason: `${action} from Attackers page` }) }); setMsg(`${ip}: ${action === 'block' ? 'blocked' : 'trusted'}.`); refresh(); }
    catch (e: any) { setMsg(`${ip}: ${e.message}`); }
  };
  const isIp = (r: Row): r is IpRow => r.kind === 'ip';
  return (
    <>
      {msg && <p role="status" className="mb-3 text-xs font-semibold text-accent-text">{msg}</p>}
      <VirtualTable<Row>
        label="Attackers" rows={rows} rowKey={(r) => (isIp(r) ? `ip:${r.ip}` : r.s.sid)}
        onRow={(r) => (isIp(r) ? setOpen((o) => ({ ...o, [r.ip]: !o[r.ip] })) : openDrawer(r.s.sid))}
        cols={[
          { header: 'Source IP / session', width: '1.6fr', cell: (r) => isIp(r)
            ? <span className="flex items-center gap-1.5 font-mono font-semibold"><ChevronRight aria-hidden="true" className={`h-3.5 w-3.5 transition-transform ${open[r.ip] ? 'rotate-90' : ''}`} />{r.ip}</span>
            : <span className="pl-6 font-mono text-accent-text">{r.s.sid.slice(0, 10)}… <span className="font-sans font-semibold">{r.tool}</span></span> },
          { header: 'Verdict', width: '1.9fr', cell: (r) => badge(isIp(r) ? r.tier : r.s.max_tier) },
          { header: 'Tools / hops', width: '1fr', cell: (r) => (isIp(r) ? `${r.sessions.length} tool${r.sessions.length === 1 ? '' : 's'}` : `${r.s.maze_hops} hops`) },
          { header: 'Engaged', width: '1fr', cell: (r) => formatDuration(Math.max(0, isIp(r) ? r.last - r.first : (r.s.last_ts || 0) - (r.s.first_ts || 0))) },
          { header: 'First seen', width: '1.3fr', cell: (r) => fmtDT(isIp(r) ? r.first : r.s.first_ts) },
          { header: 'Last seen', width: '1.3fr', cell: (r) => fmtDT(isIp(r) ? r.last : r.s.last_ts) },
          { header: 'Incident', width: '1fr', cell: (r) => (isIp(r) ? (r.incident ? <span className={`font-mono ${r.alerted ? 'font-bold text-crit' : ''}`}>{r.incident.slice(0, 8)}</span> : '—') : (r.s.canary_hit ? 'Credential reused' : r.s.honey_hits ? 'Decoy hit' : '—')) },
          ...(actions ? [{ header: 'Action', width: '1.4fr', cell: (r: Row) => (isIp(r) ? (
            <span className="flex gap-1">
              <button disabled={blocked.has(r.ip)} onClick={(e) => { e.stopPropagation(); act(r.ip, 'block'); }} className="cursor-pointer rounded bg-crit/15 px-2 py-1 font-semibold text-crit disabled:opacity-50">{blocked.has(r.ip) ? 'Blocked' : 'Block'}</button>
              <button onClick={(e) => { e.stopPropagation(); act(r.ip, 'whitelist'); }} className="cursor-pointer rounded bg-ok/15 px-2 py-1 font-semibold text-ok">Trust</button>
            </span>) : <span className="text-accent-text">Open →</span>) }] : []),
        ]}
      />
    </>
  );
}
