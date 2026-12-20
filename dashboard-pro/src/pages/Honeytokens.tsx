import { useEffect, useState } from 'react';
import Headline from '../components/Headline';
import Card from '../components/Card';
import { fmtDT } from '../util';
import type { Ctx } from '../hooks/useApp';

interface Trap { name: string; hits: number; ips: string[]; last_ts: number }
interface Crumb { token: string; label: string; created: number; hits: number; last_hit: number | null }

export default function Honeytokens({ api, sessions }: Ctx) {
  const [traps, setTraps] = useState<Trap[]>([]);
  const [crumbs, setCrumbs] = useState<Crumb[]>([]);
  const [err, setErr] = useState('');
  useEffect(() => { api('/api/honeytokens').then((r) => { setTraps(r.traps); setCrumbs(r.breadcrumbs); }).catch((e) => setErr(e.message)); }, [api, sessions.length]);
  const day = Date.now() / 1000 - 86400;
  const today = traps.filter((t) => t.last_ts >= day).length;
  return (
    <>
      <Headline>{traps.length === 0 ? 'No decoy secret has been touched yet.' : `${traps.length} decoy trap${traps.length === 1 ? '' : 's'} triggered so far, ${today} in the last 24 hours. Anyone who used one was not a normal visitor.`}</Headline>
      {err && <p role="alert" className="mb-3 text-sm text-crit">{err}</p>}
      <div className="space-y-6">
        <Card title="Decoy traps" sub="Fake files, keys and links we planted. Real users never touch them.">
          {traps.length === 0 ? <p className="text-sm text-muted">Nothing yet.</p> : (
            <table className="w-full text-left text-xs">
              <caption className="sr-only">Decoy traps and how often each was triggered</caption>
              <thead><tr className="uppercase text-muted"><th scope="col" className="px-3 py-2">Trap</th><th scope="col" className="px-3 py-2">Times used</th><th scope="col" className="px-3 py-2">Attackers</th><th scope="col" className="px-3 py-2">Last used</th></tr></thead>
              <tbody>{traps.map((t) => (
                <tr key={t.name} className="border-t border-[#D9E0E8] dark:border-[#1E3350]">
                  <th scope="row" className="px-3 py-2 font-mono font-semibold">{t.name}</th>
                  <td className="px-3 py-2">{t.hits}</td>
                  <td className="px-3 py-2 font-mono">{t.ips.join(', ') || '—'}</td>
                  <td className="px-3 py-2">{fmtDT(t.last_ts)}</td>
                </tr>))}</tbody>
            </table>
          )}
        </Card>
        <Card title="Breadcrumbs" sub="Per-machine tokens planted on your own systems. A hit names the machine an attacker reached.">
          {crumbs.length === 0 ? <p className="text-sm text-muted">No breadcrumb kit generated yet. Create one on the Reports page.</p> : (
            <table className="w-full text-left text-xs">
              <caption className="sr-only">Breadcrumb tokens</caption>
              <thead><tr className="uppercase text-muted"><th scope="col" className="px-3 py-2">Machine</th><th scope="col" className="px-3 py-2">Created</th><th scope="col" className="px-3 py-2">Hits</th><th scope="col" className="px-3 py-2">Last hit</th></tr></thead>
              <tbody>{crumbs.map((b) => (
                <tr key={b.token} className="border-t border-[#D9E0E8] dark:border-[#1E3350]">
                  <th scope="row" className="px-3 py-2 font-semibold">{b.label}</th>
                  <td className="px-3 py-2">{fmtDT(b.created)}</td>
                  <td className={`px-3 py-2 font-bold ${b.hits ? 'text-crit' : ''}`}>{b.hits}</td>
                  <td className="px-3 py-2">{fmtDT(b.last_hit)}</td>
                </tr>))}</tbody>
            </table>
          )}
        </Card>
      </div>
    </>
  );
}
