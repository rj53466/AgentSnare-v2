import { Replay } from '../components/Replay';
import Headline from '../components/Headline';
import { useEffect, useRef, useState } from 'react';

type Api = (path: string, options?: RequestInit) => Promise<any>;
type Sess = { sid: string; ip: string; tool: string; max_tier: number; events: number };
type Incident = { id: string; max_tier: number; last_ts: number; ips: string[]; sessions: Sess[] };
type Step = { t: number; method: string; path: string; tier: number; note: string };

const button = 'rounded-lg border border-slate-300 px-3 py-2 text-sm font-medium hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:hover:bg-slate-800';
const link = 'rounded border border-slate-300 px-2 py-1 text-xs hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800';

type Crumb = { token: string; label: string; created: number; hits: number; last_hit: number | null };

function Breadcrumbs({ api }: { api: Api }) {
  const [list, setList] = useState<Crumb[]>([]);
  const [label, setLabel] = useState('');
  const [host, setHost] = useState('');
  const [error, setError] = useState('');
  const load = () => api('/api/breadcrumbs').then((r) => setList(r.breadcrumbs)).catch((e) => setError(e.message));
  useEffect(() => { void load(); }, []); // eslint-disable-line react-hooks/exhaustive-deps
  const make = async () => {
    setError('');
    try {
      const r = await fetch('/api/breadcrumbs/kit', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ label, sensor_host: host }), credentials: 'same-origin' });
      if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail || `Failed (${r.status})`);
      const a = document.createElement('a'); a.href = URL.createObjectURL(await r.blob()); a.download = `breadcrumb-${label}.zip`; a.click();
      setLabel(''); void load();
    } catch (e) { setError(e instanceof Error ? e.message : 'Failed'); }
  };
  return (
    <div className="space-y-2 rounded-xl border border-slate-200 p-4 dark:border-slate-800">
      <h3 className="font-semibold">Endpoint breadcrumbs</h3>
      <p className="text-xs text-muted">A kit plants a fake credential on a real machine. If it is ever used against the decoy, you are told which machine it came from.</p>
      <div className="flex flex-wrap gap-2">
        <input className="rounded border border-slate-300 bg-white px-2 py-1 text-sm dark:border-slate-700 dark:bg-slate-900" placeholder="machine name e.g. laptop-17" value={label} onChange={(e) => setLabel(e.target.value)} aria-label="Machine name" />
        <input className="rounded border border-slate-300 bg-white px-2 py-1 text-sm dark:border-slate-700 dark:bg-slate-900" placeholder="decoy host (optional)" value={host} onChange={(e) => setHost(e.target.value)} aria-label="Decoy host" />
        <button className={button} disabled={!label} onClick={make}>Download kit</button>
      </div>
      {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
      {list.length > 0 && <ul className="text-sm">{list.map((c) => <li key={c.token}>{c.label} · {c.hits ? <b className="text-red-600">triggered {c.hits}×</b> : 'not triggered'}</li>)}</ul>}
    </div>
  );
}

export default function Reports({ api, incidents }: { api: Api; incidents: Incident[] }) {
  const [days, setDays] = useState(7);
  const [open, setOpen] = useState('');
  const ai = incidents.filter((i) => i.max_tier >= 3).length;
  return (
<>
<Headline>Download evidence, an executive PDF or an abuse report for any incident.</Headline>    <section aria-labelledby="rep-h" className="space-y-5">
      <div>
        <h2 id="rep-h" className="text-lg font-semibold">{incidents.length ? `${incidents.length} incidents on record, ${ai} with a confirmed AI agent.` : 'No incidents yet.'}</h2>
        <p className="text-sm text-muted">Take evidence out: a manager's PDF, detection rules for your SIEM, indicator files, and a replay of what the attacker did.</p>
      </div>
      <div className="flex flex-wrap items-center gap-2 rounded-xl border border-slate-200 p-4 dark:border-slate-800">
        <span className="font-semibold">Executive report</span>
        <select value={days} onChange={(e) => setDays(Number(e.target.value))} aria-label="Period" className="rounded border border-slate-300 bg-white px-2 py-1 text-sm dark:border-slate-700 dark:bg-slate-900">{[1, 7, 30, 90].map((d) => <option key={d} value={d}>last {d} days</option>)}</select>
        <a className={button} href={`/api/report.pdf?days=${days}`}>Download PDF</a>
      </div>
      <Breadcrumbs api={api} />
      {incidents.slice(0, 30).map((i) => (
        <div key={i.id} className="rounded-xl border border-slate-200 p-4 dark:border-slate-800">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div><span className="font-semibold">{i.ips.join(', ') || i.id}</span> <span className="text-xs text-muted">T{i.max_tier} · {new Date(i.last_ts * 1000).toLocaleString()}</span></div>
            <div className="flex flex-wrap gap-2">
              <a className={link} href={`/api/incidents/${encodeURIComponent(i.id)}/export?format=sigma`}>Sigma rule</a>
              <a className={link} href={`/api/incidents/${encodeURIComponent(i.id)}/export?format=stix`}>STIX</a>
              <a className={link} href={`/api/incidents/${encodeURIComponent(i.id)}/export?format=csv`}>CSV</a>
              <a className={link} href={`/api/incidents/${encodeURIComponent(i.id)}/export?format=yara`}>YARA</a>
            </div>
          </div>
          <div className="mt-2 flex flex-wrap gap-2">
            {i.sessions.slice(0, 6).map((s) => (
              <button key={s.sid} className={link} onClick={() => setOpen(open === s.sid ? '' : s.sid)}>Replay {s.tool} ({s.events})</button>
            ))}
          </div>
          {i.sessions.some((s) => s.sid === open) && <Replay api={api} sid={open} onClose={() => setOpen('')} />}
        </div>
      ))}
    </section>
</>
  );
}
