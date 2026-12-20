import Headline from '../components/Headline';
import { useCallback, useEffect, useState } from 'react';

type Api = (path: string, options?: RequestInit) => Promise<any>;
type Item = { sid: string; ip: string; incident_id: string | null; last_ts: number; harness: string; model_family: string; confidence: number; top_signals: string[]; method: string };
type Data = { days: number; sessions: Item[]; harness: Record<string, number>; model_family: Record<string, number> };

const bars = (m: Record<string, number>) => {
  const total = Object.values(m).reduce((a, b) => a + b, 0) || 1;
  return Object.entries(m).sort((a, b) => b[1] - a[1]).map(([k, v]) => (
    <li key={k} className="flex items-center gap-2 text-sm">
      <span className="w-28 shrink-0">{k}</span>
      <span className="h-3 rounded bg-teal-500" style={{ width: `${Math.max(4, (v / total) * 100)}%` }} aria-hidden />
      <span className="text-xs text-muted">{v}</span>
    </li>
  ));
};

export default function Attribution({ api }: { api: Api }) {
  const [data, setData] = useState<Data | null>(null);
  const [days, setDays] = useState(7);
  const [error, setError] = useState('');
  const load = useCallback(async () => {
    try { setData(await api(`/api/attribution?days=${days}`)); setError(''); }
    catch (e) { setError(e instanceof Error ? e.message : 'Could not load attribution.'); }
  }, [api, days]);
  useEffect(() => { void load(); }, [load]);

  const known = data ? Object.entries(data.harness).filter(([k]) => k !== 'unknown').sort((a, b) => b[1] - a[1]) : [];
  const headline = !data ? 'Loading…' : !data.sessions.length ? `No confirmed AI agents in the last ${days} days.`
    : known.length ? `Most likely: ${known.slice(0, 3).map(([k, v]) => `${k} (${v})`).join(', ')}.` : `${data.sessions.length} AI agent session(s), none identifiable yet.`;
  return (
<>
<Headline>Which AI tool and model most likely drove each attack, with the reasons in plain words.</Headline>    <section aria-labelledby="attr-h" className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 id="attr-h" className="text-lg font-semibold">{headline}</h2>
          <p className="text-sm text-muted">An estimate, never a certainty. A User-Agent can be faked, so confidence is capped until the trained model is installed.</p>
        </div>
        <label className="text-sm">Window <select value={days} onChange={(e) => setDays(Number(e.target.value))} className="rounded border border-slate-300 bg-white px-2 py-1 dark:border-slate-700 dark:bg-slate-900">
          {[1, 7, 30, 90].map((d) => <option key={d} value={d}>{d} days</option>)}</select></label>
      </div>
      {error && <p role="alert" className="rounded-lg bg-red-50 p-3 text-sm text-red-700 dark:bg-red-950 dark:text-red-200">{error}</p>}
      {data && data.sessions.length > 0 && (
        <>
          <div className="grid gap-6 sm:grid-cols-2">
            <div><h3 className="mb-2 font-semibold">Agent software</h3><ul className="space-y-1">{bars(data.harness)}</ul></div>
            <div><h3 className="mb-2 font-semibold">Model family</h3><ul className="space-y-1">{bars(data.model_family)}</ul></div>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="text-xs uppercase text-muted"><tr><th className="py-2">Source</th><th>Software</th><th>Model</th><th>Confidence</th><th>Why</th></tr></thead>
              <tbody>{data.sessions.slice(0, 100).map((s) => (
                <tr key={s.sid} className="border-t border-slate-200 align-top dark:border-slate-800">
                  <td className="py-2">{s.ip}</td><td>{s.harness}</td><td>{s.model_family}</td>
                  <td>{Math.round(s.confidence * 100)}%</td>
                  <td className="text-xs text-muted">{s.top_signals.join(' · ') || 'No distinctive signal'}</td>
                </tr>))}</tbody>
            </table>
          </div>
        </>
      )}
    </section>
</>
  );
}
