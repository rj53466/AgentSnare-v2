import { useEffect, useRef, useState } from 'react';
import type { Api } from '../api/client';

type Step = { t: number; method: string; path: string; tier: number; note: string };
const button = 'rounded-lg border border-slate-300 px-3 py-2 text-sm font-medium hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:hover:bg-slate-800';
const link = 'rounded border border-slate-300 px-2 py-1 text-xs hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800';

// Replay: steps are revealed on the recorded clock (x speed). Text is rendered by React, never as HTML.
export function Replay({ api, sid, onClose }: { api: Api; sid: string; onClose: () => void }) {
  const [steps, setSteps] = useState<Step[]>([]);
  const [shown, setShown] = useState(0);
  const [speed, setSpeed] = useState(4);
  const [error, setError] = useState('');
  const timer = useRef<number | undefined>(undefined);
  useEffect(() => { api(`/api/sessions/${sid}/replay`).then((r) => setSteps(r.steps)).catch((e) => setError(e.message)); return () => window.clearInterval(timer.current); }, [api, sid]);
  const play = () => {
    window.clearInterval(timer.current); setShown(0);
    const t0 = performance.now();
    timer.current = window.setInterval(() => {
      const t = ((performance.now() - t0) / 1000) * speed;
      const n = steps.filter((s) => s.t <= t).length;
      setShown(n);
      if (n >= steps.length) window.clearInterval(timer.current);
    }, 60);
  };
  return (
    <div className="mt-2 rounded-lg border border-slate-300 p-3 dark:border-slate-700">
      <div className="mb-2 flex flex-wrap items-center gap-2 text-sm">
        <button className={button} onClick={play} disabled={!steps.length}>Play</button>
        <label>Speed <select value={speed} onChange={(e) => setSpeed(Number(e.target.value))} className="rounded border border-slate-300 bg-white px-1 dark:border-slate-700 dark:bg-slate-900">{[1, 2, 4, 8, 16].map((x) => <option key={x} value={x}>{x}×</option>)}</select></label>
        <button className={button} onClick={() => { window.clearInterval(timer.current); setShown(steps.length); }}>Show all</button>
        <a className={link} href={`/api/sessions/${sid}/replay.html`}>Download evidence file</a>
        <button className={button} onClick={onClose}>Close</button>
      </div>
      {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
      <ol className="max-h-72 overflow-auto font-mono text-xs">
        {steps.slice(0, shown).map((s, i) => (
          <li key={i} className={s.tier >= 3 ? 'text-red-600' : s.tier >= 2 ? 'text-warn' : ''}>{s.t.toFixed(2).padStart(7)}s  {s.method} {s.path} {s.tier ? `T${s.tier}` : ''} {s.note}</li>
        ))}
      </ol>
    </div>
  );
}
