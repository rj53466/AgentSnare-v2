import Headline from '../components/Headline';
import { useCallback, useEffect, useState } from 'react';
import type { FormEvent } from 'react';

type Api = (path: string, options?: RequestInit) => Promise<any>;
type Rule = { id: string; name: string; enabled: boolean; when: Record<string, any>; then: { outputs: 'all' | string[]; severity_override?: number; tag?: string }; throttle: { per: string; window_s: number } | null };
type OutputLite = { id: string; name: string };
type Preview = { matched: number; examples: { sid: string; ip: string; event_type: string; tier: number }[]; window_hours: number };

const input = 'w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-900';
const button = 'rounded-lg border border-slate-300 px-3 py-2 text-sm font-medium hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:hover:bg-slate-800';

// The form edits a flat draft; build() turns it into the API rule shape.
type Draft = { id?: string; name: string; tier: string; severity: string; confidence: string; types: string; cidr: string; to: string; override: string; tag: string; per: string; window: string };
const blank: Draft = { name: '', tier: '3', severity: '', confidence: '', types: '', cidr: '', to: 'all', override: '', tag: '', per: '', window: '3600' };
const list = (s: string) => s.split(',').map((x) => x.trim()).filter(Boolean);

function build(d: Draft): Rule {
  const when: Record<string, any> = {};
  if (d.tier) when.tier_gte = Number(d.tier);
  if (d.severity) when.severity_gte = Number(d.severity);
  if (d.confidence) when.confidence_gte = Number(d.confidence);
  if (d.types) when.event_type = list(d.types);
  if (d.cidr) when.src_cidr = list(d.cidr);
  return { id: d.id ?? '', name: d.name, enabled: true, when,
    then: { outputs: d.to === 'all' ? 'all' : [d.to], ...(d.override ? { severity_override: Number(d.override) } : {}), ...(d.tag ? { tag: d.tag } : {}) },
    throttle: d.per ? { per: d.per, window_s: Number(d.window) } : null };
}
function toDraft(r: Rule): Draft {
  return { id: r.id, name: r.name, tier: r.when.tier_gte ?? '', severity: r.when.severity_gte ?? '', confidence: r.when.confidence_gte ?? '',
    types: (r.when.event_type ?? []).join(', '), cidr: (r.when.src_cidr ?? []).join(', '),
    to: r.then.outputs === 'all' ? 'all' : r.then.outputs[0] ?? 'all', override: String(r.then.severity_override ?? ''), tag: r.then.tag ?? '',
    per: r.throttle?.per ?? '', window: String(r.throttle?.window_s ?? 3600) };
}
const describe = (r: Rule) => {
  const w = Object.entries(r.when).map(([k, v]) => `${k.replace('_gte', ' ≥')} ${Array.isArray(v) ? v.join('/') : v}`).join(' and ') || 'every event';
  return `When ${w} → ${r.then.outputs === 'all' ? 'all destinations' : `${r.then.outputs.length} destination(s)`}${r.throttle ? `, at most once per ${r.throttle.per} every ${r.throttle.window_s}s` : ''}`;
};

export default function AlertRules({ api }: { api: Api }) {
  const [rules, setRules] = useState<Rule[]>([]);
  const [outs, setOuts] = useState<OutputLite[]>([]);
  const [draft, setDraft] = useState<Draft | null>(null);
  const [preview, setPreview] = useState<Preview | null>(null);
  const [error, setError] = useState('');

  const load = useCallback(async () => {
    try {
      setRules((await api('/api/settings/rules')).rules);
      setOuts((await api('/api/settings/outputs')).outputs.map((o: OutputLite) => ({ id: o.id, name: o.name })));
      setError('');
    } catch (e) { setError(e instanceof Error ? e.message : 'Could not load rules.'); }
  }, [api]);
  useEffect(() => { void load(); }, [load]);

  const run = async (fn: () => Promise<void>) => { try { setError(''); await fn(); } catch (e) { setError(e instanceof Error ? e.message : 'Request failed.'); } };
  const post = (path: string, body: unknown) => api(path, { method: 'POST', body: JSON.stringify(body) });
  const save = (ev: FormEvent) => { ev.preventDefault(); if (draft) void run(async () => { await post('/api/settings/rules', build(draft)); setDraft(null); setPreview(null); await load(); }); };
  const del = (r: Rule) => run(async () => { await api(`/api/settings/rules/${r.id}`, { method: 'DELETE' }); await load(); });
  const doPreview = () => draft && run(async () => setPreview(await post('/api/settings/rules/preview', build(draft))));
  const set = (k: keyof Draft) => (e: { target: { value: string } }) => draft && setDraft({ ...draft, [k]: e.target.value });

  return (
<>
<Headline>Decide which events become alerts and preview how noisy a rule would be before saving.</Headline>    <section aria-labelledby="rules-h" className="space-y-4">
      <div>
        <h2 id="rules-h" className="text-lg font-semibold">{rules.length ? `${rules.length} alert rule(s).` : 'No custom rules: every alert goes to every active destination.'}</h2>
        <p className="text-sm text-muted">A rule decides which events are sent where. Use Test to see how many of the last 24 hours' sessions it would have caught.</p>
      </div>
      {error && <p role="alert" className="rounded-lg bg-red-50 p-3 text-sm text-red-700 dark:bg-red-950 dark:text-red-200">{error}</p>}

      {rules.map((r) => (
        <div key={r.id} className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-200 p-4 dark:border-slate-800">
          <div><div className="font-semibold">{r.name}</div><div className="text-xs text-muted">{describe(r)}</div></div>
          <div className="flex gap-2">
            {r.id !== 'default-ai' && <button className={button} onClick={() => { setDraft(toDraft(r)); setPreview(null); }}>Edit</button>}
            {r.id !== 'default-ai' && <button className={button} onClick={() => del(r)}>Delete</button>}
          </div>
        </div>
      ))}

      {!draft && <button className={button} onClick={() => { setDraft(blank); setPreview(null); }}>+ New rule</button>}

      {draft && (
        <form onSubmit={save} className="space-y-3 rounded-xl border border-slate-300 p-4 dark:border-slate-700">
          <label className="block text-sm">Name<input className={input} value={draft.name} onChange={set('name')} required maxLength={120} /></label>
          <div className="grid gap-3 sm:grid-cols-3">
            <label className="block text-sm">Minimum tier (0-3)<input className={input} type="number" min={0} max={3} value={draft.tier} onChange={set('tier')} /></label>
            <label className="block text-sm">Minimum severity (0-10)<input className={input} type="number" min={0} max={10} value={draft.severity} onChange={set('severity')} /></label>
            <label className="block text-sm">Minimum attribution confidence (0-1)<input className={input} type="number" step="0.05" min={0} max={1} value={draft.confidence} onChange={set('confidence')} /></label>
          </div>
          <label className="block text-sm">Event types (comma list, blank = all)<input className={input} value={draft.types} placeholder="AI_AGENT_DETECTED, INCIDENT_UPDATE" onChange={set('types')} /></label>
          <label className="block text-sm">Source networks (comma list of CIDR, blank = anywhere)<input className={input} value={draft.cidr} placeholder="203.0.113.0/24" onChange={set('cidr')} /></label>
          <div className="grid gap-3 sm:grid-cols-2">
            <label className="block text-sm">Send to
              <select className={input} value={draft.to} onChange={set('to')}><option value="all">All active destinations</option>{outs.map((o) => <option key={o.id} value={o.id}>{o.name}</option>)}</select>
            </label>
            <label className="block text-sm">Override severity (optional)<input className={input} type="number" min={0} max={10} value={draft.override} onChange={set('override')} /></label>
            <label className="block text-sm">Tag (optional)<input className={input} value={draft.tag} maxLength={60} onChange={set('tag')} /></label>
            <label className="block text-sm">Throttle
              <select className={input} value={draft.per} onChange={set('per')}><option value="">None</option><option value="incident">Once per incident</option><option value="ip">Once per source IP</option><option value="rule">Once for this rule</option></select>
            </label>
          </div>
          {draft.per && <label className="block text-sm">Throttle window (seconds)<input className={input} type="number" min={1} value={draft.window} onChange={set('window')} /></label>}
          <div className="flex flex-wrap gap-2">
            <button type="submit" className={button}>Save rule</button>
            <button type="button" className={button} onClick={doPreview}>Test against last 24 h</button>
            <button type="button" className={button} onClick={() => { setDraft(null); setPreview(null); }}>Cancel</button>
          </div>
          {preview && (
            <div role="status" className="text-sm">
              Would have fired on <b>{preview.matched}</b> session(s) in the last {preview.window_hours} h.
              {preview.examples.length > 0 && <ul className="mt-1 list-disc pl-5 text-xs text-muted">{preview.examples.map((x) => <li key={x.sid}>{x.ip} · T{x.tier} · {x.event_type}</li>)}</ul>}
            </div>
          )}
        </form>
      )}
    </section>
</>
  );
}
