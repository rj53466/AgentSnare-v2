import Headline from '../components/Headline';
import { useCallback, useEffect, useState } from 'react';

type Api = (path: string, options?: RequestInit) => Promise<any>;
type Cfg = { provider: string; model: string; base_url: string; has_key: boolean; daily_token_cap: number; wizard_done: boolean; data_goes_to: string; free_tier?: boolean; tokens_used_today: number; providers: string[] };
type Incident = { id: string; max_tier: number; last_ts: number };

const input = 'w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-900';
const button = 'rounded-lg border border-slate-300 px-3 py-2 text-sm font-medium hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:hover:bg-slate-800';
const LABEL: Record<string, string> = { none: 'No AI (templates only)', openai: 'OpenAI (API key)', anthropic: 'Anthropic Claude (Console API key)', ollama: 'Local model (Ollama)', bedrock: 'AWS Bedrock (API key)', vertex: 'Google Gemini (AI Studio key, free tier available)', openrouter: 'OpenRouter free models (API key)', groq: 'Groq free tier (API key)' };
const GROUPS: [string, string[]][] = [['No AI', ['none']], ['Free', ['openrouter', 'groq', 'vertex']], ['Local', ['ollama']], ['Paid', ['anthropic', 'openai', 'bedrock']]];
const FREE_HELP: Record<string, string> = {
  openrouter: 'Free key at openrouter.ai/keys, no card. Model "openrouter/free" picks a working free model automatically. About 20 requests a minute and a small daily cap.',
  groq: 'Free key at console.groq.com/keys, no card. Default model openai/gpt-oss-20b. Free-tier minute and daily caps apply.',
  vertex: 'Free key at aistudio.google.com/apikey. Free-tier prompts may be used by Google to improve its models.',
};
const FIXED_URL = new Set(['openrouter', 'groq']);

export default function Analyst({ api, incidents }: { api: Api; incidents: Incident[] }) {
  const [cfg, setCfg] = useState<Cfg | null>(null);
  const [form, setForm] = useState({ provider: 'none', model: '', base_url: '', api_key: '', daily_token_cap: 50000 });
  const [sel, setSel] = useState('');
  const [out, setOut] = useState<any>(null);
  const [abuse, setAbuse] = useState('');
  const [question, setQuestion] = useState('');
  const [answer, setAnswer] = useState<any>(null);
  const [patterns, setPatterns] = useState<any>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [freeModels, setFreeModels] = useState<string[]>([]);
  const [probe, setProbe] = useState<{ ok: boolean; message: string; model: string; latency_ms: number | null; tokens: number; data_goes_to: string; warnings: string[] } | null>(null);
  useEffect(() => { if (form.provider === 'openrouter' && !freeModels.length) api('/api/analyst/free-models').then((r) => setFreeModels(r.models || [])).catch(() => setFreeModels(['openrouter/free'])); }, [form.provider, freeModels.length, api]);

  const load = useCallback(async () => {
    try {
      const c: Cfg = await api('/api/analyst/config');
      setCfg(c); setForm((f) => ({ ...f, provider: c.provider, model: c.model, base_url: c.base_url, daily_token_cap: c.daily_token_cap }));
      setPatterns(await api('/api/analyst/patterns?days=7'));
    } catch (e) { setError(e instanceof Error ? e.message : 'Could not load the analyst.'); }
  }, [api]);
  useEffect(() => { void load(); }, [load]);

  const run = async (fn: () => Promise<void>) => { setBusy(true); setError(''); try { await fn(); } catch (e) { setError(e instanceof Error ? e.message : 'Request failed.'); } setBusy(false); };
  const post = (p: string, b?: unknown) => api(p, { method: 'POST', body: b === undefined ? undefined : JSON.stringify(b) });
  const aiOn = cfg && cfg.provider !== 'none';

  return (
<>
<Headline>Get a plain-English summary of any incident. No AI provider is needed; you can skip setup.</Headline>    <section aria-labelledby="an-h" className="space-y-5">
      <div>
        <h2 id="an-h" className="text-lg font-semibold">{patterns ? patterns.summary : 'Loading…'}</h2>
        <p className="text-sm text-muted">The analyst only reads and explains. It cannot block, change settings or send alerts. Everything below works without an AI provider.</p>
      </div>
      {error && <p role="alert" className="rounded-lg bg-red-50 p-3 text-sm text-red-700 dark:bg-red-950 dark:text-red-200">{error}</p>}

      {cfg && !cfg.wizard_done && (
        <div className="rounded-xl border border-teal-500/50 p-4">
          <h3 className="font-semibold">Optional: connect an AI model</h3>
          <p className="mb-3 text-sm text-muted">Nicer wording and free-form questions. Free choices: OpenRouter or Groq (free key, no card), or a local Ollama model. Skip it and you still get summaries, techniques and filters from templates.</p>
          <button className={button} disabled={busy} onClick={() => run(async () => { await post('/api/analyst/skip'); await load(); })}>Skip — use templates only</button>
        </div>
      )}

      <div className="grid gap-4 lg:grid-cols-2">
        <div className="space-y-3 rounded-xl border border-slate-200 p-4 dark:border-slate-800">
          <h3 className="font-semibold">Incident summary</h3>
          <select className={input} value={sel} onChange={(e) => setSel(e.target.value)} aria-label="Incident">
            <option value="">Choose an incident…</option>
            {incidents.slice(0, 50).map((i) => <option key={i.id} value={i.id}>{i.id} · T{i.max_tier} · {new Date(i.last_ts * 1000).toLocaleString()}</option>)}
          </select>
          <div className="flex gap-2">
            <button className={button} disabled={!sel || busy} onClick={() => run(async () => setOut(await post('/api/analyst/summary', { incident_id: sel })))}>Summarise</button>
            <button className={button} disabled={!sel || busy} onClick={() => run(async () => setAbuse((await post('/api/analyst/abuse-report', { incident_id: sel })).text))}>Draft abuse report</button>
          </div>
          {out && (
            <div className="space-y-2 text-sm">
              <p>{out.summary}</p>
              <p className="text-xs text-muted">Source: {out.source}{out.notice ? ` · ${out.notice}` : ''}</p>
              {out.key_points?.length > 0 && <ul className="list-disc pl-5">{out.key_points.map((k: string, i: number) => <li key={i}>{k}</li>)}</ul>}
              <h4 className="font-semibold">Suggested next steps (you decide)</h4>
              <ul className="list-disc pl-5">{out.actions.map((a: string, i: number) => <li key={i}>{a}</li>)}</ul>
              {out.mitre?.length > 0 && <p className="text-xs text-muted">ATT&amp;CK: {out.mitre.map((m: any) => `${m.technique} ${m.name}`).join(', ')}</p>}
            </div>
          )}
          {abuse && <pre className="max-h-64 overflow-auto whitespace-pre-wrap rounded-lg bg-slate-100 p-3 text-xs dark:bg-slate-900">{abuse}</pre>}
        </div>

        <div className="space-y-3 rounded-xl border border-slate-200 p-4 dark:border-slate-800">
          <h3 className="font-semibold">Ask in plain English</h3>
          <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); void run(async () => setAnswer(await post('/api/analyst/ask', { question }))); }}>
            <input className={input} value={question} onChange={(e) => setQuestion(e.target.value)} maxLength={300} placeholder="e.g. AI agents in the last 2 days with path containing .env" aria-label="Question" />
            <button type="submit" className={button} disabled={!question || busy}>Ask</button>
          </form>
          {answer && (
            <div className="text-sm">
              <p>{answer.answer} <span className="text-xs text-muted">(filter by {answer.source}: {JSON.stringify(answer.filter)})</span></p>
              <ul className="mt-1 max-h-48 overflow-auto text-xs text-muted">{answer.rows.map((r: any) => <li key={r.sid}>{r.ip} · T{r.max_tier} · {new Date(r.last_ts * 1000).toLocaleString()}</li>)}</ul>
            </div>
          )}
        </div>
      </div>

      {cfg && (
        <form className="space-y-3 rounded-xl border border-slate-200 p-4 dark:border-slate-800" onSubmit={(e) => { e.preventDefault(); void run(async () => { await api('/api/analyst/config', { method: 'PUT', body: JSON.stringify(form) }); setForm({ ...form, api_key: '' }); setProbe(null); if (form.provider !== 'none') setProbe(await post('/api/analyst/test')); await load(); }); }}>
          <h3 className="font-semibold">AI provider</h3>
          <p className="text-xs text-muted">Data is sent to: <b>{cfg.data_goes_to}</b> · tokens today {cfg.tokens_used_today} of {cfg.daily_token_cap}. Claude Pro/Max logins are not supported; use a Console API key.</p>
          <div className="grid gap-3 sm:grid-cols-2">
            <label className="block text-sm">Provider<select className={input} value={form.provider} onChange={(e) => setForm({ ...form, provider: e.target.value, model: e.target.value === cfg.provider ? cfg.model : '', base_url: e.target.value === cfg.provider ? cfg.base_url : '', api_key: '' })}>{GROUPS.map(([g, ps]) => <optgroup key={g} label={g}>{ps.filter((p) => cfg.providers.includes(p)).map((p) => <option key={p} value={p}>{LABEL[p] ?? p}</option>)}</optgroup>)}</select></label>
            <label className="block text-sm">Model (optional)<input className={input} list={form.provider === 'openrouter' ? 'free-models' : undefined} placeholder={form.provider === 'openrouter' ? 'openrouter/free' : form.provider === 'groq' ? 'openai/gpt-oss-20b' : ''} value={form.model} onChange={(e) => setForm({ ...form, model: e.target.value })} /></label>
            <datalist id="free-models">{freeModels.map((m) => <option key={m} value={m} />)}</datalist>
            {FREE_HELP[form.provider] && <p className="text-xs text-muted sm:col-span-2">{FREE_HELP[form.provider]} Incident facts (sanitised, no secrets) are sent to this service; free tiers may log or train on them, so use a paid or local model for sensitive data.</p>}
            {aiOn || form.provider !== 'none' ? <>
              <label className="block text-sm">API key {cfg.has_key && form.provider === cfg.provider ? '(stored, leave blank to keep)' : form.provider === 'ollama' ? '(not needed)' : '(required)'}<input className={input} type="password" autoComplete="new-password" name="provider-api-key" placeholder={form.provider === 'groq' ? 'gsk_…' : form.provider === 'openrouter' ? 'sk-or-…' : ''} value={form.api_key} onChange={(e) => setForm({ ...form, api_key: e.target.value })} /></label>
              {!FIXED_URL.has(form.provider) && <label className="block text-sm">Base URL {form.provider === 'bedrock' ? '(required, e.g. https://bedrock-runtime.us-east-1.amazonaws.com)' : form.provider === 'ollama' ? '(defaults to local Ollama)' : '(optional)'}<input className={input} value={form.base_url} onChange={(e) => setForm({ ...form, base_url: e.target.value })} /></label>}
            </> : null}
            <label className="block text-sm">Daily token cap<input className={input} type="number" min={1000} value={form.daily_token_cap} onChange={(e) => setForm({ ...form, daily_token_cap: Number(e.target.value) })} /></label>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button type="submit" className={button} disabled={busy}>Save</button>
            <button type="button" className={button} disabled={busy || cfg.provider === 'none'} title={cfg.provider === 'none' ? 'Save a provider first' : 'Sends one tiny request with no incident data'}
              onClick={() => run(async () => { setProbe(null); setProbe(await post('/api/analyst/test')); await load(); })}>Test connection</button>
            <span className="text-xs text-muted">Save tests the connection automatically; the result also shows on the Sensors page.</span>
          </div>
          {probe && (
            <div role="status" className={`rounded-lg p-3 text-sm ${probe.ok ? 'bg-emerald-50 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-200' : 'bg-red-50 text-red-700 dark:bg-red-950 dark:text-red-200'}`}>
              <p className="font-semibold">{probe.ok ? '✓ ' : '✗ '}{probe.message}</p>
              <p className="text-xs opacity-80">Model {probe.model || '—'} · {probe.data_goes_to}{probe.latency_ms != null ? ` · ${probe.latency_ms} ms` : ''}{probe.tokens ? ` · ${probe.tokens} tokens` : ''}</p>
              {probe.warnings.map((w) => <p key={w} className="mt-1 text-xs font-semibold text-amber-700 dark:text-amber-300">⚠ {w}</p>)}
            </div>
          )}
        </form>
      )}
    </section>
</>
  );
}
