import { useEffect, useState } from 'react';
import Headline from '../components/Headline';
import Card from '../components/Card';
import { fmtTimeOnly } from '../util';
import type { Ctx } from '../hooks/useApp';

interface Sensor { name: string; port: number; up: boolean }
interface Ai { provider: string; model?: string; state: string; message: string; checked_ts?: number | null; latency_ms?: number | null; source?: string | null; data_goes_to?: string; free_tier?: boolean; tokens_today?: number; daily_token_cap?: number }
const AI_NAME: Record<string, string> = { none: 'Off (templates only)', openrouter: 'OpenRouter (free)', groq: 'Groq (free)', vertex: 'Google Gemini', ollama: 'Ollama (local)', openai: 'OpenAI', anthropic: 'Anthropic Claude', bedrock: 'AWS Bedrock' };
const AI_STATE: Record<string, [string, string]> = {
  working: ['● Working', 'text-ok'], failing: ['● Failing', 'text-crit'], untested: ['● Not tested yet', 'text-muted'],
  budget: ['● Daily cap reached', 'text-amber-600 dark:text-amber-400'], off: ['● Off', 'text-muted'],
};

export default function Sensors({ api, refresh, status }: Ctx) {
  const [list, setList] = useState<Sensor[]>([]);
  const [ai, setAi] = useState<Ai | null>(null);
  const [checked, setChecked] = useState<number | null>(null);
  const [err, setErr] = useState('');
  const load = () => api('/api/sensors').then((r) => { setList(r.sensors); setAi(r.ai || null); setChecked(r.checked_ts); setErr(''); }).catch((e) => setErr(e.message));
  useEffect(() => { load(); const t = setInterval(load, 15000); return () => clearInterval(t); }, [api]);
  const down = list.filter((s) => !s.up);
  return (
    <>
      <Headline>{list.length === 0 ? 'Checking the trap services…' : down.length === 0 ? `All ${list.length} trap services are running.` : `${down.length} of ${list.length} services are down: ${down.map((d) => d.name).join(', ')}. Visitors on those paths are not being caught.`}</Headline>
      {err && <p role="alert" className="mb-3 text-sm text-crit">{err}</p>}
      <Card title="Sensors" sub={`Local services on this host. Last checked ${fmtTimeOnly(checked)}. Remote sensors will report here once they send heartbeats.`}
        right={<button onClick={() => { load(); refresh(); }} className="cursor-pointer rounded-lg bg-accent px-3 py-1.5 text-xs font-semibold text-white">Check now</button>}>
        <ul className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {list.map((s) => (
            <li key={s.name} className="rounded-lg border border-[#D9E0E8] p-4 dark:border-[#1E3350]">
              <p className="text-sm font-semibold">{s.name}</p>
              <p className={`mt-1 text-xs font-bold ${s.up ? 'text-ok' : 'text-crit'}`}>{s.up ? '● Running' : '● Not reachable'}</p>
              <p className="mt-1 font-mono text-[11px] text-muted">port {s.port}</p>
            </li>))}
        </ul>
        {status?.engine_version && <p className="mt-4 text-xs text-muted">Engine version {status.engine_version}</p>}
      </Card>
      {ai && (() => {
        const [label, cls] = AI_STATE[ai.state] || AI_STATE.untested;
        return (
          <div className="mt-6"><Card title="AI analyst" sub="Which AI writes the incident summaries, and whether it is answering right now. Updates when you change the provider or model.">
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <div className="rounded-lg border border-[#D9E0E8] p-4 dark:border-[#1E3350]">
                <p className="text-sm font-semibold">{AI_NAME[ai.provider] ?? ai.provider}</p>
                <p className={`mt-1 text-xs font-bold ${cls}`}>{ai.provider === 'none' ? '● Off' : label}</p>
                {ai.model && <p className="mt-1 font-mono text-[11px] text-muted">{ai.model}</p>}
              </div>
              <div className="rounded-lg border border-[#D9E0E8] p-4 text-xs dark:border-[#1E3350] lg:col-span-2">
                <p className="font-semibold">{ai.message}</p>
                {ai.checked_ts ? <p className="mt-1 text-muted">Last {ai.source === 'test' ? 'test' : 'request'} at {fmtTimeOnly(ai.checked_ts)}{ai.latency_ms != null ? ` · ${ai.latency_ms} ms` : ''}</p> : null}
                {ai.data_goes_to && ai.provider !== 'none' && <p className="mt-1 text-muted">Data goes to {ai.data_goes_to}</p>}
              </div>
              <div className="rounded-lg border border-[#D9E0E8] p-4 text-xs dark:border-[#1E3350]">
                <p className="font-semibold">Tokens today</p>
                <p className="mt-1 font-mono">{(ai.tokens_today ?? 0).toLocaleString()} / {(ai.daily_token_cap ?? 0).toLocaleString()}</p>
                <p className="mt-1 text-muted">Resets 00:00 UTC</p>
              </div>
            </div>
          </Card></div>
        );
      })()}
    </>
  );
}
