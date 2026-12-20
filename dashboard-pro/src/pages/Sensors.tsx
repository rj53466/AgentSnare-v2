import { useEffect, useState } from 'react';
import Headline from '../components/Headline';
import Card from '../components/Card';
import { fmtTimeOnly } from '../util';
import type { Ctx } from '../hooks/useApp';

interface Sensor { name: string; port: number; up: boolean }

export default function Sensors({ api, refresh, status }: Ctx) {
  const [list, setList] = useState<Sensor[]>([]);
  const [checked, setChecked] = useState<number | null>(null);
  const [err, setErr] = useState('');
  const load = () => api('/api/sensors').then((r) => { setList(r.sensors); setChecked(r.checked_ts); setErr(''); }).catch((e) => setErr(e.message));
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
    </>
  );
}
