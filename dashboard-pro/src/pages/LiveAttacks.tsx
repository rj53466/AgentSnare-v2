import { useState } from 'react';
import Headline from '../components/Headline';
import Card from '../components/Card';
import VirtualTable from '../components/VirtualTable';
import { TIER, fmtTimeOnly } from '../util';
import type { Ctx } from '../hooks/useApp';

const ACTIVE_S = 300;

export default function LiveAttacks(c: Ctx) {
  const { sessions, openDrawer, isRefreshing, refresh } = c;
  const [paused, setPaused] = useState(false);
  const [frozen, setFrozen] = useState<typeof sessions>([]);
  const [aiOnly, setAiOnly] = useState(false);
  const src = paused ? frozen : sessions;
  const now = Date.now() / 1000;
  const live = src.filter((s) => now - (s.last_ts || 0) <= ACTIVE_S && (!aiOnly || s.max_tier >= 2)).sort((a, b) => (b.last_ts || 0) - (a.last_ts || 0));
  const ai = live.filter((s) => s.max_tier >= 3).length;
  return (
    <>
      <Headline>
        {live.length === 0 ? 'Quiet right now: no visitor in the last 5 minutes.' : `${live.length} session${live.length === 1 ? '' : 's'} active in the last 5 minutes, ${ai} confirmed AI agent${ai === 1 ? '' : 's'}.`}
      </Headline>
      <Card
        title="Live attacks"
        sub={paused ? 'Paused: the list is frozen.' : 'Updates with the dashboard refresh interval.'}
        right={
          <div className="flex items-center gap-2 text-xs">
            <label className="flex items-center gap-1.5"><input type="checkbox" className="accent-checkbox" checked={aiOnly} onChange={(e) => setAiOnly(e.target.checked)} />AI only</label>
            <button onClick={() => { if (!paused) setFrozen(sessions); setPaused(!paused); }} aria-pressed={paused}
              className="cursor-pointer rounded-lg border border-[#D9E0E8] px-3 py-1.5 font-semibold dark:border-[#27405F]">{paused ? 'Resume' : 'Pause'}</button>
            <button onClick={refresh} disabled={isRefreshing} className="cursor-pointer rounded-lg bg-accent px-3 py-1.5 font-semibold text-white disabled:opacity-60">Refresh</button>
          </div>
        }
      >
        <VirtualTable
          label="Live attacks" rows={live} rowKey={(s) => s.sid} onRow={(s) => openDrawer(s.sid)}
          cols={[
            { header: 'Last seen', width: '1fr', cell: (s) => fmtTimeOnly(s.last_ts) },
            { header: 'Source IP', width: '1.3fr', cell: (s) => <span className="font-mono">{s.ip || '—'}</span> },
            { header: 'Verdict', width: '2fr', cell: (s) => { const [l, cls, d] = TIER[s.max_tier] || TIER[0]; return <span className={`rounded-full px-2 py-0.5 text-[10px] font-bold ${cls}`}>{l} {d}</span>; } },
            { header: 'Maze hops', width: '1fr', cell: (s) => s.maze_hops },
            { header: 'Decoy touched', width: '1.4fr', cell: (s) => (s.canary_hit ? 'Planted credential reused' : s.honey_hits ? 'Decoy hit' : '—') },
          ]}
        />
      </Card>
    </>
  );
}
