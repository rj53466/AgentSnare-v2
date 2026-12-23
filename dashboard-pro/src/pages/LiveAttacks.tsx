import { useState } from 'react';
import Headline from '../components/Headline';
import Card from '../components/Card';
import AttackerTable from '../components/AttackerTable';
import type { Ctx } from '../hooks/useApp';

const ACTIVE_S = 300;

export default function LiveAttacks(c: Ctx) {
  const { sessions, isRefreshing, refresh } = c;
  const [paused, setPaused] = useState(false);
  const [frozen, setFrozen] = useState<typeof sessions>([]);
  const [aiOnly, setAiOnly] = useState(false);
  const src = paused ? frozen : sessions;
  const now = Date.now() / 1000;
  // An attacker is live if any of its sessions moved in the last 5 minutes; show all its sessions.
  const liveIps = new Set(src.filter((s) => now - (s.last_ts || 0) <= ACTIVE_S && (!aiOnly || s.max_tier >= 2)).map((s) => s.ip || 'unknown'));
  const live = src.filter((s) => liveIps.has(s.ip || 'unknown'));
  const ai = new Set(live.filter((s) => s.max_tier >= 3).map((s) => s.ip || 'unknown')).size;
  return (
    <>
      <Headline>
        {live.length === 0 ? 'Quiet right now: no visitor in the last 5 minutes.' : `${liveIps.size} attacker${liveIps.size === 1 ? '' : 's'} active in the last 5 minutes (${live.length} session${live.length === 1 ? '' : 's'}), ${ai} confirmed AI. Select an attacker to see its sessions.`}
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
        <AttackerTable c={c} sessions={live} />
      </Card>
    </>
  );
}
