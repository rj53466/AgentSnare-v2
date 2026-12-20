import Headline from '../components/Headline';
import Card from '../components/Card';
import VirtualTable from '../components/VirtualTable';
import { TIER, formatDuration, fmtDT } from '../util';
import type { Ctx } from '../hooks/useApp';

export default function Sessions(c: Ctx) {
  const { tierFilter, setTierFilter, openDrawer, filteredSessions } = c;
  const ai = filteredSessions.filter((s) => s.max_tier >= 2).length;
  return (
    <>
      <Headline>{filteredSessions.length} recorded sessions, {ai} likely AI-driven. Select one to see exactly what the visitor did and replay it.</Headline>
      <Card
        title="Sessions"
        sub="Every recorded visit. Select a row for the forensic view and replay."
        right={
          <div className="flex items-center gap-1 text-xs" role="group" aria-label="Filter by tier">
            {(['all', '3', '2', '1', '0'] as const).map((k) => (
              <button key={k} onClick={() => setTierFilter(k)} aria-pressed={tierFilter === k}
                className={`cursor-pointer rounded-lg px-3 py-1.5 font-semibold ${tierFilter === k ? 'bg-accent text-white' : 'text-[#3B4757] hover:bg-[#EAF0F5] dark:text-gray-300 dark:hover:bg-[#162A46]'}`}>
                {k === 'all' ? 'All tiers' : `Tier ${k}`}
              </button>
            ))}
          </div>
        }
      >
        <VirtualTable
          label="Sessions" rows={filteredSessions} rowKey={(s) => s.sid} onRow={(s) => openDrawer(s.sid)}
          cols={[
            { header: 'Session', width: '1.2fr', cell: (s) => <span className="font-mono font-bold text-accent-text">{s.sid.slice(0, 12)}…</span> },
            { header: 'Source IP', width: '1.3fr', cell: (s) => <span className="font-mono">{s.ip || '—'}</span> },
            { header: 'Verdict', width: '2fr', cell: (s) => { const [l, cls, d] = TIER[s.max_tier] || TIER[0]; return <span className={`rounded-full px-2 py-0.5 text-[10px] font-bold ${cls}`}>{l} {d}</span>; } },
            { header: 'Maze hops', width: '1fr', cell: (s) => s.maze_hops },
            { header: 'Time trapped', width: '1fr', cell: (s) => formatDuration(s.seconds_wasted || 0) },
            { header: 'First seen', width: '1.3fr', cell: (s) => fmtDT(s.first_ts) },
          ]}
        />
      </Card>
    </>
  );
}
