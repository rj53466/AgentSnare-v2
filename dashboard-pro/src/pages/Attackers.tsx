import Headline from '../components/Headline';
import Card from '../components/Card';
import AttackerTable from '../components/AttackerTable';
import type { Ctx } from '../hooks/useApp';

export default function Attackers(c: Ctx) {
  const { filteredSessions, tierFilter, setTierFilter, searchTerm } = c;
  const ips = new Set(filteredSessions.map((s) => s.ip || 'unknown'));
  const ai = new Set(filteredSessions.filter((s) => s.max_tier >= 3).map((s) => s.ip || 'unknown')).size;
  return (
    <>
      <Headline>{ips.size} source address{ips.size === 1 ? '' : 'es'}, {ai} confirmed AI. Select an address to see its sessions, then a session for the full timeline and replay.</Headline>
      <Card
        title="Attackers"
        sub={searchTerm ? `Filtered by "${searchTerm}".` : 'One row per source address, strongest verdict first. Each tool the attacker used is one session.'}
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
        <AttackerTable c={c} sessions={filteredSessions} />
      </Card>
    </>
  );
}
