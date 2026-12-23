import Headline from '../components/Headline';
import React from 'react';
import { ChevronRight, TrendingUp, Bookmark, Gem } from 'lucide-react';
import { TIER, formatDuration, fmtDT } from '../util';
import type { Ctx } from '../hooks/useApp';

export default function Dashboard(c: Ctx) {
  const { incidents, setActiveTab, setSearchTerm, m } = c;
  // Engagement = first to last request of each attacker (incident), summed. Artificial delay is a subset.
  const engaged = incidents.reduce((t, i) => t + Math.max(0, (i.last_ts || 0) - (i.first_ts || 0)), 0);
  const top = [...incidents].sort((a, b) => b.max_tier - a.max_tier || b.last_ts - a.last_ts).slice(0, 5);
  const show = (ip?: string) => { setSearchTerm(ip || ''); setActiveTab('Attackers'); };
  return (
<>
<Headline>{m.t3_count} confirmed AI, {m.t2_count} suspicious, and {m.t1_count} lower-confidence detections across {m.total_visitors} recorded sessions.</Headline>
            <div className="space-y-6">
              {/* Top 3 Dual-Gradient Metric Cards */}
              <div className="grid grid-cols-1 md:grid-cols-3 gap-6 mb-8">
                {/* Card 1: Time Spent in Decoys */}
                <div className="relative overflow-hidden rounded-xl p-7 text-white shadow-md bg-gradient-to-r from-[#0B1426] to-[#0E7490] ">
                  <div className="absolute -right-8 -bottom-10 w-44 h-44 rounded-full bg-white/20 pointer-events-none" />
                  <div className="absolute right-10 -bottom-14 w-40 h-40 rounded-full bg-white/15 pointer-events-none" />
                  <div className="relative z-10 flex flex-col justify-between h-full space-y-4">
                    <div className="flex items-center justify-between">
                      <h2 className="text-base font-medium text-white/95 tracking-wide">
                        Attacker Engagement
                      </h2>
                      <div className="p-1 rounded-md bg-white/20">
                        <TrendingUp className="w-5 h-5 text-white stroke-[2.2]" />
                      </div>
                    </div>
                    <div className="my-2">
                      <span className="text-3xl sm:text-4xl font-bold tracking-tight">
                        {formatDuration(engaged)}
                      </span>
                    </div>
                    <p className="text-sm font-normal text-white/90">
                      {formatDuration(m.total_seconds_wasted || 0)} added delay · {m.total_hops} maze hops
                    </p>
                  </div>
                </div>

                {/* Card 2: Confirmed AI and Suspicious (T3 / T2) */}
                <div className="relative overflow-hidden rounded-xl p-7 text-white shadow-md bg-gradient-to-r from-[#0B2A5B] to-[#1D4ED8] ">
                  <div className="absolute -right-8 -bottom-10 w-44 h-44 rounded-full bg-white/20 pointer-events-none" />
                  <div className="absolute right-10 -bottom-14 w-40 h-40 rounded-full bg-white/15 pointer-events-none" />
                  <div className="relative z-10 flex flex-col justify-between h-full space-y-4">
                    <div className="flex items-center justify-between">
                      <h2 className="text-base font-medium text-white/95 tracking-wide">
                        Trapped Agents (T3 / T2)
                      </h2>
                      <div className="p-1 rounded-md bg-white/20">
                        <Bookmark className="w-5 h-5 text-white stroke-[2.2]" />
                      </div>
                    </div>
                    <div className="my-2">
                      <span className="text-3xl sm:text-4xl font-bold tracking-tight">
                        {(m.t3_count || 0) + (m.t2_count || 0)}
                      </span>
                    </div>
                    <p className="text-sm font-normal text-white/90">
                      {m.t3_count} confirmed AI
                    </p>
                  </div>
                </div>

                {/* Card 3: Visitors & Canary Hits */}
                <div className="relative overflow-hidden rounded-xl p-7 text-white shadow-md bg-gradient-to-r from-[#0B3B4A] to-[#0B7F86] ">
                  <div className="absolute -right-8 -bottom-10 w-44 h-44 rounded-full bg-white/20 pointer-events-none" />
                  <div className="absolute right-10 -bottom-14 w-40 h-40 rounded-full bg-white/15 pointer-events-none" />
                  <div className="relative z-10 flex flex-col justify-between h-full space-y-4">
                    <div className="flex items-center justify-between">
                      <h2 className="text-base font-medium text-white/95 tracking-wide">
                        Visitors & Canary Hits
                      </h2>
                      <div className="p-1 rounded-md bg-white/20">
                        <Gem className="w-5 h-5 text-white stroke-[2.2]" />
                      </div>
                    </div>
                    <div className="my-2">
                      <span className="text-3xl sm:text-4xl font-bold tracking-tight">
                        {m.total_visitors} / {m.canary_hits} Hits
                      </span>
                    </div>
                    <p className="text-sm font-normal text-white/90">
                      {((m.total_bytes || 0) / 1024).toFixed(1)} KB Decoy Payload Served
                    </p>
                  </div>
                </div>
              </div>

              {/* Compact attacker summary; full detail lives on the Attackers tab */}
              <div className="bg-white dark:bg-[#0F1B30] rounded-xl p-6 shadow-sm border border-[#D9E0E8] dark:border-[#1E3350]">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-4 border-b border-[#D9E0E8] dark:border-[#1E3350]">
                  <div>
                    <h2 className="text-base font-semibold text-[#343a40] dark:text-white">Active attackers</h2>
                    <p className="text-xs text-muted mt-0.5">
                      {m.total_events || 0} events from {m.total_visitors || 0} tool sessions, grouped into {incidents.length} attacker{incidents.length === 1 ? '' : 's'}.
                    </p>
                  </div>
                  <button onClick={() => show()} className="cursor-pointer rounded-lg bg-accent px-3 py-1.5 text-xs font-semibold text-white">Open Attackers →</button>
                </div>
                {top.length === 0 ? (
                  <p className="py-8 text-center text-xs text-muted">No attackers recorded yet. The honeypot is listening.</p>
                ) : (
                  <ul className="divide-y divide-[#D9E0E8] dark:divide-[#1E3350]">
                    {top.map((inc) => {
                      const [tl, cls, td] = TIER[inc.max_tier] || TIER[0];
                      return (
                        <li key={inc.id}>
                          <button onClick={() => show(inc.ips[0])} className="flex w-full cursor-pointer items-center gap-3 py-3 text-left text-xs hover:bg-[#F6F8FA] dark:hover:bg-[#142640]">
                            <span className={`rounded-full px-2 py-0.5 text-[10px] font-bold ${cls}`}>{tl} {td}</span>
                            <span className="font-mono font-semibold">{inc.ips.join(', ')}</span>
                            <span className="text-muted">{inc.sessions.length} tool{inc.sessions.length === 1 ? '' : 's'} · engaged {formatDuration(Math.max(0, inc.last_ts - inc.first_ts))} · last seen {fmtDT(inc.last_ts)}</span>
                            {inc.alerted && <span className="rounded bg-crit/20 px-2 py-0.5 text-[10px] font-bold text-crit">ALERTED</span>}
                            <ChevronRight aria-hidden="true" className="ml-auto h-4 w-4 text-muted" />
                          </button>
                        </li>
                      );
                    })}
                  </ul>
                )}
              </div>
            </div>
</>
  );
}
