import Headline from '../components/Headline';
import React from 'react';
import { ChevronDown, TrendingUp, Bookmark, Gem, User } from 'lucide-react';
import { TIER, formatDuration, fmtTimeOnly } from '../util';
import type { Incident } from '../api/types';
import type { Ctx } from '../hooks/useApp';

export default function Dashboard(c: Ctx) {
  const { incidents, tierFilter, setTierFilter, expandedIncidents, setExpandedIncidents, quickIp, setQuickIp, quickReason, setQuickReason, quickIpErr, quickIpSuccess, openDrawer, handleQuickIpQuarantine, handleBlockIncident, filteredSessions, m } = c;
  return (
<>
<Headline>{(m.t3_count + m.t2_count)} AI agents and {m.t1_count} scanners caught among {m.total_visitors} visitors. They lost {formatDuration(m.total_seconds_wasted)} inside decoys and reached nothing real.</Headline>            <div className="space-y-6">
              {/* Top 3 Dual-Gradient Metric Cards */}
              <div className="grid grid-cols-1 md:grid-cols-3 gap-6 mb-8">
                {/* Card 1: Attacker Time Wasted */}
                <div className="relative overflow-hidden rounded-xl p-7 text-white shadow-md bg-gradient-to-r from-[#0B1426] to-[#0E7490] ">
                  <div className="absolute -right-8 -bottom-10 w-44 h-44 rounded-full bg-white/20 pointer-events-none" />
                  <div className="absolute right-10 -bottom-14 w-40 h-40 rounded-full bg-white/15 pointer-events-none" />
                  <div className="relative z-10 flex flex-col justify-between h-full space-y-4">
                    <div className="flex items-center justify-between">
                      <h2 className="text-base font-medium text-white/95 tracking-wide">
                        Attacker Time Wasted
                      </h2>
                      <div className="p-1 rounded-md bg-white/20">
                        <TrendingUp className="w-5 h-5 text-white stroke-[2.2]" />
                      </div>
                    </div>
                    <div className="my-2">
                      <span className="text-3xl sm:text-4xl font-bold tracking-tight">
                        {formatDuration(m.total_seconds_wasted || 0)}
                      </span>
                    </div>
                    <p className="text-sm font-normal text-white/90">
                      Tarpit Delay Active ● {m.total_hops} Hops
                    </p>
                  </div>
                </div>

                {/* Card 2: Trapped Agents (T3 / T2) */}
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
                        {(m.t3_count || 0) + (m.t2_count || 0)} Agents
                      </span>
                    </div>
                    <p className="text-sm font-normal text-white/90">
                      {m.t3_count} Confirmed Autonomous AI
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

              {/* v2 INCIDENT AGGREGATION PANEL (MULTI-TOOL ATTACKER COLLAPSE) */}
              <div className="bg-white dark:bg-[#0F1B30] rounded-xl p-6 shadow-sm border border-[#D9E0E8] dark:border-[#1E3350] space-y-4">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-4 border-b border-[#D9E0E8] dark:border-[#1E3350]">
                  <div>
                    <h2 className="text-base font-semibold text-[#343a40] dark:text-white flex items-center gap-2">
                      Adversary Incidents & Multi-Tool Scans
                      <span className="px-2 py-0.5 rounded-full text-xs font-mono bg-accent/15 text-accent-text">
                        {incidents.length} Active
                      </span>
                    </h2>
                    <p className="text-xs text-muted dark:text-muted mt-0.5">
                      Aggregates multi-tool probes into unified attacker incidents to eliminate alert fatigue
                    </p>
                  </div>
                  {/* Compression Ratio Badge */}
                  <div className="px-3 py-1.5 rounded-lg bg-[#EAF0F5] dark:bg-[#142640] border border-[#D9E0E8] dark:border-[#27405F] text-xs font-mono text-[#556270] dark:text-gray-300">
                    <span className="text-accent-text font-bold">{m.total_events || 0}</span> events →{' '}
                    <span className="text-info font-bold">{m.total_visitors || 0}</span> tools →{' '}
                    <span className="text-crit font-bold">{incidents.length}</span> incidents
                  </div>
                </div>

                {incidents.length === 0 ? (
                  <div className="py-8 text-center text-xs text-muted">
                    No active threat incidents recorded yet. Honeypot is actively listening on edge.
                  </div>
                ) : (
                  <div className="space-y-3">
                    {incidents.map((inc) => {
                      const isExpanded = !!expandedIncidents[inc.id];
                      const [tierLabel, tierBadgeCls] = TIER[inc.max_tier] || TIER[0];

                      return (
                        <div
                          key={inc.id}
                          className="rounded-xl border border-[#D9E0E8] dark:border-[#1E3350] bg-[#F6F8FA] dark:bg-[#142640] p-4 transition-all"
                        >
                          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
                            <div className="flex items-start lg:items-center gap-3">
                              <span className={`px-2.5 py-1 text-xs font-bold rounded-lg ${tierBadgeCls}`}>
                                {tierLabel}
                              </span>
                              <div>
                                <div className="flex items-center gap-2 flex-wrap">
                                  <span className="font-mono text-xs font-bold text-[#343a40] dark:text-white">
                                    Incident #{inc.id}
                                  </span>
                                  <span className="text-[11px] text-muted font-mono">
                                    ({inc.ips.join(', ')})
                                  </span>
                                  {inc.alerted && (
                                    <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-crit/20 text-crit border border-crit/40">
                                      CRITICAL SIEM ALERT
                                    </span>
                                  )}
                                </div>
                                <p className="text-xs text-[#556270] dark:text-gray-300 mt-1 font-mono">
                                  {inc.why ? inc.why : `Tools: ${inc.tools.join(', ')}`}
                                </p>
                              </div>
                            </div>

                            <div className="flex items-center gap-2 ml-auto">
                              <button
                                onClick={() => handleBlockIncident(inc)}
                                className="px-3 py-1.5 bg-crit-solid hover:bg-crit-solid text-white text-xs font-semibold rounded-lg transition-colors cursor-pointer"
                              >
                                Block Incident ({inc.ips.length} IPs)
                              </button>
                              <button
                                onClick={() =>
                                  setExpandedIncidents((prev) => ({ ...prev, [inc.id]: !isExpanded }))
                                }
                                className="p-1.5 rounded-lg bg-white dark:bg-[#0C172B] border border-[#D9E0E8] dark:border-[#27405F] text-xs text-[#556270] dark:text-gray-300 hover:text-accent-text cursor-pointer"
                              >
                                <ChevronDown
                                  className={`w-4 h-4 transition-transform ${isExpanded ? 'rotate-180' : ''}`}
                                />
                              </button>
                            </div>
                          </div>

                          {/* Expanded Tool Sessions */}
                          {isExpanded && (
                            <div className="mt-4 pt-3 border-t border-[#D9E0E8] dark:border-[#27405F] space-y-2">
                              <span className="text-[11px] font-bold uppercase tracking-wider text-muted block">
                                Nested Tool Interaction Sessions:
                              </span>
                              <div className="overflow-x-auto">
                                <table className="w-full text-left text-xs font-mono">
                                  <thead>
                                    <tr className="text-muted uppercase font-semibold">
                                      <th className="pb-2">Tool Inferred</th>
                                      <th className="pb-2">Session ID</th>
                                      <th className="pb-2">Source IP</th>
                                      <th className="pb-2">Events</th>
                                      <th className="pb-2">Agent Origin</th>
                                      <th className="pb-2 text-right">Inspect</th>
                                    </tr>
                                  </thead>
                                  <tbody className="divide-y divide-[#D9E0E8] dark:divide-[#27405F]">
                                    {inc.sessions.map((ts) => (
                                      <tr key={ts.sid} className="hover:bg-white dark:hover:bg-[#0C172B]">
                                        <td className="py-2 font-bold text-accent-text">{ts.tool}</td>
                                        <td className="py-2 text-[#343a40] dark:text-gray-200">{ts.sid.slice(0, 12)}…</td>
                                        <td className="py-2">{ts.ip}</td>
                                        <td className="py-2">{ts.events}</td>
                                        <td className="py-2">
                                          {ts.launched_by_agent ? (
                                            <span className="px-1.5 py-0.5 rounded bg-crit/20 text-crit font-bold text-[10px]">
                                              LAUNCHED BY AGENT
                                            </span>
                                          ) : (
                                            <span className="text-muted">Direct Probe</span>
                                          )}
                                        </td>
                                        <td className="py-2 text-right font-sans">
                                          <button
                                            onClick={() => openDrawer(ts.sid)}
                                            className="text-accent-text hover:underline font-semibold"
                                          >
                                            View Forensics →
                                          </button>
                                        </td>
                                      </tr>
                                    ))}
                                  </tbody>
                                </table>
                              </div>
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>

              {/* Lower Split: Attacker Sessions Table & Quick Containment */}
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
                {/* Attacker Sessions Table (65%) */}
                <div className="lg:col-span-8 bg-white dark:bg-[#0F1B30] rounded-xl p-6 shadow-sm border border-[#D9E0E8] dark:border-[#1E3350]">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between pb-5 gap-3 border-b border-[#F1F4F7] dark:border-[#1E3350]">
                    <div>
                      <h2 className="text-base font-semibold text-[#343a40] dark:text-white">
                        Recent Trapped Attacker Sessions
                      </h2>
                      <p className="text-xs text-muted dark:text-muted mt-0.5">
                        Live adversarial probes trapped in cognitive maze & decoy traps
                      </p>
                    </div>
                    {/* Tier Filters */}
                    <div className="flex items-center space-x-1 text-xs">
                      {(['all', '3', '2', '1', '0'] as const).map((tKey) => (
                        <button
                          key={tKey}
                          onClick={() => setTierFilter(tKey)}
                          className={`px-2.5 py-1 rounded-md transition-all font-medium cursor-pointer ${
                            tierFilter === tKey
                              ? 'bg-accent text-white shadow-sm'
                              : 'text-[#556270] dark:text-gray-400 hover:bg-[#EAF0F5] dark:hover:bg-[#162A46]'
                          }`}
                        >
                          {tKey === 'all' ? 'ALL' : `T${tKey}`}
                        </button>
                      ))}
                    </div>
                  </div>

                  <div className="overflow-x-auto mt-4">
                    <table className="w-full text-left text-sm">
                      <thead>
                        <tr className="text-muted dark:text-muted text-xs uppercase font-semibold border-b border-[#F1F4F7] dark:border-[#1E3350]">
                          <th className="pb-3 px-2 font-medium">Attacker / IP</th>
                          <th className="pb-3 px-2 font-medium">User-Agent / Mission</th>
                          <th className="pb-3 px-2 font-medium">Classification</th>
                          <th className="pb-3 px-2 font-medium">Time Wasted</th>
                          <th className="pb-3 px-2 font-medium">Session ID</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#F1F4F7] dark:divide-[#1E3350]">
                        {filteredSessions.slice(0, 15).map((sess) => {
                          const [tierLabel, tierBadgeCls, tierDesc] = TIER[sess.max_tier] || TIER[0];

                          return (
                            <tr
                              key={sess.sid}
                              onClick={() => openDrawer(sess.sid)}
                              className="hover:bg-[#F6F8FA] dark:hover:bg-[#162A46] transition-colors cursor-pointer group"
                            >
                              <td className="py-3.5 px-2">
                                <div className="flex items-center space-x-3">
                                  <div className="w-8 h-8 rounded-full bg-accent/10 dark:bg-accent/20 flex items-center justify-center text-accent-text font-mono font-bold text-xs">
                                    {sess.ip ? sess.ip.slice(0, 2) : 'IP'}
                                  </div>
                                  <div>
                                    <span className="font-semibold text-xs text-[#343a40] dark:text-gray-100 font-mono block">
                                      {sess.ip || '127.0.0.1'}
                                    </span>
                                    <span className="text-[10px] text-muted dark:text-muted">
                                      {fmtTimeOnly(sess.last_ts || sess.first_ts)}
                                    </span>
                                  </div>
                                </div>
                              </td>
                              <td className="py-3.5 px-2 font-medium text-xs text-[#556270] dark:text-gray-300 max-w-[240px] truncate">
                                {sess.mission || sess.ua || 'Unspecified'}
                              </td>
                              <td className="py-3.5 px-2">
                                <span className={`px-2.5 py-0.5 text-xs font-semibold rounded-full ${tierBadgeCls}`}>
                                  {tierLabel} ● {tierDesc}
                                </span>
                              </td>
                              <td className="py-3.5 px-2 text-xs font-mono text-crit font-semibold">
                                {formatDuration(sess.seconds_wasted || 0)}
                              </td>
                              <td className="py-3.5 px-2 text-xs font-mono text-accent-text font-medium group-hover:underline">
                                {sess.sid.slice(0, 10)}…
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                </div>

                {/* Quick IP Containment Widget (35%) */}
                <div className="lg:col-span-4 bg-white dark:bg-[#0F1B30] rounded-xl p-6 shadow-sm border border-[#D9E0E8] dark:border-[#1E3350] flex flex-col justify-between">
                  <div>
                    <div className="flex items-center justify-between pb-4 border-b border-[#F1F4F7] dark:border-[#1E3350]">
                      <div>
                        <h2 className="text-base font-semibold text-[#343a40] dark:text-white">
                          Cognitive Defense Controls
                        </h2>
                        <p className="text-xs text-muted dark:text-muted">
                          Instant IP quarantine & runtime containment
                        </p>
                      </div>
                      <span className="text-xs px-2.5 py-1 rounded-full bg-accent/10 text-accent-text font-medium">
                        Ops Ready
                      </span>
                    </div>

                    <form onSubmit={handleQuickIpQuarantine} className="space-y-3 my-4">
                      <div>
                        <input
                          type="text"
                          value={quickIp}
                          onChange={(e) => setQuickIp(e.target.value)}
                          placeholder="Quick Quarantine IP (e.g. 185.220.101.5)"
                          className="w-full px-3 py-2 text-xs bg-[#F3F6F9] dark:bg-[#0A1322] text-[#343a40] dark:text-white rounded-lg border border-transparent dark:border-[#1E3350] focus:ring-2 focus:ring-accent/40 focus:bg-white dark:focus:bg-[#0B1426] transition-all font-mono"
                        />
                      </div>
                      <div>
                        <input
                          type="text"
                          value={quickReason}
                          onChange={(e) => setQuickReason(e.target.value)}
                          placeholder="Case reference / reason"
                          className="w-full px-3 py-2 text-xs bg-[#F3F6F9] dark:bg-[#0A1322] text-[#343a40] dark:text-white rounded-lg border border-transparent dark:border-[#1E3350] focus:ring-2 focus:ring-accent/40 focus:bg-white dark:focus:bg-[#0B1426] transition-all"
                        />
                      </div>
                      {quickIpErr && <div className="text-xs text-crit">{quickIpErr}</div>}
                      {quickIpSuccess && <div className="text-xs text-ok">{quickIpSuccess}</div>}
                      <button
                        type="submit"
                        className="w-full py-2 bg-crit-solid hover:bg-crit-solid text-white text-xs font-semibold rounded-lg shadow-sm transition-colors cursor-pointer"
                      >
                        Enforce Quarantine
                      </button>
                    </form>
                  </div>

                  <div className="pt-4 border-t border-[#F1F4F7] dark:border-[#1E3350] text-xs text-muted">
                    <span>Containment rules are synced with edge reverse proxies and firewall ACLs in real time.</span>
                  </div>
                </div>
              </div>
            </div>
</>
  );
}
