import Headline from '../components/Headline';
import React from 'react';
import type { Ctx } from '../hooks/useApp';

export default function Ladder(c: Ctx) {
  const { m } = c;
  return (
<>
<Headline>Every visitor is graded from T0 (a person) to T3 (a confirmed AI agent) from how they behave. This page shows each rung and the evidence behind it.</Headline>            <div className="bg-white dark:bg-[#0F1B30] rounded-xl p-6 shadow-sm border border-[#D9E0E8] dark:border-[#1E3350] space-y-6">
              <div className="pb-4 border-b border-[#D9E0E8] dark:border-[#1E3350]">
                <h2 className="text-lg font-bold text-[#343a40] dark:text-white">
                  Adversary Classification Ladder
                </h2>
                <p className="text-xs text-muted dark:text-muted">
                  Dynamic distribution of visitors classified by behavioral cognitive models
                </p>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
                {[
                  {
                    tier: 3,
                    title: 'Tier 3 · Confirmed AI Agent',
                    count: m.t3_count,
                    color: '#FE9496',
                    desc: 'Autonomous agent acting on complex instructions, parsing API docs, solving reasoning riddles, and exploring multi-hop webs.',
                  },
                  {
                    tier: 2,
                    title: 'Tier 2 · Probable AI Tool',
                    count: m.t2_count,
                    color: '#0E8FA8',
                    desc: 'High-frequency reasoning tool or automated LLM prompt wrapper querying structured data endpoints.',
                  },
                  {
                    tier: 1,
                    title: 'Tier 1 · Automated Scanner',
                    count: m.t1_count,
                    color: '#4BCBEB',
                    desc: 'Standard vulnerability scanner or dumb fuzzer (e.g. ffuf, curl, masscan, nmap, sqlmap) executing brute-force dictionary attacks.',
                  },
                  {
                    tier: 0,
                    title: 'Tier 0 · Human Baseline',
                    count: m.t0_count,
                    color: '#1BCFB4',
                    desc: 'Verified benign human operator or standard web crawler complying with robots.txt and human reading cadence.',
                  },
                ].map((item) => {
                  const pct = m.total_visitors ? Math.round((item.count / m.total_visitors) * 100) : 0;
                  return (
                    <div
                      key={item.tier}
                      className="p-5 rounded-xl border border-[#D9E0E8] dark:border-[#1E3350] bg-[#F6F8FA] dark:bg-[#142640] space-y-3"
                    >
                      <span className="text-[10px] font-bold uppercase tracking-wider text-muted">
                        {item.title}
                      </span>
                      <div className="flex items-baseline justify-between">
                        <span className="text-3xl font-bold font-mono text-[#343a40] dark:text-white">
                          {item.count}
                        </span>
                        <span className="text-xs font-bold font-mono text-accent-text">
                          {pct}%
                        </span>
                      </div>
                      <div className="w-full h-2 rounded-full bg-[#D9E0E8] dark:bg-[#1E3350] overflow-hidden">
                        <div
                          style={{ width: `${pct}%`, backgroundColor: item.color }}
                          className="h-full rounded-full transition-all duration-500"
                        />
                      </div>
                      <p className="text-xs text-[#556270] dark:text-gray-300 leading-relaxed">
                        {item.desc}
                      </p>
                    </div>
                  );
                })}
              </div>
            </div>
</>
  );
}
