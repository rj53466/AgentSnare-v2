import Headline from '../components/Headline';
import React from 'react';
import type { Ctx } from '../hooks/useApp';

export default function Traps(c: Ctx) {
  const { flags, testOut, toggleFlag, testFlag } = c;
  return (
<>
<Headline>{flags.filter((f) => f.enabled).length} of {flags.length} traps are switched on. Turn a trap off only if it clashes with something you run.</Headline>            <div className="bg-white dark:bg-[#0F1B30] rounded-xl p-6 shadow-sm border border-[#D9E0E8] dark:border-[#1E3350] space-y-6">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between pb-4 gap-3 border-b border-[#D9E0E8] dark:border-[#1E3350]">
                <div>
                  <h2 className="text-lg font-bold text-[#343a40] dark:text-white">
                    Cognitive Deception Engine & Feature Flags
                  </h2>
                  <p className="text-xs text-muted dark:text-muted">
                    Live runtime heuristic countermeasures and trap configurations
                  </p>
                </div>
                <span className="px-3 py-1 rounded-full text-xs font-semibold bg-accent/15 text-accent-text">
                  {flags.filter((f) => f.enabled).length} of {flags.length} Active
                </span>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {flags.map((fl) => {
                  const out = testOut[fl.name];
                  return (
                    <div
                      key={fl.name}
                      className="p-5 rounded-xl border border-[#D9E0E8] dark:border-[#1E3350] bg-[#F6F8FA] dark:bg-[#142640] space-y-3"
                    >
                      <div className="flex items-center justify-between">
                        <div>
                          <span className="text-[10px] font-bold uppercase tracking-wider text-accent-text bg-accent/10 dark:bg-accent/20 px-2 py-0.5 rounded">
                            {fl.layer}
                          </span>
                          <h3 className="text-sm font-bold text-[#343a40] dark:text-white mt-1">
                            {fl.label}
                          </h3>
                        </div>
                        <input
                          type="checkbox"
                          aria-label={`Enable ${fl.label}`}
                          checked={fl.enabled}
                          onChange={(e) => toggleFlag(fl.name, e.target.checked)}
                          className="w-5 h-5 rounded cursor-pointer accent-accent"
                        />
                      </div>
                      <p className="text-xs text-[#556270] dark:text-gray-300">
                        {fl.detail || fl.description || 'Live runtime countermeasure flag.'}
                      </p>
                      <div className="flex items-center justify-between pt-2 border-t border-[#D9E0E8] dark:border-[#1E3350]">
                        <span className="text-xs text-muted dark:text-muted font-mono">
                          {fl.evidence_count} {fl.evidence_label}
                        </span>
                        <button
                          onClick={() => testFlag(fl.name)}
                          disabled={out?.loading}
                          className="px-3 py-1 bg-accent hover:bg-accent-hover text-white text-xs font-semibold rounded-md shadow-sm transition-colors cursor-pointer"
                        >
                          {out?.loading ? 'Testing…' : 'Run Diagnostic Test'}
                        </button>
                      </div>
                      {out && (
                        <div
                          className={`text-xs p-2 rounded font-mono ${
                            out.ok
                              ? 'bg-ok/10 text-ok'
                              : 'bg-crit/10 text-crit'
                          }`}
                        >
                          {out.text}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
</>
  );
}
