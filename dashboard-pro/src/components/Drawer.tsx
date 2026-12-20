import React, { useEffect, useRef, useState } from 'react';
import { Replay } from './Replay';
import { X, Copy, Check, ChevronRight, ChevronLeft } from 'lucide-react';
import type { Ctx } from '../hooks/useApp';

export default function Drawer(c: Ctx) {
  const { copiedKey, drawer, setDrawer, api, refresh, copyToClipboard, cycleDrawer } = c;
  const closeRef = useRef<HTMLButtonElement>(null);
  const [replay, setReplay] = useState(false);
  const sid = drawer?.sid;
  useEffect(() => { setReplay(false); if (sid) closeRef.current?.focus(); }, [sid]);
  return (
<>
      {drawer && (
        <div role="dialog" aria-modal="true" aria-label="Session forensic details" className="fixed inset-0 z-50 overflow-hidden bg-black/50 backdrop-blur-xs flex justify-end">
          <div className="w-full max-w-xl bg-white dark:bg-[#0C172B] h-full shadow-2xl border-l border-[#D9E0E8] dark:border-[#1E3350] flex flex-col justify-between overflow-y-auto animate-fade-in">
            <div className="p-6 space-y-6">
              {/* Drawer Top Navigation & Close */}
              <div className="flex items-center justify-between pb-4 border-b border-[#D9E0E8] dark:border-[#1E3350]">
                <div className="flex items-center gap-2">
                  <button
                    onClick={() => cycleDrawer('prev')}
                    className="p-1.5 rounded-lg bg-[#EAF0F5] dark:bg-[#142640] text-[#556270] dark:text-gray-300 hover:text-accent-text cursor-pointer"
                    title="Previous Session"
                    aria-label="Previous Session"
                  >
                    <ChevronLeft className="w-4 h-4" />
                  </button>
                  <button
                    onClick={() => cycleDrawer('next')}
                    className="p-1.5 rounded-lg bg-[#EAF0F5] dark:bg-[#142640] text-[#556270] dark:text-gray-300 hover:text-accent-text cursor-pointer"
                    title="Next Session"
                    aria-label="Next Session"
                  >
                    <ChevronRight className="w-4 h-4" />
                  </button>
                  <div>
                    <span className="text-[10px] font-mono text-accent-text uppercase tracking-wider font-semibold block">
                      Session Forensic Drawer
                    </span>
                    <h3 className="text-base font-bold text-[#343a40] dark:text-white font-mono">
                      {drawer.sid}
                    </h3>
                  </div>
                </div>
                <button
                  ref={closeRef}
                  aria-label="Close details"
                  onClick={() => setDrawer(null)}
                  className="p-1.5 rounded-lg text-muted hover:text-crit hover:bg-[#EAF0F5] dark:hover:bg-[#142640] transition-colors cursor-pointer"
                >
                  <X className="w-5 h-5" />
                </button>
              </div>

              {/* Classification & Confidence Meter */}
              <div className="p-4 rounded-xl bg-[#F6F8FA] dark:bg-[#112038] border border-[#D9E0E8] dark:border-[#1E3350] space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-xs text-muted dark:text-muted font-medium">Verdict</span>
                  <span className="text-xs font-bold text-crit bg-crit/10 dark:bg-crit/20 px-2.5 py-1 rounded-full border border-crit/20 dark:border-crit/40">
                    {drawer.b?.verdict || 'T3 · Confirmed Autonomous AI Agent'}
                  </span>
                </div>
                <div>
                  <div className="flex justify-between text-xs mb-1">
                    <span className="text-[#556270] dark:text-gray-300 font-medium">AI Confidence Score</span>
                    <span className="font-bold text-accent-text font-mono">{drawer.b?.ai_confidence || 0}%</span>
                  </div>
                  <div className="w-full h-2 rounded-full bg-[#D9E0E8] dark:bg-[#1E3350] overflow-hidden">
                    <div
                      style={{ width: `${drawer.b?.ai_confidence || 0}%` }}
                      className="h-full bg-gradient-to-r from-accent to-crit rounded-full transition-all duration-300"
                    />
                  </div>
                </div>
              </div>

              {/* Inferred Tool & Attack Purpose */}
              <div className="grid grid-cols-2 gap-3 text-xs font-mono">
                <div className="p-3 rounded-lg bg-[#F6F8FA] dark:bg-[#112038] border border-[#D9E0E8] dark:border-[#1E3350]">
                  <span className="text-muted text-[10px] block">Inferred Tool</span>
                  <span className="font-bold text-accent-text">{drawer.b?.inferred_tool || 'cURL / Scanner'}</span>
                </div>
                <div className="p-3 rounded-lg bg-[#F6F8FA] dark:bg-[#112038] border border-[#D9E0E8] dark:border-[#1E3350]">
                  <span className="text-muted text-[10px] block">Attack Purpose</span>
                  <span className="font-bold text-[#343a40] dark:text-white">{drawer.b?.attack_purpose || 'Reconnaissance'}</span>
                </div>
              </div>

              {/* Tripped Heuristic Signals */}
              <div className="space-y-2">
                <h4 className="text-xs font-bold uppercase text-[#343a40] dark:text-white">
                  Tripped Heuristic Signals
                </h4>
                <div className="space-y-1.5">
                  {(Array.isArray(drawer.b?.signals) ? drawer.b.signals : []).map((sig, i) => (
                    <div
                      key={i}
                      className="text-xs p-2.5 rounded-lg bg-[#F6F8FA] dark:bg-[#112038] border border-[#D9E0E8] dark:border-[#1E3350] text-[#556270] dark:text-gray-300 flex items-center space-x-2"
                    >
                      <span className="w-1.5 h-1.5 rounded-full bg-crit-solid"></span>
                      <span>{sig}</span>
                    </div>
                  ))}
                </div>
              </div>

              {/* Captured Adversary Mission (with 1-Click Copy) */}
              {drawer.s?.mission && (
                <div className="p-4 rounded-xl bg-accent/10 border border-accent/20 dark:border-accent/40 space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] font-bold uppercase text-accent-text">Captured Adversary Mission</span>
                    <button
                      onClick={() => copyToClipboard(drawer.s?.mission || '', 'mission')}
                      className="flex items-center gap-1 text-[11px] text-accent-text font-bold hover:underline cursor-pointer"
                    >
                      {copiedKey === 'mission' ? <Check className="w-3.5 h-3.5 text-ok" /> : <Copy className="w-3.5 h-3.5" />}
                      <span>{copiedKey === 'mission' ? 'Copied!' : 'Copy'}</span>
                    </button>
                  </div>
                  <p className="text-xs text-[#343a40] dark:text-gray-200 font-mono leading-relaxed">
                    {drawer.s.mission}
                  </p>
                </div>
              )}

              {/* TLS JA3 Fingerprint Analysis */}
              {drawer.b?.tls_fingerprint && (
                <div className="p-4 rounded-xl bg-[#F6F8FA] dark:bg-[#112038] border border-[#D9E0E8] dark:border-[#1E3350] space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] font-bold uppercase text-[#343a40] dark:text-white">
                      TLS JA3 Fingerprint Analysis
                    </span>
                    <button
                      onClick={() => copyToClipboard(drawer.b?.tls_fingerprint?.ja3 || '', 'ja3')}
                      className="flex items-center gap-1 text-[11px] text-accent-text font-bold hover:underline cursor-pointer"
                    >
                      {copiedKey === 'ja3' ? <Check className="w-3.5 h-3.5 text-ok" /> : <Copy className="w-3.5 h-3.5" />}
                      <span>{copiedKey === 'ja3' ? 'Copied' : 'Copy JA3'}</span>
                    </button>
                  </div>
                  <div className="text-xs font-mono text-[#343a40] dark:text-white break-all">
                    {drawer.b.tls_fingerprint.ja3}
                  </div>
                  <div className="flex items-center gap-2 flex-wrap pt-1 text-[11px]">
                    <span className="px-2 py-0.5 rounded bg-accent/15 text-accent-text font-bold">
                      {drawer.b.tls_fingerprint.category || 'Non-Browser Stack'}
                    </span>
                    {drawer.b.tls_fingerprint.grease && (
                      <span className="px-2 py-0.5 rounded bg-ok/15 text-ok font-bold">
                        GREASE Supported
                      </span>
                    )}
                    {drawer.b.tls_fingerprint.mismatch && (
                      <span className="px-2 py-0.5 rounded bg-crit/20 text-crit font-bold">
                        ⚠️ UA / TLS Mismatch Detected
                      </span>
                    )}
                  </div>
                </div>
              )}

              {/* Challenge-Response Reasoning Riddle */}
              {drawer.b?.riddle_question && (
                <div className="p-4 rounded-xl bg-[#F6F8FA] dark:bg-[#112038] border border-[#D9E0E8] dark:border-[#1E3350] space-y-1.5">
                  <span className="text-[11px] font-bold uppercase text-muted">Challenge-Response Riddle</span>
                  <p className="text-xs text-[#343a40] dark:text-white font-mono">
                    Q: {drawer.b.riddle_question}
                  </p>
                  {drawer.b.riddle_answer && (
                    <p className="text-xs text-ok font-mono">
                      Expected Answer: {drawer.b.riddle_answer}
                    </p>
                  )}
                </div>
              )}

              {/* Reconstructed Replay Script (1-Click Copy) */}
              {drawer.b?.reconstructed_script && (
                <div className="p-4 rounded-xl bg-[#060C18] border border-[#1E3350] space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] font-bold uppercase text-ok">Reconstructed Exploit Script</span>
                    <button
                      onClick={() => copyToClipboard(drawer.b?.reconstructed_script || '', 'script')}
                      className="flex items-center gap-1 text-[11px] text-ok font-bold hover:underline cursor-pointer"
                    >
                      {copiedKey === 'script' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                      <span>{copiedKey === 'script' ? 'Copied!' : 'Copy Script'}</span>
                    </button>
                  </div>
                  <pre className="text-[11px] text-gray-300 font-mono overflow-x-auto max-h-48 p-2 rounded bg-black/40">
                    {drawer.b.reconstructed_script}
                  </pre>
                </div>
              )}

              {/* Technical Indicators of Compromise (IOCs) */}
              {drawer.s?.iocs && (
                <div className="p-4 rounded-xl bg-[#F6F8FA] dark:bg-[#112038] border border-[#D9E0E8] dark:border-[#1E3350] space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] font-bold uppercase text-[#343a40] dark:text-white">Technical IOCs</span>
                    <button
                      onClick={() => copyToClipboard(drawer.s?.iocs || '{}', 'iocs')}
                      className="flex items-center gap-1 text-[11px] text-accent-text font-bold hover:underline cursor-pointer"
                    >
                      {copiedKey === 'iocs' ? <Check className="w-3.5 h-3.5 text-ok" /> : <Copy className="w-3.5 h-3.5" />}
                      <span>{copiedKey === 'iocs' ? 'Copied' : 'Copy JSON'}</span>
                    </button>
                  </div>
                  <pre className="text-[11px] text-gray-400 font-mono overflow-x-auto max-h-32 p-2 rounded bg-white dark:bg-[#0B1426]">
                    {drawer.s.iocs}
                  </pre>
                </div>
              )}

              {/* Chronological HTTP Timeline */}
              <div className="space-y-2">
                <h4 className="text-xs font-bold uppercase text-[#343a40] dark:text-white">
                  HTTP Request Forensics Timeline
                </h4>
                <div className="divide-y divide-[#D9E0E8] dark:divide-[#1E3350] border border-[#D9E0E8] dark:border-[#1E3350] rounded-xl overflow-hidden font-mono text-xs max-h-60 overflow-y-auto">
                  {(drawer.ev || []).map((ev, i) => (
                    <div key={i} className="p-2.5 bg-white dark:bg-[#112038] flex items-center justify-between">
                      <div className="flex items-center space-x-2">
                        <span className="font-bold text-accent-text">{ev.method}</span>
                        <span className="text-[#343a40] dark:text-gray-200 truncate max-w-[200px]">{ev.path}</span>
                      </div>
                      <div className="flex items-center space-x-2 text-[11px] text-muted">
                        <span>{ev.note || `${ev.latency_ms || 10}ms`}</span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>

            <div className="px-6 pb-4">
              <button onClick={() => setReplay(!replay)} aria-expanded={replay} className="cursor-pointer rounded-lg border border-[#D9E0E8] px-3 py-2 text-xs font-semibold dark:border-[#27405F]">
                {replay ? 'Hide replay' : 'Replay this session'}
              </button>
              {replay && <Replay api={api} sid={drawer!.sid} onClose={() => setReplay(false)} />}
            </div>

            {/* Drawer Footer Actions */}
            <div className="p-4 border-t border-[#D9E0E8] dark:border-[#1E3350] bg-[#F6F8FA] dark:bg-[#0B1426] flex items-center justify-between gap-3">
              <div className="flex gap-2">
                <button
                  onClick={() => {
                    if (drawer.s?.ip) {
                      api('/api/ip-policy', {
                        method: 'POST',
                        body: JSON.stringify({ ip: drawer.s.ip, action: 'block', reason: 'Quarantined from forensic drawer' }),
                      }).then(() => {
                        refresh();
                        alert(`IP ${drawer.s?.ip} blocked.`);
                      });
                    }
                  }}
                  className="px-4 py-2 bg-crit-solid hover:bg-crit-solid text-white text-xs font-semibold rounded-lg shadow-sm transition-colors cursor-pointer"
                >
                  Quarantine IP
                </button>
                <button
                  onClick={() => {
                    if (drawer.s?.ip) {
                      api('/api/ip-policy', {
                        method: 'POST',
                        body: JSON.stringify({ ip: drawer.s.ip, action: 'whitelist', reason: 'Authorized from forensic drawer' }),
                      }).then(() => {
                        refresh();
                        alert(`IP ${drawer.s?.ip} whitelisted.`);
                      });
                    }
                  }}
                  className="px-4 py-2 bg-ok-solid hover:bg-[#0F6E3F] text-white text-xs font-semibold rounded-lg shadow-sm transition-colors cursor-pointer"
                >
                  Trust IP
                </button>
              </div>
              <button
                onClick={() => setDrawer(null)}
                className="px-4 py-2 bg-[#D9E0E8] dark:bg-[#1E3350] text-[#556270] dark:text-gray-300 text-xs font-semibold rounded-lg transition-colors cursor-pointer"
              >
                Close Forensics
              </button>
            </div>
          </div>
        </div>
      )}
</>
  );
}
