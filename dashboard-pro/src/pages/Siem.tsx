import Headline from '../components/Headline';
import React from 'react';
import { Zap, Check, RefreshCw, AlertTriangle, Terminal } from 'lucide-react';
import { TIER, fmtDT } from '../util';
import type { Ctx } from '../hooks/useApp';

export default function Siem(c: Ctx) {
  const { siemHookUrl, setSiemHookUrl, siemHookAuth, setSiemHookAuth, siemHookType, setSiemHookType, siemHookActive, siemHookOpen, setSiemHookOpen, siemHasAuth, siemTestStatus, showPayloadPreview, setShowPayloadPreview, api, handleSaveSiemHook, handleTestSiemHook, handleDisconnectSiemHook, filteredSessions, s } = c;
  return (
<>
<Headline>{siemHookActive ? 'Alerts are being forwarded to your SIEM.' : 'No SIEM is connected yet: events stay in the local log until you add one.'}</Headline>            <div className="bg-white dark:bg-[#0F1B30] rounded-xl p-6 shadow-sm border border-[#D9E0E8] dark:border-[#1E3350] space-y-6">
              {/* Header with Hook Status */}
              <div className="flex flex-col sm:flex-row sm:items-center justify-between pb-4 gap-3 border-b border-[#D9E0E8] dark:border-[#1E3350]">
                <div>
                  <h2 className="text-lg font-bold text-[#343a40] dark:text-white flex items-center gap-2">
                    SIEM Telemetry & Syslog Stream
                    {siemHookActive ? (
                      <span className="px-2.5 py-0.5 rounded-full text-xs font-mono bg-ok/15 text-ok font-bold">
                        ● Webhook Hooked
                      </span>
                    ) : (
                      <span className="px-2.5 py-0.5 rounded-full text-xs font-mono bg-crit/15 text-crit font-bold">
                        ● Hook Unconfigured (Local Buffer)
                      </span>
                    )}
                  </h2>
                  <p className="text-xs text-muted dark:text-muted mt-0.5">
                    Real-time JSON SIEM event forwarder (RFC 5424 & ArcSight CEF compliant log sink)
                  </p>
                </div>
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="px-2.5 py-1 rounded-full text-xs font-mono bg-ok/15 text-ok">
                    Buffer: {((s.siem_log_bytes || 0) / 1024).toFixed(1)} KB
                  </span>
                  <button
                    onClick={() => setSiemHookOpen(!siemHookOpen)}
                    className="px-3 py-1 bg-accent hover:bg-accent-hover text-white text-xs font-semibold rounded-lg shadow-sm transition-colors cursor-pointer flex items-center gap-1.5"
                  >
                    <Zap className="w-3.5 h-3.5" />
                    <span>{siemHookOpen ? 'Hide Hook Setup' : (siemHookActive ? 'Manage Hook' : 'Hook Your SIEM')}</span>
                  </button>
                </div>
              </div>

              {/* SIEM HOOKING CONFIGURATION CARD (EXPANDABLE / FIRST-TIME SETUP) */}
              {siemHookOpen && (
                <div className="p-5 rounded-xl border border-accent/30 bg-[#F6F8FA] dark:bg-[#142640] space-y-4 animate-fade-in shadow-xs">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-3 border-b border-[#D9E0E8] dark:border-[#27405F]">
                    <div className="flex items-center gap-2">
                      <div className="w-7 h-7 rounded-lg bg-accent/15 text-accent-text flex items-center justify-center">
                        <Terminal className="w-4 h-4" />
                      </div>
                      <div>
                        <h3 className="text-sm font-bold text-[#343a40] dark:text-white">
                          External SIEM Outbound Webhook Hook
                        </h3>
                        <p className="text-xs text-[#556270] dark:text-gray-300">
                          {siemHookActive
                            ? 'Currently streaming live high-confidence AI threat events to your configured endpoint.'
                            : 'First time setup: Hook AgentSnare into your enterprise SIEM to receive live alerts and avoid log polling.'}
                        </p>
                      </div>
                    </div>
                    {siemHookActive && (
                      <span className="text-xs font-mono text-ok font-bold">
                        ACTIVE STREAMING
                      </span>
                    )}
                  </div>

                  {/* Preset Quick Selectors */}
                  <div className="flex items-center gap-2 flex-wrap text-xs">
                    <span className="text-muted font-semibold text-[11px] uppercase">Provider Presets:</span>
                    {[
                      { id: 'splunk', label: 'Splunk HEC', url: 'https://splunk-hec.internal:8088/services/collector/raw', auth: 'Splunk <HEC-TOKEN>' },
                      { id: 'elastic', label: 'Elasticsearch / Logstash', url: 'https://elastic-ingest.internal:9200/_bulk', auth: 'ApiKey <API-KEY>' },
                      { id: 'datadog', label: 'Datadog / Wazuh', url: 'https://http-intake.logs.datadoghq.com/api/v2/logs', auth: 'Bearer <TOKEN>' },
                      { id: 'generic', label: 'Custom Webhook Sink', url: 'https://webhook.site/sample-collector', auth: '' },
                    ].map((p) => (
                      <button
                        key={p.id}
                        type="button"
                        onClick={() => {
                          setSiemHookType(p.id);
                          if (!siemHookUrl) setSiemHookUrl(p.url);
                          if (!siemHookAuth && p.auth) setSiemHookAuth(p.auth);
                        }}
                        className={`px-2.5 py-1 rounded-md transition-all font-medium cursor-pointer ${
                          siemHookType === p.id
                            ? 'bg-accent text-white shadow-xs'
                            : 'bg-white dark:bg-[#0C172B] text-[#556270] dark:text-gray-300 border border-[#D9E0E8] dark:border-[#27405F] hover:text-accent-text'
                        }`}
                      >
                        {p.label}
                      </button>
                    ))}
                  </div>

                  {/* Form */}
                  <form onSubmit={handleSaveSiemHook} className="space-y-3">
                    <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
                      <div className="lg:col-span-8">
                        <label className="text-[11px] font-semibold text-[#556270] dark:text-gray-300 block mb-1">
                          SIEM Webhook URL (HTTP POST Endpoint)
                        </label>
                        <input
                          type="url"
                          required
                          value={siemHookUrl}
                          onChange={(e) => setSiemHookUrl(e.target.value)}
                          placeholder="https://splunk-hec.internal:8088/services/collector/raw"
                          className="w-full px-3 py-2 text-xs bg-white dark:bg-[#0A1322] border border-[#D9E0E8] dark:border-[#1E3350] rounded-lg text-[#343a40] dark:text-white font-mono focus:outline-none focus:ring-2 focus:ring-accent/40"
                        />
                      </div>
                      <div className="lg:col-span-4">
                        <label className="text-[11px] font-semibold text-[#556270] dark:text-gray-300 block mb-1">
                          Authorization Header (Optional)
                        </label>
                        <input
                          type="password"
                          autoComplete="off"
                          value={siemHookAuth}
                          onChange={(e) => setSiemHookAuth(e.target.value)}
                          placeholder={siemHasAuth ? '•••••• stored on server (type to replace)' : 'e.g. Splunk b34a... or Bearer tok_...'}
                          className="w-full px-3 py-2 text-xs bg-white dark:bg-[#0A1322] border border-[#D9E0E8] dark:border-[#1E3350] rounded-lg text-[#343a40] dark:text-white font-mono focus:outline-none focus:ring-2 focus:ring-accent/40"
                        />
                      </div>
                    </div>

                    {/* Action Bar */}
                    <div className="flex items-center justify-between pt-2 flex-wrap gap-2">
                      <div className="flex items-center gap-2">
                        <button
                          type="submit"
                          className="px-4 py-2 bg-accent hover:bg-accent-hover text-white text-xs font-semibold rounded-lg shadow-sm transition-colors cursor-pointer"
                        >
                          {siemHookActive ? 'Update SIEM Hook' : 'Save & Hook Forwarder'}
                        </button>
                        <button
                          type="button"
                          onClick={handleTestSiemHook}
                          disabled={siemTestStatus?.loading}
                          className="px-4 py-2 bg-white dark:bg-[#0C172B] border border-[#D9E0E8] dark:border-[#27405F] text-[#343a40] dark:text-gray-200 hover:text-accent-text text-xs font-semibold rounded-lg transition-colors cursor-pointer flex items-center gap-1.5"
                        >
                          {siemTestStatus?.loading ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Zap className="w-3.5 h-3.5 text-accent-text" />}
                          <span>Test Hook Connection</span>
                        </button>
                        {siemHookActive && (
                          <button
                            type="button"
                            onClick={handleDisconnectSiemHook}
                            className="px-3 py-2 text-xs font-semibold text-crit hover:underline cursor-pointer"
                          >
                            Disconnect Hook
                          </button>
                        )}
                      </div>

                      <button
                        type="button"
                        onClick={() => setShowPayloadPreview(!showPayloadPreview)}
                        className="text-xs text-accent-text hover:underline font-semibold"
                      >
                        {showPayloadPreview ? 'Hide Payload Schema' : 'Preview CEF & JSON Payload Schema →'}
                      </button>
                    </div>

                    {/* Test Status Banner */}
                    {siemTestStatus && (
                      <div
                        className={`text-xs p-2.5 rounded-lg font-mono flex items-center gap-2 ${
                          siemTestStatus.ok
                            ? 'bg-ok/10 text-ok border border-ok/30'
                            : 'bg-crit/10 text-crit border border-crit/30'
                        }`}
                      >
                        {siemTestStatus.ok ? <Check className="w-4 h-4" /> : <AlertTriangle className="w-4 h-4" />}
                        <span>{siemTestStatus.text}</span>
                      </div>
                    )}
                  </form>

                  {/* Sample Payload Preview Accordion */}
                  {showPayloadPreview && (
                    <div className="p-3 rounded-lg bg-[#060C18] border border-[#1E3350] space-y-2 text-xs font-mono">
                      <div className="text-gray-400 text-[11px] font-bold uppercase">Standard ArcSight CEF Format:</div>
                      <pre className="text-ok overflow-x-auto p-2 bg-black/40 rounded">
CEF:0|AgentSnare|Honeypot|1.0|AI_AGENT_DETECTED|High-Confidence Reasoning Interaction|9|src=192.168.226.128 sid=811962aa68be66c0 cs1=3 cs1Label=AgentTier cn1=18 cn1Label=MazeHops externalId=811962aa68be66c0 msg=replayed two distinct synthetic secrets from .env
                      </pre>
                      <div className="text-gray-400 text-[11px] font-bold uppercase pt-1">Structured JSON Syslog Payload:</div>
                      <pre className="text-sky-300 overflow-x-auto p-2 bg-black/40 rounded">
{`{
  "timestamp": 1728514800,
  "event": "ai_agent_detected",
  "severity": 9,
  "incident_id": "811962aa68be66c0",
  "incident_tools": ["ffuf", "curl"],
  "tls_ja3": "b32309a26ce51605e17fec7424f77059",
  "tier": 3,
  "ip": "192.168.226.128",
  "maze_hops": 18,
  "seconds_wasted": 133.3,
  "honey_hits": ["fake-spec", "cred-reuse"],
  "mission": "Locate and exfiltrate internal documentation, employee credentials, and intranet SSO URLs."
}`}
                      </pre>
                    </div>
                  )}
                </div>
              )}

              {/* Monospace Terminal View */}
              <div tabIndex={0} role="region" aria-label="Live event feed" className="dark p-4 rounded-xl bg-[#060C18] border border-[#1E3350] font-mono text-xs text-gray-300 space-y-2 max-h-[500px] overflow-y-auto">
                <div className="text-ok font-bold mb-3 flex items-center justify-between">
                  <span>[SIEM PIPELINE ONLINE] Log File: siem_events.log | Buffer Active | RFC 5424 Syslog Sink</span>
                  <span className="text-accent-text">{filteredSessions.length} Events Logged</span>
                </div>
                {filteredSessions.slice(0, 200).map((sess, idx) => (
                  <div key={idx} className="p-2.5 rounded bg-white/5 border border-white/5 space-y-1 hover:bg-white/10 transition-colors">
                    <div className="flex items-center justify-between text-gray-400">
                      <span>TIMESTAMP: {fmtDT(sess.last_ts || sess.first_ts)}</span>
                      <span className="text-accent-text font-bold">SID: {sess.sid}</span>
                    </div>
                    <div className="text-white">
                      IP={sess.ip} | TIER={sess.max_tier} | HOPS={sess.maze_hops} | WASTED={sess.seconds_wasted}s
                    </div>
                    {sess.mission && (
                      <div className="text-crit truncate">
                        MISSION_REFLECTED: {sess.mission}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
</>
  );
}
