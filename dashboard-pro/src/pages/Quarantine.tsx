import Headline from '../components/Headline';
import React from 'react';
import { ChevronDown } from 'lucide-react';
import { fmtDT } from '../util';
import type { Ctx } from '../hooks/useApp';

export default function Quarantine(c: Ctx) {
  const { ipPolicy, policyIp, setPolicyIp, policyAction, setPolicyAction, policyReason, setPolicyReason, policyTtl, setPolicyTtl, policyErr, policySuccess, showAuditTrail, setShowAuditTrail, api, refresh, handleAddPolicyRule } = c;
  return (
<>
<Headline>{(ipPolicy?.rules || []).filter((r) => r.action === 'block').length} addresses blocked by you, {(ipPolicy?.t3 || []).length} contained automatically. Blocked visitors are sent to decoys, never to real systems.</Headline>            <div className="bg-white dark:bg-[#0F1B30] rounded-xl p-6 shadow-sm border border-[#D9E0E8] dark:border-[#1E3350] space-y-6">
              <div className="pb-4 border-b border-[#D9E0E8] dark:border-[#1E3350]">
                <h2 className="text-lg font-bold text-[#343a40] dark:text-white">
                  IP Quarantine Management & Active Containment Policy
                </h2>
                <p className="text-xs text-muted dark:text-muted">
                  Enforce edge quarantines, whitelist authorized pentesting jump boxes, and manage automatic T3 containment
                </p>
              </div>

              {/* Policy Rule Formulation Bar */}
              <form onSubmit={handleAddPolicyRule} className="p-4 rounded-xl bg-[#F6F8FA] dark:bg-[#142640] border border-[#D9E0E8] dark:border-[#1E3350] space-y-3">
                <span className="text-xs font-bold uppercase tracking-wider text-accent-text block">
                  Add Active Enforcement Rule
                </span>
                <div className="grid grid-cols-1 sm:grid-cols-4 gap-3">
                  <input
                    type="text"
                    required
                    value={policyIp}
                    onChange={(e) => setPolicyIp(e.target.value)}
                    placeholder="IP, Subnet CIDR, or JA3 Hash"
                    className="sm:col-span-1 px-3 py-2 text-xs bg-white dark:bg-[#0A1322] border border-[#D9E0E8] dark:border-[#1E3350] rounded-lg text-[#343a40] dark:text-white font-mono focus:outline-none focus:ring-2 focus:ring-accent/40"
                  />
                  <select
                    aria-label="Action"
                    value={policyAction}
                    onChange={(e) => setPolicyAction(e.target.value as any)}
                    className="px-3 py-2 text-xs bg-white dark:bg-[#0A1322] border border-[#D9E0E8] dark:border-[#1E3350] rounded-lg text-[#343a40] dark:text-white font-semibold cursor-pointer outline-none"
                  >
                    <option value="block">Quarantine (Block)</option>
                    <option value="whitelist">Trust (Whitelist)</option>
                  </select>
                  <input
                    type="text"
                    value={policyReason}
                    onChange={(e) => setPolicyReason(e.target.value)}
                    placeholder="Case justification / reason"
                    className="px-3 py-2 text-xs bg-white dark:bg-[#0A1322] border border-[#D9E0E8] dark:border-[#1E3350] rounded-lg text-[#343a40] dark:text-white focus:outline-none focus:ring-2 focus:ring-accent/40"
                  />
                  <div className="flex gap-2">
                    <input
                      type="number"
                      value={policyTtl}
                      onChange={(e) => setPolicyTtl(e.target.value)}
                      placeholder="TTL (mins)"
                      className="w-24 px-3 py-2 text-xs bg-white dark:bg-[#0A1322] border border-[#D9E0E8] dark:border-[#1E3350] rounded-lg text-[#343a40] dark:text-white font-mono focus:outline-none focus:ring-2 focus:ring-accent/40"
                    />
                    <button
                      type="submit"
                      className="flex-1 py-2 bg-accent hover:bg-accent-hover text-white text-xs font-semibold rounded-lg shadow-sm transition-colors cursor-pointer"
                    >
                      Apply Rule
                    </button>
                  </div>
                </div>
                {policyErr && <div className="text-xs text-crit">{policyErr}</div>}
                {policySuccess && <div className="text-xs text-ok">{policySuccess}</div>}
              </form>

              {/* Active Containment Ledger */}
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs font-mono">
                  <thead>
                    <tr className="text-muted uppercase font-semibold border-b border-[#D9E0E8] dark:border-[#1E3350] font-sans">
                      <th className="py-2.5 px-3">Target Identifier</th>
                      <th className="py-2.5 px-3">Policy Action</th>
                      <th className="py-2.5 px-3">Detection Context / Reason</th>
                      <th className="py-2.5 px-3">Enforced Since</th>
                      <th className="py-2.5 px-3 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#D9E0E8] dark:divide-[#1E3350]">
                    {/* Render Auto T3 Contained IPs */}
                    {(ipPolicy?.t3 || []).map((t) => (
                      <tr key={'t3-' + t.ip} className="hover:bg-[#F6F8FA] dark:hover:bg-[#162A46]">
                        <td className="py-3 px-3 font-bold text-crit">{t.ip}</td>
                        <td className="py-3 px-3">
                          <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-crit/20 text-crit border border-crit/30">
                            AUTO · T3 CONFIRMED
                          </span>
                        </td>
                        <td className="py-3 px-3 font-sans text-[#556270] dark:text-gray-300">
                          Automated containment of autonomous threat agent
                        </td>
                        <td className="py-3 px-3 text-muted">{fmtDT(t.last)}</td>
                        <td className="py-3 px-3 text-right space-x-2 font-sans">
                          <button
                            onClick={() =>
                              api('/api/ip-policy', {
                                method: 'POST',
                                body: JSON.stringify({ ip: t.ip, action: 'release', reason: 'Operator released T3' }),
                              }).then(refresh)
                            }
                            className="text-xs text-ok hover:underline font-semibold"
                          >
                            Release
                          </button>
                        </td>
                      </tr>
                    ))}

                    {/* Render Manual Policy Rules */}
                    {(ipPolicy?.rules || []).map((r) => (
                      <tr key={'rule-' + r.ip} className="hover:bg-[#F6F8FA] dark:hover:bg-[#162A46]">
                        <td className="py-3 px-3 font-bold text-[#343a40] dark:text-white">{r.ip}</td>
                        <td className="py-3 px-3">
                          <span
                            className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                              r.action === 'block'
                                ? 'bg-crit/15 text-crit border border-crit/30'
                                : r.action === 'whitelist'
                                ? 'bg-ok/15 text-ok border border-ok/30'
                                : 'bg-gray-500/15 text-gray-400'
                            }`}
                          >
                            {r.action.toUpperCase()}
                          </span>
                        </td>
                        <td className="py-3 px-3 font-sans text-[#556270] dark:text-gray-300">{r.reason || 'Manual rule'}</td>
                        <td className="py-3 px-3 text-muted">{fmtDT(r.created)}</td>
                        <td className="py-3 px-3 text-right space-x-2 font-sans">
                          {r.action === 'block' && (
                            <button
                              onClick={() =>
                                api('/api/ip-policy', {
                                  method: 'POST',
                                  body: JSON.stringify({ ip: r.ip, action: 'release', reason: 'Operator release' }),
                                }).then(refresh)
                              }
                              className="text-xs text-ok hover:underline font-semibold"
                            >
                              Release
                            </button>
                          )}
                          <button
                            onClick={() =>
                              api('/api/ip-policy', {
                                method: 'POST',
                                body: JSON.stringify({ ip: r.ip, action: 'remove', reason: 'Purged by operator' }),
                              }).then(refresh)
                            }
                            className="text-xs text-crit hover:underline font-semibold"
                          >
                            Remove
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              {/* Collapsible Audit Trail */}
              <div className="pt-4 border-t border-[#D9E0E8] dark:border-[#1E3350]">
                <button
                  onClick={() => setShowAuditTrail(!showAuditTrail)}
                  className="flex items-center gap-2 text-xs font-semibold text-accent-text hover:underline cursor-pointer"
                >
                  <ChevronDown className={`w-4 h-4 transition-transform ${showAuditTrail ? 'rotate-180' : ''}`} />
                  Security Policy Audit Trail ({ipPolicy?.audit?.length || 0} events)
                </button>
                {showAuditTrail && (
                  <div className="mt-3 overflow-x-auto">
                    <table className="w-full text-left text-xs font-mono">
                      <thead>
                        <tr className="text-muted uppercase font-semibold">
                          <th className="py-2">Timestamp</th>
                          <th className="py-2">Action</th>
                          <th className="py-2">Target IP</th>
                          <th className="py-2">Actor</th>
                          <th className="py-2">Reason</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#D9E0E8] dark:divide-[#27405F]">
                        {(ipPolicy?.audit || []).map((a, i) => (
                          <tr key={i} className="hover:bg-white dark:hover:bg-[#0C172B]">
                            <td className="py-2 text-muted">{fmtDT(a.ts)}</td>
                            <td className="py-2 font-bold uppercase text-accent-text">{a.action}</td>
                            <td className="py-2 font-bold text-[#343a40] dark:text-white">{a.ip}</td>
                            <td className="py-2">{a.actor}</td>
                            <td className="py-2 font-sans text-[#556270] dark:text-gray-300">{a.reason}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </div>
</>
  );
}
