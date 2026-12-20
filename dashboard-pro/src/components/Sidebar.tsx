import React from 'react';
import { Shield, ShieldAlert, Activity, Sliders, Search, Cpu, Terminal, Eye, Server, Share2, Download, Bell, Home, Radio, User, Key, Layers } from 'lucide-react';
import type { Ctx } from '../hooks/useApp';

export default function Sidebar(c: Ctx) {
  const { sidebarOpen, activeTab, setActiveTab, s } = c;
  return (
        <aside
          aria-label="Sidebar"
          className={`fixed lg:static inset-y-0 left-0 z-30 flex-shrink-0 bg-white dark:bg-[#0B1426] border-r border-[#D9E0E8] dark:border-[#1E3350] transition-all duration-300 ease-in-out ${
            sidebarOpen ? 'w-64 translate-x-0' : 'w-0 -translate-x-full lg:w-20 lg:translate-x-0'
          } overflow-y-auto overflow-x-hidden`}
        >
          {/* Honeypot Node Status Banner */}
          <div className={`p-4 border-b border-[#D9E0E8] dark:border-[#1E3350] ${!sidebarOpen && 'lg:p-3 lg:text-center'}`}>
            <div className="flex items-center space-x-2.5">
              <div className="relative flex-shrink-0">
                <div className="w-8 h-8 rounded-lg bg-accent/15 dark:bg-accent/25 flex items-center justify-center text-accent-text">
                  <ShieldAlert className="w-4 h-4" />
                </div>
                <span className={`absolute -bottom-0.5 -right-0.5 w-2.5 h-2.5 border-2 border-white dark:border-[#0B1426] rounded-full ${s.honeypot_active ? "bg-ok-solid" : "bg-slate-400"}`}></span>
              </div>
              {sidebarOpen && (
                <div className="min-w-0 flex-1">
                  <h4 className="text-xs font-bold text-[#343a40] dark:text-gray-100 uppercase tracking-wider">
                    Deception Node
                  </h4>
                  <p className={`text-[11px] font-semibold ${s.honeypot_active ? "text-ok" : "text-muted"}`}>
                    {s.honeypot_active ? "Honeypot active" : "Honeypot inactive"}
                  </p>
                </div>
              )}
            </div>
          </div>

          <nav aria-label="Main" className="py-4 px-3">
            {[
              { group: 'Monitor', items: [{ id: 'Overview', icon: Home }, { id: 'Live Attacks', icon: Radio }, { id: 'Attackers', icon: User }, { id: 'Sessions', icon: Eye }, { id: 'AI Attribution', icon: Cpu }, { id: 'AI Analyst', icon: Search }] },
              { group: 'Deception', items: [{ id: 'Honeytokens', icon: Key }, { id: 'Cognitive Traps', icon: Sliders }, { id: 'Detection Ladder', icon: Activity }, { id: 'Protected Sites', icon: Server }, { id: 'Sensors', icon: Layers }] },
              { group: 'Respond', items: [{ id: 'IP Quarantine', icon: Shield }, { id: 'Alerts & Rules', icon: Bell }, { id: 'Integrations', icon: Share2 }, { id: 'SIEM Telemetry', icon: Terminal }, { id: 'Reports', icon: Download }] },
              { group: 'Admin', items: [{ id: 'Settings', icon: Sliders }] },
            ].map((g) => (
              <div key={g.group} className="mb-3">
                {sidebarOpen && <p className="px-3.5 pb-1 text-[10px] font-bold uppercase tracking-wider text-muted">{g.group}</p>}
                <ul className="space-y-1">
                  {g.items.map((item) => {
                    const Icon = item.icon;
                    const isActive = activeTab === item.id;
                    return (
                      <li key={item.id}>
                        <button
                          onClick={() => setActiveTab(item.id as any)}
                          aria-current={isActive ? 'page' : undefined}
                          aria-label={item.id}
                          title={item.id}
                          className={`w-full flex items-center justify-between px-3.5 py-2.5 rounded-xl text-xs font-semibold transition-all cursor-pointer ${
                            isActive
                              ? 'text-white shadow-sm bg-gradient-to-r from-[#0B1426] to-[#0E7490]'
                              : 'text-[#3B4757] dark:text-gray-300 hover:bg-[#EAF0F5] dark:hover:bg-[#142640] hover:text-accent-text'
                          }`}
                        >
                          <span className="flex items-center space-x-3">
                            <Icon className="w-4 h-4" aria-hidden="true" />
                            {sidebarOpen && <span>{item.id}</span>}
                          </span>
                        </button>
                      </li>
                    );
                  })}
                </ul>
              </div>
            ))}
          </nav>
        </aside>
  );
}
