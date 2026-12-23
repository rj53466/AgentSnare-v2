import React from 'react';
import { RefreshCw, Search, Sun, Moon, Menu, Maximize2, LogOut } from 'lucide-react';
import type { Ctx } from '../hooks/useApp';

export default function Header(c: Ctx) {
  const { themeMode, toggleTheme, sessions, setSidebarOpen, setActiveTab, searchTerm, setSearchTerm, isRefreshing, pollingInterval, setPollingInterval, refresh, handleLogout, s } = c;
  return (
      <header className="sticky top-0 z-40 w-full bg-white dark:bg-[#0B1426] border-b border-[#D9E0E8] dark:border-[#1E3350] transition-colors shadow-xs" style={{ borderBottom: '3px solid transparent', borderImage: 'linear-gradient(90deg,#0B1426,#0E7490,#0FB5AE) 1' }}>
        <div className="flex items-center justify-between h-[70px] px-4 sm:px-6">
          {/* Brand Logo & Hamburger Sidebar Toggle */}
          <div className="flex items-center space-x-4 sm:space-x-8">
            <div
              onClick={() => setActiveTab('Overview')}
              role="button" tabIndex={0} aria-label="AgentSnare home"
              onKeyDown={(e) => { if (e.key === 'Enter') setActiveTab('Overview'); }}
              className="flex items-center space-x-2.5 cursor-pointer  group"
            >
              <div className="relative w-8 h-8 flex items-center justify-center">
                <svg viewBox="0 0 40 40" className="w-8 h-8 drop-shadow-sm transition-transform group-hover:scale-105" fill="none">
                  <path d="M20 4L34 12V28L20 36L6 28V12L20 4Z" fill="#0E7490" />
                  <path d="M20 4L34 12L20 20L6 12L20 4Z" fill="#22B8CF" />
                  <path d="M20 20V36L6 28V12L20 20Z" fill="#0B5A70" />
                  <path d="M20 20L34 12V28L20 36V20Z" fill="#0E8FA8" />
                </svg>
              </div>
              <div className="flex items-center">
                <span className="text-xl font-bold tracking-tight text-accent-text">
                  AgentSnare
                </span>
              </div>
            </div>

            <button
              onClick={() => setSidebarOpen((prev) => !prev)}
              aria-label="Toggle Navigation Sidebar"
              className="p-2 text-[#556270] dark:text-gray-400 hover:text-accent-text hover:bg-[#EAF0F5] dark:hover:bg-[#142640] rounded-lg transition-all focus:outline-none cursor-pointer"
            >
              <Menu className="w-5 h-5" />
            </button>

            {/* Global Telemetry Search Input */}
            <div className="relative hidden md:flex items-center">
              <Search className="w-4 h-4 text-muted absolute left-3 pointer-events-none" />
              <input
                aria-label="Search attackers, IPs or missions"
                type="text"
                value={searchTerm}
                onChange={(e) => { setSearchTerm(e.target.value); setActiveTab('Attackers'); }}
                placeholder="Search attackers, IPs, or missions…"
                className="pl-9 pr-4 py-2 w-64 lg:w-80 bg-[#F3F6F9] dark:bg-[#112038] text-xs text-[#343a40] dark:text-white rounded-md border border-transparent dark:border-[#1E3350] focus:ring-2 focus:ring-accent/30 focus:bg-white dark:focus:bg-[#0F1B30] transition-all placeholder-[#64748B]"
              />
            </div>
          </div>

          {/* Right Header Controls */}
          <div className="flex items-center space-x-2 sm:space-x-3">
            {/* Honeypot Active Heartbeat */}
            <div className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-[#EAF0F5] dark:bg-[#142640] border border-[#D9E0E8] dark:border-[#27405F] text-xs">
              <span
                className={`w-2 h-2 rounded-full ${
                  s.honeypot_active ? 'bg-ok-solid animate-pulse' : 'bg-crit-solid'
                }`}
              />
              <span className="font-semibold text-[11px] text-[#343a40] dark:text-gray-200">
                {s.honeypot_active ? 'Honeypot Active' : 'Honeypot Inactive'}
              </span>
            </div>

            {/* SIEM Stream Indicator */}
            <div className="hidden sm:flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-[#EAF0F5] dark:bg-[#142640] border border-[#D9E0E8] dark:border-[#27405F] text-xs">
              <span
                className={`w-2 h-2 rounded-full ${
                  s.siem_log_exists ? 'bg-ok-solid' : 'bg-crit-solid'
                }`}
              />
              <span className="text-muted dark:text-muted text-[11px]">SIEM:</span>
              <span className="font-mono font-bold text-[11px] text-[#343a40] dark:text-gray-200">
                {((s.siem_log_bytes || 0) / 1024).toFixed(1)} kb
              </span>
            </div>

            {/* Auto-Polling Selector + Manual Sync */}
            <div className="flex items-center rounded-lg bg-[#EAF0F5] dark:bg-[#142640] border border-[#D9E0E8] dark:border-[#27405F] p-0.5">
              <select
                value={pollingInterval}
                onChange={(e) => setPollingInterval(Number(e.target.value))}
                className="bg-transparent text-[11px] font-semibold text-[#556270] dark:text-gray-300 px-2 py-1 outline-none cursor-pointer"
                title="Polling Sync Interval"
                aria-label="Polling Sync Interval"
              >
                <option value={10} className="dark:bg-[#0B1426]">10s</option>
                <option value={30} className="dark:bg-[#0B1426]">30s</option>
                <option value={60} className="dark:bg-[#0B1426]">1m</option>
                <option value={300} className="dark:bg-[#0B1426]">5m</option>
                <option value={0} className="dark:bg-[#0B1426]">Off</option>
              </select>
              <button
                onClick={refresh}
                disabled={isRefreshing}
                title="Force Instant Telemetry Sync"
                aria-label="Force Instant Telemetry Sync"
                className="p-1.5 min-w-6 min-h-6 text-[#556270] dark:text-gray-300 hover:text-accent-text rounded transition-transform cursor-pointer"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${isRefreshing ? 'animate-spin text-accent-text' : ''}`} />
              </button>
            </div>

            {/* Dark / Light Mode Switcher */}
            <button
              onClick={toggleTheme}
              title={`Switch to ${themeMode === 'dark' ? 'Light' : 'Dark'} Mode`}
              aria-label={`Switch to ${themeMode === 'dark' ? 'Light' : 'Dark'} Mode`}
              className="flex items-center space-x-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-[#EAF0F5] dark:bg-[#142640] text-[#556270] dark:text-gray-200 hover:text-accent-text dark:hover:text-accent-text transition-all cursor-pointer border border-[#D9E0E8] dark:border-[#27405F]"
            >
              {themeMode === 'dark' ? (
                <>
                  <Sun className="w-4 h-4 text-warn" />
                  <span className="hidden sm:inline">Light</span>
                </>
              ) : (
                <>
                  <Moon className="w-4 h-4 text-accent-text" />
                  <span className="hidden sm:inline">Dark</span>
                </>
              )}
            </button>

            {/* Fullscreen Button */}
            <button
              onClick={() => {
                if (!document.fullscreenElement) document.documentElement.requestFullscreen().catch(() => {});
                else if (document.exitFullscreen) document.exitFullscreen().catch(() => {});
              }}
              title="Toggle Fullscreen"
              aria-label="Toggle Fullscreen"
              className="p-2 text-[#556270] dark:text-gray-300 hover:text-accent-text hover:bg-[#EAF0F5] dark:hover:bg-[#142640] rounded-lg transition-colors cursor-pointer"
            >
              <Maximize2 className="w-4 h-4" />
            </button>

            {/* Logout Button */}
            <button
              onClick={handleLogout}
              title="Exit Console & End Session"
              aria-label="Exit Console & End Session"
              className="p-2 text-[#556270] dark:text-gray-300 hover:text-crit hover:bg-[#EAF0F5] dark:hover:bg-[#142640] rounded-lg transition-colors cursor-pointer"
            >
              <LogOut className="w-4 h-4" />
            </button>
          </div>
        </div>
      </header>
  );
}
