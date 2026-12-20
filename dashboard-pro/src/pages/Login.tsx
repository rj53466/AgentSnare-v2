import React from 'react';
import { Activity, Unlock, Sun, Moon, Key, Code } from 'lucide-react';
import type { Ctx } from '../hooks/useApp';

export default function Login(c: Ctx) {
  const { mfaSetupRequired, setMfaSetupRequired, usernameInput, setUsernameInput, passwordInput, setPasswordInput, totpInput, setTotpInput, qrCodeData, setQrCodeData, setupSuccessMsg, authError, authLoading, themeMode, toggleTheme, handleLogin, handleSetup } = c;
  return (
      <div className={`${themeMode === 'dark' ? 'dark' : ''} min-h-screen bg-[#EEF2F6] dark:bg-[#08101F] flex flex-col justify-center items-center p-6 relative antialiased transition-colors duration-200 `}>
        {/* Top-Right Theme Toggle */}
        <div className="absolute top-6 right-6">
          <button
            onClick={toggleTheme}
            className="flex items-center space-x-2 px-3 py-1.5 rounded-lg text-xs font-semibold bg-white dark:bg-[#112038] text-[#556270] dark:text-gray-200 hover:text-accent-text dark:hover:text-accent-text transition-all border border-[#D9E0E8] dark:border-[#27405F] shadow-xs cursor-pointer"
          >
            {themeMode === 'dark' ? (
              <>
                <Sun className="w-4 h-4 text-warn" />
                <span>Light</span>
              </>
            ) : (
              <>
                <Moon className="w-4 h-4 text-accent-text" />
                <span>Dark</span>
              </>
            )}
          </button>
        </div>

        {/* Ambient Decorative Glows */}
        <div className="absolute top-1/4 left-1/2 -translate-x-1/2 -translate-y-1/2 w-96 h-96 bg-accent/10 dark:bg-accent/15 rounded-full blur-3xl pointer-events-none" />
        <div className="absolute bottom-1/4 left-1/3 w-80 h-80 bg-ok/10 dark:bg-ok/15 rounded-full blur-3xl pointer-events-none" />

        <div className="w-full max-w-md bg-white dark:bg-[#0F1B30] rounded-2xl p-8 border border-[#D9E0E8] dark:border-[#1E3350] shadow-2xl relative z-10 space-y-6">
          {/* Brand Header */}
          <div className="flex flex-col items-center text-center">
            <div className="relative w-12 h-12 flex items-center justify-center mb-3">
              <svg viewBox="0 0 40 40" className="w-12 h-12 drop-shadow-md" fill="none">
                <path d="M20 4L34 12V28L20 36L6 28V12L20 4Z" fill="#0E7490" />
                <path d="M20 4L34 12L20 20L6 12L20 4Z" fill="#22B8CF" />
                <path d="M20 20V36L6 28V12L20 20Z" fill="#0B5A70" />
                <path d="M20 20L34 12V28L20 36V20Z" fill="#0E8FA8" />
              </svg>
            </div>
            <h1 className="text-xl font-bold tracking-tight text-[#343a40] dark:text-white flex items-center gap-2">
              AgentSnare
              <span className="text-xs font-semibold px-2 py-0.5 rounded-md bg-accent/15 text-accent-text border border-accent/30">
                Ops Console
              </span>
            </h1>
            <p className="text-xs text-muted dark:text-muted mt-1">
              Cybersecurity Deception &amp; Threat Intelligence Cockpit
            </p>
          </div>

          {/* Form Router */}
          {mfaSetupRequired === null ? (
            <div className="text-center text-xs text-muted py-6 animate-pulse">
              Inspecting cryptographic security configuration…
            </div>
          ) : mfaSetupRequired ? (
            /* First-Time Setup Flow */
            qrCodeData ? (
              <div className="space-y-4 flex flex-col items-center">
                <div className="bg-ok/10 border border-ok/30 text-ok text-xs p-3 rounded-lg text-center font-medium">
                  {setupSuccessMsg || 'Admin enrolled successfully!'}
                </div>
                <div className="bg-white p-3 rounded-xl shadow-inner border border-gray-200">
                  <img src={qrCodeData} alt="TOTP QR Code" className="w-48 h-48" />
                </div>
                <p className="text-xs text-[#556270] dark:text-gray-300 text-center">
                  Scan this QR code with <strong>Microsoft Authenticator</strong> or Google Authenticator.
                </p>
                <button
                  onClick={() => {
                    setQrCodeData('');
                    setMfaSetupRequired(false);
                  }}
                  className="w-full py-2.5 bg-accent hover:bg-accent-hover text-white rounded-xl text-xs font-semibold transition-colors cursor-pointer shadow-sm"
                >
                  Done! Proceed to Login
                </button>
              </div>
            ) : (
              <form onSubmit={handleSetup} className="space-y-3.5">
                <div className="p-3 bg-accent/10 border border-accent/25 rounded-lg text-xs text-accent-text">
                  <strong>Initial MFA Setup:</strong> Create the master admin account and register with your authenticator app.
                </div>
                <div>
                  <label className="text-[11px] font-semibold text-[#556270] dark:text-gray-300 uppercase tracking-wider block mb-1">
                    Admin Username
                  </label>
                  <input
                    type="text"
                    required
                    value={usernameInput}
                    onChange={(e) => setUsernameInput(e.target.value)}
                    placeholder="e.g. secops-admin"
                    className="w-full px-3.5 py-2.5 bg-[#F3F6F9] dark:bg-[#0A1322] border border-[#D9E0E8] dark:border-[#1E3350] rounded-xl text-xs text-[#343a40] dark:text-white placeholder-[#64748B] focus:outline-none focus:ring-2 focus:ring-accent/40"
                  />
                </div>
                <div>
                  <label className="text-[11px] font-semibold text-[#556270] dark:text-gray-300 uppercase tracking-wider block mb-1">
                    Master Password (min 8 chars)
                  </label>
                  <input
                    type="password"
                    required
                    value={passwordInput}
                    onChange={(e) => setPasswordInput(e.target.value)}
                    placeholder="••••••••••••"
                    className="w-full px-3.5 py-2.5 bg-[#F3F6F9] dark:bg-[#0A1322] border border-[#D9E0E8] dark:border-[#1E3350] rounded-xl text-xs text-[#343a40] dark:text-white placeholder-[#64748B] focus:outline-none focus:ring-2 focus:ring-accent/40"
                  />
                </div>
                {authError && <div className="text-xs text-crit text-center font-medium">{authError}</div>}
                <button
                  type="submit"
                  disabled={authLoading}
                  className="w-full py-2.5 bg-accent hover:bg-accent-hover text-white rounded-xl text-xs font-semibold transition-colors cursor-pointer shadow-sm flex items-center justify-center gap-2"
                >
                  <Key className="w-4 h-4" />
                  {authLoading ? 'Generating QR Code…' : 'Generate MFA Enrollment'}
                </button>
              </form>
            )
          ) : (
            /* Standard MFA Login Flow */
            <form onSubmit={handleLogin} className="space-y-3.5">
              <div>
                <label className="text-[11px] font-semibold text-[#556270] dark:text-gray-300 uppercase tracking-wider block mb-1">
                  Operator Username
                </label>
                <input
                  type="text"
                  required
                  value={usernameInput}
                  onChange={(e) => setUsernameInput(e.target.value)}
                  placeholder="Username"
                  className="w-full px-3.5 py-2.5 bg-[#F3F6F9] dark:bg-[#0A1322] border border-[#D9E0E8] dark:border-[#1E3350] rounded-xl text-xs text-[#343a40] dark:text-white placeholder-[#64748B] focus:outline-none focus:ring-2 focus:ring-accent/40"
                />
              </div>
              <div>
                <label className="text-[11px] font-semibold text-[#556270] dark:text-gray-300 uppercase tracking-wider block mb-1">
                  Master Password
                </label>
                <input
                  type="password"
                  required
                  value={passwordInput}
                  onChange={(e) => setPasswordInput(e.target.value)}
                  placeholder="••••••••••••"
                  className="w-full px-3.5 py-2.5 bg-[#F3F6F9] dark:bg-[#0A1322] border border-[#D9E0E8] dark:border-[#1E3350] rounded-xl text-xs text-[#343a40] dark:text-white placeholder-[#64748B] focus:outline-none focus:ring-2 focus:ring-accent/40"
                />
              </div>
              <div>
                <label className="text-[11px] font-semibold text-[#556270] dark:text-gray-300 uppercase tracking-wider block mb-1">
                  Authenticator Code (6 Digits)
                </label>
                <input
                  type="text"
                  required
                  maxLength={6}
                  value={totpInput}
                  onChange={(e) => setTotpInput(e.target.value)}
                  placeholder="000 000"
                  className="w-full px-3.5 py-2.5 bg-[#F3F6F9] dark:bg-[#0A1322] border border-[#D9E0E8] dark:border-[#1E3350] rounded-xl text-xs text-[#343a40] dark:text-white placeholder-[#64748B] focus:outline-none focus:ring-2 focus:ring-accent/40 font-mono tracking-widest text-center text-sm"
                />
              </div>
              {authError && <div className="text-xs text-crit text-center font-medium">{authError}</div>}
              <button
                type="submit"
                disabled={authLoading}
                className="w-full py-2.5 bg-accent hover:bg-accent-hover text-white rounded-xl text-xs font-semibold transition-colors cursor-pointer shadow-sm flex items-center justify-center gap-2"
              >
                <Unlock className="w-4 h-4" />
                {authLoading ? 'Verifying Credentials…' : 'Unlock Deception Console'}
              </button>
            </form>
          )}

          <div className="pt-4 border-t border-[#D9E0E8] dark:border-[#1E3350] text-center text-[11px] text-muted dark:text-muted flex items-center justify-center gap-1.5">
            <Activity className="w-3.5 h-3.5 text-ok" />
            <span>AgentSnare L7 Autonomous Deception</span>
          </div>
        </div>
      </div>
  );
}
