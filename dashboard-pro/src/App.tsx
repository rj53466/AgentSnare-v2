import { lazy, Suspense } from 'react';
import { useApp } from './hooks/useApp';
import Header from './components/Header';
import Sidebar from './components/Sidebar';
import Drawer from './components/Drawer';
import Login from './pages/Login';
import Dashboard from './pages/Dashboard';

const Sessions = lazy(() => import('./pages/Sessions'));
const Traps = lazy(() => import('./pages/Traps'));
const Quarantine = lazy(() => import('./pages/Quarantine'));
const Ladder = lazy(() => import('./pages/Ladder'));
const Siem = lazy(() => import('./pages/Siem'));
const LiveAttacks = lazy(() => import('./pages/LiveAttacks'));
const Attackers = lazy(() => import('./pages/Attackers'));
const Honeytokens = lazy(() => import('./pages/Honeytokens'));
const Sensors = lazy(() => import('./pages/Sensors'));
const Settings = lazy(() => import('./pages/Settings'));
const ProtectedSites = lazy(() => import('./pages/ProtectedSites'));
const Integrations = lazy(() => import('./pages/Integrations'));
const AlertRules = lazy(() => import('./pages/AlertRules'));
const Attribution = lazy(() => import('./pages/Attribution'));
const Analyst = lazy(() => import('./pages/Analyst'));
const Reports = lazy(() => import('./pages/Reports'));

export default function App() {
  const c = useApp();
  const { authed, sessionChecked, themeMode, sidebarOpen, setSidebarOpen, activeTab, api, incidents } = c;
  if (!authed && !sessionChecked) return null;
  if (!authed) return <Login {...c} />;
  return (
    <div className={`${themeMode === 'dark' ? 'dark' : ''} min-h-screen flex flex-col antialiased bg-[#EEF2F6] dark:bg-[#08101F] text-[#3B4757] dark:text-[#CBD5E1]`}>
      <a href="#main" className="skip-link">Skip to content</a>
      <Header {...c} />
      <div className="flex flex-1 relative">
        <Sidebar {...c} />
        {sidebarOpen && <div onClick={() => setSidebarOpen(false)} className="fixed inset-0 bg-black/40 z-20 lg:hidden" />}
        <main id="main" tabIndex={-1} className="flex-1 p-4 sm:p-6 lg:p-8 overflow-y-auto max-w-[1600px] w-full mx-auto">
          <h1 className="text-xl sm:text-2xl font-bold tracking-tight mb-6">{activeTab}</h1>
          <Suspense fallback={<p role="status" className="text-sm text-muted">Loading…</p>}>
          {activeTab === 'Overview' && <Dashboard {...c} />}
          {activeTab === 'Sessions' && <Sessions {...c} />}
          {activeTab === 'Cognitive Traps' && <Traps {...c} />}
          {activeTab === 'IP Quarantine' && <Quarantine {...c} />}
          {activeTab === 'Detection Ladder' && <Ladder {...c} />}
          {activeTab === 'Live Attacks' && <LiveAttacks {...c} />}
          {activeTab === 'Attackers' && <Attackers {...c} />}
          {activeTab === 'Honeytokens' && <Honeytokens {...c} />}
          {activeTab === 'Sensors' && <Sensors {...c} />}
          {activeTab === 'Settings' && <Settings {...c} />}
          {activeTab === 'SIEM Telemetry' && <Siem {...c} />}
          {activeTab === 'Protected Sites' && <ProtectedSites api={api} />}
          {activeTab === 'Reports' && <Reports api={api} incidents={incidents} />}
          {activeTab === 'AI Analyst' && <Analyst api={api} incidents={incidents} />}
          {activeTab === 'AI Attribution' && <Attribution api={api} />}
          {activeTab === 'Integrations' && <Integrations api={api} />}
          {activeTab === 'Alerts & Rules' && <AlertRules api={api} />}
          </Suspense>
        </main>
      </div>
      <Drawer {...c} />
    </div>
  );
}
