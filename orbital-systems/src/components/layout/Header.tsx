import { useEffect, useState } from 'react';
import {
  Menu,
  X,
  ChevronDown,
  Cpu,
  GitFork,
  Radio,
  LineChart,
  BookOpen,
  Code2,
  Activity,
} from 'lucide-react';
import { Link, useRouter } from '../../context/RouterContext';
import { Button } from '../ui/Button';

const productMenu = [
  { to: '/products/core', icon: Cpu, tone: 'text-blue-600 dark:text-blue-400', name: 'Orbital Core', blurb: 'Raft consensus & deterministic scheduling' },
  { to: '/products/flow', icon: GitFork, tone: 'text-indigo-600 dark:text-indigo-400', name: 'Orbital Flow', blurb: 'Exact-once streaming & saga workflows' },
  { to: '/products/edge', icon: Radio, tone: 'text-emerald-700 dark:text-emerald-400', name: 'Orbital Edge', blurb: 'Zero-copy TLS 1.3 ingress proxy fabric' },
  { to: '/products/insight', icon: LineChart, tone: 'text-amber-600 dark:text-amber-400', name: 'Orbital Insight', blurb: 'Zero-overhead telemetry & metrics mesh' },
];

const devMenu = [
  { to: '/developers', icon: Code2, label: 'Developer Portal' },
  { to: '/docs', icon: BookOpen, label: 'Documentation' },
  { to: '/api-reference', icon: Cpu, label: 'API Reference' },
  { to: '/changelog', icon: Activity, label: 'Changelog' },
];

const navLinks = [
  { to: '/solutions', label: 'Solutions' },
  { to: '/platform', label: 'Platform' },
  { to: '/pricing', label: 'Pricing' },
];

const mobileLinks = [
  { to: '/products', label: 'All Products' },
  { to: '/solutions', label: 'Solutions' },
  { to: '/platform', label: 'Platform' },
  { to: '/pricing', label: 'Pricing' },
  { to: '/developers', label: 'Developers' },
  { to: '/docs', label: 'Documentation' },
  { to: '/api-reference', label: 'API Reference' },
  { to: '/changelog', label: 'Changelog' },
  { to: '/about', label: 'About' },
  { to: '/security', label: 'Security' },
  { to: '/careers', label: 'Careers' },
];

const navLinkClasses =
  'px-3 py-2 rounded-lg hover:text-slate-900 hover:bg-slate-100 dark:hover:text-white dark:hover:bg-slate-900 transition-colors';
const activeClasses = 'text-slate-900 dark:text-white font-semibold';
// ponytail: CSS hover/focus-within replaces the old productsOpen/devOpen useState pair.
// focus-within keeps the menus reachable by keyboard.
const menuPanelClasses =
  'absolute top-full left-0 p-2 bg-white dark:bg-slate-900 rounded-xl border border-slate-200 dark:border-slate-800 shadow-xl z-50 hidden group-hover:block group-focus-within:block';

export function Header() {
  const { path } = useRouter();
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  // Close mobile menu on route change
  useEffect(() => setMobileMenuOpen(false), [path]);

  return (
    <header className="sticky top-0 z-40 w-full bg-white/95 dark:bg-slate-950/95 backdrop-blur-md border-b border-slate-200/80 dark:border-slate-800/80 transition-colors">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between">
        {/* Brand Logo */}
        <Link
          to="/"
          id="header-brand-logo"
          className="flex items-center gap-2.5 text-slate-900 dark:text-white font-bold text-lg tracking-tight group cursor-pointer"
        >
          <div className="w-8 h-8 rounded-lg bg-slate-900 dark:bg-white text-white dark:text-slate-900 flex items-center justify-center shadow-sm group-hover:scale-105 transition-transform">
            <svg
              className="w-5 h-5 text-current"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2.2"
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <polygon points="12 2 2 7 12 12 22 7 12 2" />
              <polyline points="2 17 12 22 22 17" />
              <polyline points="2 12 12 17 22 12" />
            </svg>
          </div>
          <span className="font-semibold text-base tracking-tight">Orbital</span>
          <span className="text-xs font-mono px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-400 font-normal">
            SYSTEMS
          </span>
        </Link>

        {/* Desktop Navigation */}
        <nav className="hidden md:flex items-center space-x-1 lg:space-x-2 text-sm font-medium text-slate-600 dark:text-slate-300">
          {/* Products Dropdown */}
          <div className="relative group">
            <Link
              to="/products"
              className={`flex items-center gap-1 ${navLinkClasses} ${
                path.startsWith('/products') ? activeClasses : ''
              }`}
            >
              <span>Products</span>
              <ChevronDown className="w-4 h-4 text-slate-600 dark:text-slate-400" />
            </Link>

            <div className={`${menuPanelClasses} w-80`}>
              <div className="text-[11px] font-semibold text-slate-600 dark:text-slate-400 uppercase tracking-wider px-3 py-1.5">
                Product Family
              </div>
              {productMenu.map(({ to, icon: Icon, tone, name, blurb }) => (
                <Link
                  key={to}
                  to={to}
                  className="flex items-start gap-3 p-2.5 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-800/70 transition-colors"
                >
                  <Icon className={`w-5 h-5 mt-0.5 ${tone}`} />
                  <div>
                    <div className="text-sm font-semibold text-slate-900 dark:text-white">{name}</div>
                    <div className="text-xs text-slate-600 dark:text-slate-400">{blurb}</div>
                  </div>
                </Link>
              ))}
            </div>
          </div>

          {navLinks.map(({ to, label }) => (
            <Link key={to} to={to} className={`${navLinkClasses} ${path === to ? activeClasses : ''}`}>
              {label}
            </Link>
          ))}

          {/* Developers Dropdown */}
          <div className="relative group">
            <Link
              to="/developers"
              className={`flex items-center gap-1 ${navLinkClasses} ${
                path.startsWith('/dev') || path.startsWith('/doc') || path.startsWith('/api-')
                  ? activeClasses
                  : ''
              }`}
            >
              <span>Developers</span>
              <ChevronDown className="w-4 h-4 text-slate-600 dark:text-slate-400" />
            </Link>

            <div className={`${menuPanelClasses} w-64`}>
              {devMenu.map(({ to, icon: Icon, label }) => (
                <Link
                  key={to}
                  to={to}
                  className="flex items-center gap-2.5 p-2 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-800/70 transition-colors text-sm"
                >
                  <Icon className="w-4 h-4 text-slate-600 dark:text-slate-400" />
                  <span>{label}</span>
                </Link>
              ))}
            </div>
          </div>

          <Link to="/about" className={`${navLinkClasses} ${path === '/about' ? activeClasses : ''}`}>
            Company
          </Link>

          {/* Status Indicator */}
          <Link
            to="/status"
            className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-medium text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-900 transition-colors ml-1"
          >
            <span className="relative flex h-2 w-2">
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75" />
              <span className="relative inline-flex rounded-full h-2 w-2 bg-emerald-500" />
            </span>
            <span>Status</span>
          </Link>
        </nav>

        {/* Right CTA Actions */}
        <div className="hidden sm:flex items-center gap-2.5">
          <Link to="/login" id="header-sign-in-link">
            <Button variant="ghost" size="sm">
              Sign In
            </Button>
          </Link>

          <Link to="/contact" id="header-contact-link">
            <Button variant="primary" size="sm">
              Get Started
            </Button>
          </Link>
        </div>

        {/* Mobile Hamburger Button */}
        <div className="flex md:hidden items-center gap-2">
          <button
            onClick={() => setMobileMenuOpen(!mobileMenuOpen)}
            type="button"
            aria-label={mobileMenuOpen ? 'Close menu' : 'Open menu'}
            className="p-2 rounded-lg text-slate-600 hover:text-slate-900 hover:bg-slate-100 dark:text-slate-300 dark:hover:text-white dark:hover:bg-slate-800 transition-colors cursor-pointer"
          >
            {mobileMenuOpen ? <X className="w-6 h-6" /> : <Menu className="w-6 h-6" />}
          </button>
        </div>
      </div>

      {/* Mobile Menu Drawer */}
      {mobileMenuOpen && (
        <div className="md:hidden border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-950 px-4 pt-2 pb-6 space-y-3 animate-in fade-in duration-150">
          <div className="grid grid-cols-2 gap-2 text-sm font-medium pt-2 border-b border-slate-100 dark:border-slate-800 pb-3">
            {mobileLinks.map(({ to, label }) => (
              <Link key={to} to={to} className="p-2 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-800">
                {label}
              </Link>
            ))}
            <Link
              to="/status"
              className="p-2 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-800 flex items-center gap-1.5"
            >
              <span className="w-2 h-2 rounded-full bg-emerald-500 inline-block" />
              <span>System Status</span>
            </Link>
          </div>

          <div className="pt-2 flex flex-col gap-2">
            <Link to="/login" className="w-full">
              <Button variant="outline" className="w-full">
                Sign In
              </Button>
            </Link>
            <Link to="/contact" className="w-full">
              <Button variant="primary" className="w-full">
                Get Started with Orbital
              </Button>
            </Link>
          </div>
        </div>
      )}
    </header>
  );
}
