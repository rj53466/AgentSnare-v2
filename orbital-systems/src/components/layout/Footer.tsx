
import { Link } from '../../context/RouterContext';

export function Footer() {
  return (
    <footer className="bg-slate-950 text-slate-300 border-t border-slate-800 pt-16 pb-12 text-sm select-none">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        <div className="grid grid-cols-2 md:grid-cols-5 gap-8 lg:gap-12 pb-12 border-b border-slate-800/80">
          {/* Company Brand Column */}
          <div className="col-span-2 space-y-4">
            <Link to="/" className="flex items-center gap-2 text-white font-bold text-lg tracking-tight">
              <div className="w-7 h-7 rounded-md bg-white text-slate-950 flex items-center justify-center font-bold">
                <svg
                  className="w-4 h-4 text-current"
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
              <span>Orbital Systems</span>
            </Link>

            <p className="text-xs text-slate-400 max-w-sm leading-relaxed">
              Intelligent infrastructure for modern digital operations. Deterministic distributed orchestration, low-latency edge ingress, and zero-overhead observability.
            </p>

            {/* Fictional System Status Pill */}
            <div className="pt-2">
              <Link
                to="/status"
                className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-slate-900 border border-slate-800 text-xs hover:border-slate-700 transition-colors"
              >
                <span className="w-2 h-2 rounded-full bg-emerald-500 animate-pulse" />
                <span className="text-slate-300">All Systems Operational</span>
                <span className="text-slate-400 font-mono">99.994%</span>
              </Link>
            </div>
          </div>

          {/* Column 1: Products */}
          <div className="space-y-3">
            <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-100">
              Products
            </h4>
            <ul className="space-y-2 text-xs text-slate-400">
              <li>
                <Link to="/products/core" className="hover:text-white transition-colors">
                  Orbital Core
                </Link>
              </li>
              <li>
                <Link to="/products/flow" className="hover:text-white transition-colors">
                  Orbital Flow
                </Link>
              </li>
              <li>
                <Link to="/products/edge" className="hover:text-white transition-colors">
                  Orbital Edge
                </Link>
              </li>
              <li>
                <Link to="/products/insight" className="hover:text-white transition-colors">
                  Orbital Insight
                </Link>
              </li>
              <li>
                <Link to="/products" className="hover:text-white transition-colors font-medium text-slate-300">
                  Product Family Overview
                </Link>
              </li>
            </ul>
          </div>

          {/* Column 2: Solutions & Platform */}
          <div className="space-y-3">
            <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-100">
              Solutions
            </h4>
            <ul className="space-y-2 text-xs text-slate-400">
              <li>
                <Link to="/solutions" className="hover:text-white transition-colors">
                  Enterprise Operations
                </Link>
              </li>
              <li>
                <Link to="/solutions" className="hover:text-white transition-colors">
                  Developer Platforms
                </Link>
              </li>
              <li>
                <Link to="/solutions" className="hover:text-white transition-colors">
                  Digital Infrastructure
                </Link>
              </li>
              <li>
                <Link to="/solutions" className="hover:text-white transition-colors">
                  Security Engineering
                </Link>
              </li>
              <li>
                <Link to="/platform" className="hover:text-white transition-colors font-medium text-slate-300">
                  Platform Architecture
                </Link>
              </li>
              <li>
                <Link to="/pricing" className="hover:text-white transition-colors">
                  Plans & Pricing
                </Link>
              </li>
            </ul>
          </div>

          {/* Column 3: Developers & Company */}
          <div className="space-y-3">
            <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-100">
              Developers & Org
            </h4>
            <ul className="space-y-2 text-xs text-slate-400">
              <li>
                <Link to="/developers" className="hover:text-white transition-colors">
                  Developer Hub
                </Link>
              </li>
              <li>
                <Link to="/docs" className="hover:text-white transition-colors">
                  Documentation
                </Link>
              </li>
              <li>
                <Link to="/api-reference" className="hover:text-white transition-colors">
                  API Reference
                </Link>
              </li>
              <li>
                <Link to="/changelog" className="hover:text-white transition-colors">
                  Changelog & Releases
                </Link>
              </li>
              <li>
                <Link to="/about" className="hover:text-white transition-colors">
                  About Us
                </Link>
              </li>
              <li>
                <Link to="/security" className="hover:text-white transition-colors">
                  Security Philosophy
                </Link>
              </li>
              <li>
                <Link to="/careers" className="hover:text-white transition-colors flex items-center gap-1">
                  <span>Careers</span>
                  <span className="text-[10px] bg-blue-500/20 text-blue-400 px-1.5 py-0.2 rounded font-medium">Hiring</span>
                </Link>
              </li>
              <li>
                <Link to="/contact" className="hover:text-white transition-colors">
                  Contact & Sales
                </Link>
              </li>
            </ul>
          </div>
        </div>

        {/* Bottom Bar with Notice */}
        <div className="pt-8 flex flex-col md:flex-row items-center justify-between gap-4 text-xs text-slate-400">
          <div>
            &copy; {new Date().getFullYear()} Orbital Systems Inc. All rights reserved.
          </div>
          <div className="text-center md:text-right max-w-lg text-[11px] text-slate-400">
            Orbital Systems is a fictional technology enterprise specification. All architectures, benchmarks, and data models are self-contained demonstration parameters.
          </div>
        </div>
      </div>
    </footer>
  );
}
