import { ArrowRight, Sparkles } from 'lucide-react';
import { Link } from '../../context/RouterContext';

export function AnnouncementBar() {
  return (
    <aside
      aria-label="Announcement"
      className="bg-slate-900 text-slate-200 border-b border-slate-800 text-xs py-2 px-4 select-none relative z-30"
    >
      <div className="max-w-7xl mx-auto flex items-center justify-center gap-2.5 text-center flex-wrap">
        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-blue-500/20 text-blue-400 font-semibold border border-blue-500/30 text-[11px]">
          <Sparkles className="w-3 h-3" />
          <span>v2.8.0 Release</span>
        </span>
        <span className="text-slate-300">
          Sub-millisecond Raft dispatch engine and kernel io_uring proxy pipelines now available.
        </span>
        <Link
          to="/changelog"
          className="inline-flex items-center gap-1 font-medium text-blue-400 hover:text-blue-300 underline underline-offset-2 transition-colors ml-1"
        >
          <span>View Release Notes</span>
          <ArrowRight className="w-3 h-3" />
        </Link>
      </div>
    </aside>
  );
}
