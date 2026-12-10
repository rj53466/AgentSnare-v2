import { Network, ArrowRight, CheckCircle2, AlertCircle, TrendingUp } from 'lucide-react';
import { DataIcon } from '../components/ui/DataIcon';
import { Link } from '../context/RouterContext';
import { Button } from '../components/ui/Button';
import { Card } from '../components/ui/Card';
import { Badge } from '../components/ui/Badge';
import { SectionHeading, PageContainer } from '../components/layout/PageContainer';
import { solutionsData } from '../data/solutions';

export function Solutions() {

  return (
    <PageContainer className="space-y-16">
      <SectionHeading
        level={1}
        badge="Enterprise Solutions"
        title="Engineered for real-world operational challenges."
        description="Structured problem-to-outcome blueprints for organizations running high-concurrency, latency-critical digital systems."
      />

      <div className="space-y-12">
        {solutionsData.map((sol) => (
          <Card
            key={sol.id}
            id={`solution-${sol.id}`}
            className="p-8 md:p-10 space-y-8 text-left"
          >
            {/* Header */}
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-slate-100 dark:border-slate-800 pb-6">
              <div className="flex items-center gap-3">
                <div className="w-12 h-12 rounded-xl bg-slate-100 dark:bg-slate-800 flex items-center justify-center">
                  <DataIcon name={sol.icon} />
                </div>
                <div>
                  <h3 className="text-2xl font-bold text-slate-900 dark:text-white">
                    {sol.title}
                  </h3>
                  <Badge variant="brand" size="sm" className="mt-0.5">{sol.badge}</Badge>
                </div>
              </div>

              {/* Key Metrics */}
              <div className="flex items-center gap-3">
                {sol.keyMetrics.map((km, i) => (
                  <div key={i} className="px-3 py-1.5 rounded-lg bg-slate-50 dark:bg-slate-800/80 border border-slate-200 dark:border-slate-700 text-center">
                    <div className="text-[10px] uppercase font-semibold text-slate-600 dark:text-slate-400">{km.label}</div>
                    <div className="text-sm font-extrabold font-mono text-slate-900 dark:text-white">{km.value}</div>
                  </div>
                ))}
              </div>
            </div>

            {/* Problem -> Approach -> Outcome Grid */}
            <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
              {/* Problem */}
              <div className="p-5 rounded-xl bg-rose-50/50 dark:bg-rose-950/20 border border-rose-200/60 dark:border-rose-900/40 space-y-2">
                <div className="flex items-center gap-1.5 text-xs font-bold uppercase tracking-wider text-rose-700 dark:text-rose-400">
                  <AlertCircle className="w-4 h-4" />
                  <span>The Problem</span>
                </div>
                <p className="text-xs sm:text-sm text-slate-700 dark:text-slate-300 leading-relaxed">
                  {sol.problem}
                </p>
              </div>

              {/* Approach */}
              <div className="p-5 rounded-xl bg-blue-50/50 dark:bg-blue-950/20 border border-blue-200/60 dark:border-blue-900/40 space-y-2">
                <div className="flex items-center gap-1.5 text-xs font-bold uppercase tracking-wider text-blue-700 dark:text-blue-400">
                  <Network className="w-4 h-4" />
                  <span>Orbital Approach</span>
                </div>
                <p className="text-xs sm:text-sm text-slate-700 dark:text-slate-300 leading-relaxed">
                  {sol.approach}
                </p>
              </div>

              {/* Outcome */}
              <div className="p-5 rounded-xl bg-emerald-50/50 dark:bg-emerald-950/20 border border-emerald-200/60 dark:border-emerald-900/40 space-y-2">
                <div className="flex items-center gap-1.5 text-xs font-bold uppercase tracking-wider text-emerald-700 dark:text-emerald-400">
                  <TrendingUp className="w-4 h-4" />
                  <span>Measured Outcome</span>
                </div>
                <p className="text-xs sm:text-sm text-slate-700 dark:text-slate-300 leading-relaxed">
                  {sol.outcome}
                </p>
              </div>
            </div>

            {/* Solution Features & Topology Path */}
            <div className="pt-2 border-t border-slate-100 dark:border-slate-800 grid grid-cols-1 lg:grid-cols-12 gap-6 items-center">
              <div className="lg:col-span-8 space-y-2">
                <div className="text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400">
                  Included Architectural Capabilities
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs text-slate-700 dark:text-slate-300">
                  {sol.features.map((feat, idx) => (
                    <div key={idx} className="flex items-start gap-2">
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-700 dark:text-emerald-400 mt-0.5 flex-shrink-0" />
                      <span>{feat}</span>
                    </div>
                  ))}
                </div>
              </div>

              <div className="lg:col-span-4 flex flex-col items-start lg:items-end justify-center">
                <div className="text-[11px] text-slate-600 dark:text-slate-400 font-mono mb-2">
                  Architecture Flow: {sol.sampleArchitecture}
                </div>
                <Link to="/contact">
                  <Button size="sm" rightIcon={<ArrowRight className="w-3.5 h-3.5" />}>
                    Discuss Solution Architecture
                  </Button>
                </Link>
              </div>
            </div>
          </Card>
        ))}
      </div>
    </PageContainer>
  );
}
