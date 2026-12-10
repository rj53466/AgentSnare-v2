import { MapPin } from 'lucide-react';
import { DataIcon } from '../components/ui/DataIcon';
import { Card } from '../components/ui/Card';
import { Badge } from '../components/ui/Badge';
import { SectionHeading, PageContainer } from '../components/layout/PageContainer';
import { companyPrinciples, companyTimeline, teamMembers } from '../data/company';

export function About() {

  return (
    <PageContainer className="space-y-20">
      {/* Hero */}
      <div className="max-w-3xl mx-auto text-center space-y-6">
        <Badge variant="brand" size="md">Company & Philosophy</Badge>
        <h1 className="text-3xl sm:text-4xl lg:text-5xl font-extrabold text-slate-900 dark:text-white tracking-tight">
          Building deterministic infrastructure for mission-critical operations.
        </h1>
        <p className="text-base sm:text-lg text-slate-600 dark:text-slate-300 leading-relaxed">
          Orbital Systems was founded by distributed systems engineers who grew tired of fragile glue code, unpredictable tail latencies, and multi-hour post-mortems caused by non-deterministic failure modes.
        </p>
      </div>

      {/* Origin Story */}
      <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-8 md:p-12 text-left space-y-4 max-w-4xl mx-auto shadow-sm">
        <h2 className="text-2xl font-bold text-slate-900 dark:text-white">
          The Origin of Orbital
        </h2>
        <p className="text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
          Modern infrastructure architectures have accumulated immense complexity. To run a scalable application, teams frequently stack five different technologies: an API gateway, a message broker, an external consensus database, a workflow orchestrator, and an observability agent sidecar.
        </p>
        <p className="text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
          Each boundary between these systems introduces serialized network hops, divergent configuration formats, and compounding points of failure. In 2022, we set out to build a unified systems fabric where consensus, edge ingress, and stateful streaming execute deterministically inside a single, zero-dependency binary runtime.
        </p>
      </div>

      {/* Engineering Principles */}
      <div className="space-y-8 text-left">
        <SectionHeading
          badge="Foundations"
          title="Our Engineering Principles"
          description="The core tenets that guide every protocol design and line of code."
        />

        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          {companyPrinciples.map((p, i) => (
            <Card key={i} className="p-6 space-y-3">
              <div className="w-10 h-10 rounded-lg bg-slate-100 dark:bg-slate-800 flex items-center justify-center">
                <DataIcon name={p.icon} />
              </div>
              <h3 className="text-base font-bold text-slate-900 dark:text-white">
                {p.title}
              </h3>
              <p className="text-xs sm:text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
                {p.description}
              </p>
            </Card>
          ))}
        </div>
      </div>

      {/* Milestones Timeline */}
      <div className="space-y-8 text-left max-w-3xl mx-auto">
        <div className="border-b border-slate-200 dark:border-slate-800 pb-4">
          <h3 className="text-2xl font-bold text-slate-900 dark:text-white">
            Platform Evolution Timeline
          </h3>
          <p className="text-sm text-slate-600 dark:text-slate-400">From research prototype to enterprise infrastructure</p>
        </div>

        <div className="relative border-l border-slate-200 dark:border-slate-800 ml-4 space-y-8 pl-6">
          {companyTimeline.map((item, idx) => (
            <div key={idx} className="relative space-y-1">
              <div className="absolute -left-[31px] top-1.5 w-3 h-3 rounded-full bg-blue-600 border-4 border-white dark:border-slate-950" />
              <div className="flex items-center gap-2">
                <span className="font-mono text-xs font-bold text-blue-600 dark:text-blue-400">
                  {item.year}
                </span>
                <span className="text-xs text-slate-600 dark:text-slate-400">•</span>
                <span className="text-sm font-bold text-slate-900 dark:text-white">
                  {item.title}
                </span>
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                {item.description}
              </p>
            </div>
          ))}
        </div>
      </div>

      {/* Fictional Leadership Team */}
      <div className="space-y-8 text-left">
        <SectionHeading
          badge="Team"
          title="Fictional Technical Leadership"
          description="Spearheading distributed systems research and compiler optimizations."
        />

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-6">
          {teamMembers.map((member, i) => (
            <Card key={i} className="p-6 space-y-4 text-center">
              <div className="w-16 h-16 rounded-full bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-950 font-bold text-lg flex items-center justify-center mx-auto">
                {member.imagePlaceholder}
              </div>
              <div>
                <h4 className="text-base font-bold text-slate-900 dark:text-white">
                  {member.name}
                </h4>
                <p className="text-xs text-blue-600 dark:text-blue-400 font-medium mt-0.5">
                  {member.role}
                </p>
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                {member.background}
              </p>
            </Card>
          ))}
        </div>
      </div>

      {/* Engineering Hubs / Contact Regions */}
      <div className="rounded-2xl bg-slate-50 dark:bg-slate-900/60 border border-slate-200 dark:border-slate-800 p-8 text-left space-y-6">
        <div className="border-b border-slate-200 dark:border-slate-800 pb-3">
          <h3 className="text-lg font-bold text-slate-900 dark:text-white">
            Distributed Engineering Hubs
          </h3>
          <p className="text-xs text-slate-600 dark:text-slate-400">Global presence supporting 24/7 mission-critical operations</p>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 text-xs">
          <div className="p-3 rounded-lg bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700">
            <div className="font-bold text-slate-900 dark:text-white flex items-center gap-1.5">
              <MapPin className="w-3.5 h-3.5 text-blue-600 dark:text-blue-400" />
              San Francisco, CA
            </div>
            <div className="text-[11px] text-slate-600 dark:text-slate-400 mt-1">Americas Architecture Hub</div>
          </div>

          <div className="p-3 rounded-lg bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700">
            <div className="font-bold text-slate-900 dark:text-white flex items-center gap-1.5">
              <MapPin className="w-3.5 h-3.5 text-emerald-700 dark:text-emerald-400" />
              Zurich, Switzerland
            </div>
            <div className="text-[11px] text-slate-600 dark:text-slate-400 mt-1">Systems & Kernel Engineering</div>
          </div>

          <div className="p-3 rounded-lg bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700">
            <div className="font-bold text-slate-900 dark:text-white flex items-center gap-1.5">
              <MapPin className="w-3.5 h-3.5 text-indigo-500" />
              Singapore
            </div>
            <div className="text-[11px] text-slate-600 dark:text-slate-400 mt-1">APAC Network Operations</div>
          </div>

          <div className="p-3 rounded-lg bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700">
            <div className="font-bold text-slate-900 dark:text-white flex items-center gap-1.5">
              <MapPin className="w-3.5 h-3.5 text-amber-500" />
              Tokyo, Japan
            </div>
            <div className="text-[11px] text-slate-600 dark:text-slate-400 mt-1">Platform Reliability & Support</div>
          </div>
        </div>
      </div>
    </PageContainer>
  );
}
