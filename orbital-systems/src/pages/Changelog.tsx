import { useState } from 'react';
import { Calendar, Sparkles, Bug, AlertTriangle } from 'lucide-react';
import { Badge } from '../components/ui/Badge';
import { Card } from '../components/ui/Card';
import { Tabs } from '../components/ui/Tabs';
import { SectionHeading, PageContainer } from '../components/layout/PageContainer';
import { changelogData } from '../data/changelog';
import { ChangelogRelease } from '../types';

export function Changelog() {
  const [selectedBadge, setSelectedBadge] = useState<string>('All');

  const badges = ['All', 'Major', 'Minor', 'Patch', 'Security'];

  const filteredReleases = changelogData.filter((rel: ChangelogRelease) => {
    if (selectedBadge === 'All') return true;
    return rel.badge.toLowerCase() === selectedBadge.toLowerCase();
  });

  return (
    <PageContainer className="space-y-16">
      <SectionHeading
        level={1}
        badge="Platform Releases"
        title="Continuous systems evolution."
        description="Transparent release notes, compiler benchmarks, protocol updates, and vulnerability patches for the Orbital software suite."
      />

      {/* Filter Tabs */}
      <Tabs
        variant="bar"
        className="justify-center border-none pb-0"
        activeTab={selectedBadge}
        onChange={(id) => setSelectedBadge(id as typeof selectedBadge)}
        tabs={badges.map((b) => ({ id: b, label: b }))}
      />

      {/* Timeline of Releases */}
      <div className="max-w-4xl mx-auto space-y-10 text-left">
        {filteredReleases.map((rel: ChangelogRelease) => (
          <Card key={rel.version} className="p-8 space-y-6">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-100 dark:border-slate-800 pb-4">
              <div className="flex items-center gap-3">
                <span className="font-mono text-2xl font-extrabold text-slate-900 dark:text-white">
                  {rel.version}
                </span>
                <Badge
                  variant={
                    rel.badge === 'Major'
                      ? 'brand'
                      : rel.badge === 'Security'
                      ? 'warning'
                      : 'neutral'
                  }
                  size="sm"
                >
                  {rel.badge}
                </Badge>
              </div>

              <div className="flex items-center gap-2 text-xs font-mono text-slate-600 dark:text-slate-400">
                <Calendar className="w-3.5 h-3.5" />
                <span>{rel.date}</span>
              </div>
            </div>

            <p className="text-sm text-slate-700 dark:text-slate-300 leading-relaxed font-medium">
              {rel.summary}
            </p>

            {/* Highlights */}
            {rel.highlights && rel.highlights.length > 0 && (
              <div className="space-y-2">
                <div className="flex items-center gap-2">
                  <Sparkles className="w-4 h-4 text-blue-600 dark:text-blue-400" />
                  <h4 className="text-xs font-bold uppercase tracking-wider text-slate-700 dark:text-slate-300">
                    Key Architectural Capabilities
                  </h4>
                </div>
                <ul className="space-y-1.5 pl-6 list-disc text-xs sm:text-sm text-slate-600 dark:text-slate-300">
                  {rel.highlights.map((item: string, iIdx: number) => (
                    <li key={iIdx} className="leading-relaxed">
                      {item}
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {/* Breaking Changes */}
            {rel.breakingChanges && rel.breakingChanges.length > 0 && (
              <div className="space-y-2">
                <div className="flex items-center gap-2">
                  <AlertTriangle className="w-4 h-4 text-rose-600 dark:text-rose-400" />
                  <h4 className="text-xs font-bold uppercase tracking-wider text-rose-600 dark:text-rose-400">
                    Breaking Invariants & Deprecations
                  </h4>
                </div>
                <ul className="space-y-1.5 pl-6 list-disc text-xs sm:text-sm text-slate-600 dark:text-slate-300">
                  {rel.breakingChanges.map((item: string, iIdx: number) => (
                    <li key={iIdx} className="leading-relaxed">
                      {item}
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {/* Fixes */}
            {rel.fixes && rel.fixes.length > 0 && (
              <div className="space-y-2">
                <div className="flex items-center gap-2">
                  <Bug className="w-4 h-4 text-emerald-700 dark:text-emerald-400" />
                  <h4 className="text-xs font-bold uppercase tracking-wider text-slate-700 dark:text-slate-300">
                    Resolved Issues & Hardening
                  </h4>
                </div>
                <ul className="space-y-1.5 pl-6 list-disc text-xs sm:text-sm text-slate-600 dark:text-slate-300">
                  {rel.fixes.map((item: string, iIdx: number) => (
                    <li key={iIdx} className="leading-relaxed">
                      {item}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </Card>
        ))}
      </div>
    </PageContainer>
  );
}
