
import { CheckCircle2, Clock } from 'lucide-react';
import { Badge } from '../components/ui/Badge';
import { Card } from '../components/ui/Card';

import { PageContainer } from '../components/layout/PageContainer';
import { statusComponentsData, statusIncidentsData } from '../data/status';
import { StatusComponent, IncidentRecord } from '../types';

export function Status() {
  // Generate 90 daily bars for the continuous uptime visualization
  const uptimeDays = Array.from({ length: 90 }, (_, i) => {
    const dayNumber = 90 - i;
    // Simulate one maintenance day in the past
    const isMaintenance = dayNumber === 11;
    const isDegraded = dayNumber === 31;
    return {
      day: dayNumber,
      status: isMaintenance ? 'maintenance' : isDegraded ? 'degraded' : 'operational',
      uptime: isMaintenance ? '99.98' : isDegraded ? '99.95' : '100.00',
    };
  });

  return (
    <PageContainer className="space-y-16">
      {/* Global Status Banner */}
      <div className="p-6 rounded-2xl bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-800 text-left flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div className="flex items-center gap-4">
          <div className="w-12 h-12 rounded-xl bg-emerald-500 text-white flex items-center justify-center flex-shrink-0">
            <CheckCircle2 className="w-7 h-7" />
          </div>
          <div>
            <h1 className="text-xl sm:text-2xl font-bold text-slate-900 dark:text-white">
              All Systems Operational
            </h1>
            <p className="text-xs text-slate-600 dark:text-slate-300 mt-0.5">
              Consensus rings, edge POPs, telemetry sinks, and control planes healthy.
            </p>
          </div>
        </div>

        <span className="text-xs font-mono text-slate-600 dark:text-slate-400">Live Telemetry</span>
      </div>

      {/* 90-Day Continuous History Strip */}
      <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 text-left space-y-4 shadow-sm">
        <div className="flex items-center justify-between text-xs">
          <span className="font-bold text-slate-900 dark:text-white">
            Overall Platform Uptime (90 Days)
          </span>
          <span className="font-mono text-emerald-700 dark:text-emerald-400 font-bold">
            99.998% Uptime
          </span>
        </div>

        {/* 90 bars */}
        <div className="flex items-center gap-1 overflow-x-auto py-2">
          {uptimeDays.map((bar, i) => (
            <div
              key={i}
              title={`Day ${bar.day}: ${bar.status} (${bar.uptime}%)`}
              className={`h-8 flex-1 min-w-[3px] rounded-sm transition-opacity hover:opacity-75 ${
                bar.status === 'operational'
                  ? 'bg-emerald-500'
                  : bar.status === 'degraded'
                  ? 'bg-amber-500'
                  : 'bg-blue-500'
              }`}
            />
          ))}
        </div>

        <div className="flex items-center justify-between text-[11px] text-slate-600 dark:text-slate-400 font-mono">
          <span>90 days ago</span>
          <span>Today (100% operational)</span>
        </div>
      </div>

      {/* Subsystem Components Status Table */}
      <div className="space-y-6 text-left">
        <div className="border-b border-slate-200 dark:border-slate-800 pb-3 flex items-center justify-between">
          <div>
            <h2 className="text-xl font-bold text-slate-900 dark:text-white">
              Subsystem Health Matrix
            </h2>
            <p className="text-xs text-slate-600 dark:text-slate-400">Live operational telemetry across global POPs</p>
          </div>
          <Badge variant="brand" size="sm">{statusComponentsData.length} of {statusComponentsData.length} Operational</Badge>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 overflow-hidden bg-white dark:bg-slate-900">
          <div className="divide-y divide-slate-100 dark:divide-slate-800">
            {statusComponentsData.map((comp: StatusComponent, idx: number) => (
              <div
                key={idx}
                className="p-4 sm:p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors"
              >
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    <span className="font-bold text-sm text-slate-900 dark:text-white">
                      {comp.name}
                    </span>
                    <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-400">
                      {comp.group}
                    </span>
                  </div>
                </div>

                <div className="flex items-center gap-6 text-xs">
                  <div className="text-right">
                    <span className="font-mono text-slate-600 dark:text-slate-400 text-[11px] block">Latency</span>
                    <span className="font-mono font-bold text-slate-900 dark:text-white">{comp.latencyMs}ms</span>
                  </div>
                  <div className="text-right">
                    <span className="font-mono text-slate-600 dark:text-slate-400 text-[11px] block">90d Uptime</span>
                    <span className="font-mono font-bold text-emerald-700 dark:text-emerald-400">{comp.uptime90d}%</span>
                  </div>
                  <Badge variant="success" size="sm">
                    {comp.status}
                  </Badge>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Incident History & Maintenance Log */}
      <div className="space-y-6 text-left max-w-4xl mx-auto">
        <div className="border-b border-slate-200 dark:border-slate-800 pb-3">
          <h2 className="text-xl font-bold text-slate-900 dark:text-white">
            Past Incidents & Scheduled Maintenance
          </h2>
        </div>

        <div className="space-y-4">
          {statusIncidentsData.map((inc: IncidentRecord) => (
            <Card key={inc.id} className="p-6 space-y-4">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-100 dark:border-slate-800 pb-3">
                <div className="flex items-center gap-2">
                  <Badge variant={inc.impact === 'Minor' ? 'warning' : 'neutral'} size="sm">
                    {inc.status.toUpperCase()}
                  </Badge>
                  <h3 className="font-bold text-sm sm:text-base text-slate-900 dark:text-white">
                    {inc.title}
                  </h3>
                </div>
                <div className="text-xs font-mono text-slate-600 dark:text-slate-400 flex items-center gap-1.5">
                  <Clock className="w-3.5 h-3.5" />
                  <span>{inc.date}</span>
                </div>
              </div>

              <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                {inc.summary}
              </p>

              <div className="space-y-3 text-xs text-slate-600 dark:text-slate-300">
                {inc.updates.map((upd: { time: string; text: string }, uIdx: number) => (
                  <div key={uIdx} className="space-y-0.5">
                    <div className="flex items-center gap-2 font-mono text-[11px]">
                      <span className="text-slate-600 dark:text-slate-400 font-semibold">{upd.time}</span>
                    </div>
                    <p className="leading-relaxed pl-2 border-l-2 border-slate-200 dark:border-slate-700">
                      {upd.text}
                    </p>
                  </div>
                ))}
              </div>
            </Card>
          ))}
        </div>
      </div>
    </PageContainer>
  );
}
