import { StatusComponent, IncidentRecord } from '../types';

export const statusComponentsData: StatusComponent[] = [
  {
    name: 'Core Consensus & Raft Mesh (US-East)',
    group: 'Core Infrastructure',
    status: 'operational',
    uptime90d: 99.998,
    latencyMs: 0.82,
  },
  {
    name: 'Core Consensus & Raft Mesh (EU-Central)',
    group: 'Core Infrastructure',
    status: 'operational',
    uptime90d: 99.995,
    latencyMs: 1.05,
  },
  {
    name: 'Orbital Flow Ingest Pipeline',
    group: 'Core Infrastructure',
    status: 'operational',
    uptime90d: 99.992,
    latencyMs: 1.84,
  },
  {
    name: 'Edge Ingress & TLS Fabric (Americas)',
    group: 'Edge & Network',
    status: 'operational',
    uptime90d: 99.999,
    latencyMs: 0.18,
  },
  {
    name: 'Edge Ingress & TLS Fabric (Europe & APAC)',
    group: 'Edge & Network',
    status: 'operational',
    uptime90d: 99.997,
    latencyMs: 0.22,
  },
  {
    name: 'Dynamic Routing Control Plane',
    group: 'Edge & Network',
    status: 'operational',
    uptime90d: 99.994,
    latencyMs: 0.95,
  },
  {
    name: 'Control Plane API & Auth Authority',
    group: 'Control Plane',
    status: 'operational',
    uptime90d: 99.991,
    latencyMs: 2.10,
  },
  {
    name: 'Insight Telemetry & OTLP Pipeline',
    group: 'Control Plane',
    status: 'operational',
    uptime90d: 99.989,
    latencyMs: 3.45,
  },
];

export const statusIncidentsData: IncidentRecord[] = [
  {
    id: 'inc-2026-09-08',
    date: 'September 8, 2026',
    title: 'Scheduled Maintenance: Edge Mesh Kernel Upgrades (EU-Central)',
    status: 'Completed',
    impact: 'Maintenance',
    summary: 'Routine kernel security patches and io_uring buffer tuning applied to EU-Central edge ingress nodes. Traffic was transparently diverted to adjacent nodes with zero dropped connections.',
    updates: [
      { time: '02:00 UTC', text: 'Drain initiated on target edge cluster nodes. Traffic safely routed to secondary pool.' },
      { time: '02:22 UTC', text: 'Kernel upgrade and configuration verification complete.' },
      { time: '02:30 UTC', text: 'Nodes returned to active rotation. Latency and error rates normal.' },
    ],
  },
  {
    id: 'inc-2026-08-19',
    date: 'August 19, 2026',
    title: 'Elevated Dispatch Latency in US-East-1b Subnet',
    status: 'Resolved',
    impact: 'Minor',
    summary: 'Upstream datacenter network fiber degradation resulted in elevated P99 dispatch latency (up to 4.2ms) for a subset of workloads in US-East-1b.',
    updates: [
      { time: '14:12 UTC', text: 'Automated health monitors detected latency elevation; traffic steering policies automatically shifted new workload placement to US-East-1a and 1c.' },
      { time: '14:38 UTC', text: 'Upstream network provider stabilized fiber path. Latency metrics normalized below 1.2ms.' },
      { time: '15:00 UTC', text: 'Incident resolved. No data loss or consensus quorum disruption occurred.' },
    ],
  },
  {
    id: 'inc-2026-07-29',
    date: 'July 29, 2026',
    title: 'Planned Storage Compaction Engine Upgrade',
    status: 'Completed',
    impact: 'Maintenance',
    summary: 'Zero-downtime rolling update to the LSM-Tree log compaction engine deployed across all global production clusters.',
    updates: [
      { time: '04:00 UTC', text: 'Rolling deployment began on staging and follower nodes.' },
      { time: '04:45 UTC', text: 'Leader handoff executed seamlessly in < 150ms per cluster.' },
      { time: '05:10 UTC', text: 'All nodes running v2.7.2 with verified snapshot checksums.' },
    ],
  },
];
