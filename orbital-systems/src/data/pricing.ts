import { PricingPlan } from '../types';

export const pricingPlansData: PricingPlan[] = [
  {
    id: 'developer',
    name: 'Developer',
    tagline: 'For individual engineers, prototypes, and open research.',
    monthlyPrice: 0,
    annualPrice: 0,
    ctaText: 'Deploy Community Edition',
    popular: false,
    features: [
      'Up to 3 active cluster nodes',
      'Single-region deployment',
      'Community gRPC & CLI tooling',
      '14-day telemetry retention in Insight',
      'Self-hosted standalone binary',
      'Standard community support forums',
    ],
    quotas: {
      clusters: '1 Cluster (3 Nodes)',
      throughput: '100,000 req / day',
      retention: '14 Days',
      support: 'Community Forums & Docs',
    },
  },
  {
    id: 'growth',
    name: 'Growth',
    badge: 'Most Popular',
    tagline: 'For scaling engineering teams running production services.',
    monthlyPrice: 490,
    annualPrice: 390,
    ctaText: 'Start 30-Day Proof of Concept',
    popular: true,
    features: [
      'Up to 25 cluster nodes across 3 regions',
      'Automated multi-region quorum failover',
      'Orbital Flow distributed saga state machine',
      'Edge ingress proxy with custom Wasm filters',
      '90-day high-cardinality telemetry retention',
      'Standard business hours SLA (4h response)',
      'Automated TLS certificate renewal',
      'Role-based access control & SAML SSO',
    ],
    quotas: {
      clusters: 'Up to 5 Clusters (25 Nodes)',
      throughput: '50 Million events / day',
      retention: '90 Days',
      support: 'Business Hours SLA (4h)',
    },
  },
  {
    id: 'enterprise',
    name: 'Enterprise',
    badge: 'Custom Architecture',
    tagline: 'For mission-critical digital operations requiring dedicated VPCs and guarantees.',
    monthlyPrice: null,
    annualPrice: null,
    ctaText: 'Speak with Platform Architects',
    popular: false,
    features: [
      'Unlimited cluster nodes & global topologies',
      'Sub-millisecond dispatch SLA guarantee',
      'Custom hardware accelerator & NUMA scheduling',
      'Dedicated VPC peering & on-premise air-gapped support',
      'Unlimited telemetry cold-storage archiving',
      '24/7/365 dedicated engineering escalation desk',
      'Hardware Security Module (HSM) key isolation',
      'Custom security audits & compliance reports',
    ],
    quotas: {
      clusters: 'Unlimited Global Topologies',
      throughput: 'Unmetered Line-Rate',
      retention: 'Custom / Unlimited Archiving',
      support: '24/7/365 Dedicated SLA (15 min)',
    },
  },
];

export const featureComparisonMatrix = [
  {
    category: 'Distributed Orchestration',
    items: [
      { name: 'Deterministic Raft Consensus Engine', dev: 'Standard', growth: 'Enhanced', ent: 'Ultra-Low Latency' },
      { name: 'Sub-millisecond Workload Dispatch', dev: 'No', growth: 'Yes', ent: 'Guaranteed SLA' },
      { name: 'Multi-Region Quorum Rebalancing', dev: 'Manual', growth: 'Automated', ent: 'Automated + Dedicated' },
      { name: 'Topology & NUMA Aware Scheduling', dev: 'No', growth: 'Basic', ent: 'Full Custom' },
    ],
  },
  {
    category: 'Edge Fabric & Ingress',
    items: [
      { name: 'Zero-Copy Ingress Proxy (Orbital Edge)', dev: 'Yes', growth: 'Yes', ent: 'Yes' },
      { name: 'HTTP/3 and QUIC Protocol Support', dev: 'Yes', growth: 'Yes', ent: 'Yes' },
      { name: 'WebAssembly (Wasm) Edge Filter Plugins', dev: 'No', growth: 'Yes', ent: 'Yes' },
      { name: 'Peak EWMA & Adaptive Circuit Breakers', dev: 'Basic', growth: 'Full', ent: 'Full + Custom Policies' },
    ],
  },
  {
    category: 'Event Streaming & Workflows',
    items: [
      { name: 'Exact-Once Distributed Sagas (Flow)', dev: 'Up to 1k active', growth: 'Up to 250k active', ent: 'Unlimited' },
      { name: 'Time-Travel Event Stream Replay', dev: 'No', growth: '7-Day Window', ent: 'Full History' },
      { name: 'Compensating Transaction Engine', dev: 'Yes', growth: 'Yes', ent: 'Yes' },
    ],
  },
  {
    category: 'Security & Governance',
    items: [
      { name: 'Mutual TLS (mTLS 1.3) Everywhere', dev: 'Yes', growth: 'Yes', ent: 'Yes' },
      { name: 'Automated Zero-Downtime Cert Rotation', dev: 'Manual', growth: 'Automated (1h)', ent: 'Automated (15m)' },
      { name: 'SAML / OIDC Single Sign-On', dev: 'No', growth: 'Yes', ent: 'Yes + Scim' },
      { name: 'Tamper-Evident State Audit Ledger', dev: 'Local', growth: 'Replicated', ent: 'Cryptographically Signed' },
    ],
  },
];

export const pricingFaq = [
  {
    question: 'How is pricing calculated for production clusters?',
    answer: 'Pricing is structured based on active node count and multi-region synchronization requirements. All node resources (CPU cores, RAM) within an enrolled cluster are covered under the plan without per-core penalties.',
  },
  {
    question: 'Can I self-host Orbital in an air-gapped or bare-metal environment?',
    answer: 'Yes! Orbital compiles into single statically linked binaries with zero cloud lock-in. Both Developer and Enterprise editions can be deployed on private physical servers or air-gapped data centers.',
  },
  {
    question: 'What is included in the 30-Day Proof of Concept?',
    answer: 'The PoC includes full access to all Growth and Enterprise features, cluster deployment templates, and direct access to a Orbital platform architect to validate latency and durability in your environment.',
  },
  {
    question: 'Are there charges for data transfer or ingress bandwidth?',
    answer: 'No. Orbital does not charge bandwidth or egress egress surcharges. You run the software on your own infrastructure or cloud accounts.',
  },
];
