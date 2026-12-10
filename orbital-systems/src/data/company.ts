import { CareerRole } from '../types';

export const companyPrinciples = [
  {
    title: 'Determinism Above Magic',
    description: 'We believe distributed systems should behave predictably under pressure. Ambiguity and hidden heuristics lead to catastrophic outages; deterministic state machines guarantee reproducible results.',
    icon: 'ShieldCheck',
  },
  {
    title: 'Zero Unnecessary Abstraction',
    description: 'Every layer of the stack must justify its overhead. We compile to lean, static binaries that execute with microsecond efficiency rather than layering bulky runtimes on top of runtimes.',
    icon: 'Terminal',
  },
  {
    title: 'Defense in Depth by Default',
    description: 'Security is not a checkbox added after deployment. Mutual TLS 1.3, cryptographic workload identities, and memory-safe implementations are embedded directly into every core protocol.',
    icon: 'Lock',
  },
  {
    title: 'Operator Empathy',
    description: 'Engineers who carry pagers deserve tools that fail gracefully, provide immediate root-cause diagnostics, and never mask underlying network realities behind opaque facades.',
    icon: 'HeartHandshake',
  },
];

export const companyTimeline = [
  {
    year: '2022',
    title: 'Foundations of Deterministic Scheduling',
    description: 'Founded by distributed systems engineers seeking to eliminate cascading failures in high-concurrency financial settlement pipelines.',
  },
  {
    year: '2023',
    title: 'Orbital Core v1.0 & Raft Engine',
    description: 'Shipped first production-ready Raft consensus engine delivering verified sub-2ms workload dispatch across 100+ node topologies.',
  },
  {
    year: '2024',
    title: 'Edge Ingress & Wasm Acceleration',
    description: 'Introduced Orbital Edge, achieving 180µs median proxy overhead with zero-copy io_uring socket pipelines.',
  },
  {
    year: '2025',
    title: 'Orbital Flow & Observability Mesh',
    description: 'Launched exact-once event streaming workflows and zero-overhead eBPF telemetry across multi-cloud deployments.',
  },
  {
    year: '2026',
    title: 'Global Mesh v2.8 & Multi-Region Quorum',
    description: 'Unveiled automated multi-region quorum failover and developer-first platform tooling powering over 10M events per second.',
  },
];

export const teamMembers = [
  {
    name: 'Dr. Elena Rostova',
    role: 'Co-Founder & Chief Architect',
    background: 'Former Distributed Systems Researcher; authored consensus optimizations and deterministic scheduling models.',
    imagePlaceholder: 'ER',
  },
  {
    name: 'Marcus Vance',
    role: 'Co-Founder & Head of Systems',
    background: 'Previously led infrastructure platform engineering for high-throughput trading networks and kernel networking.',
    imagePlaceholder: 'MV',
  },
  {
    name: 'Aria Chen',
    role: 'VP of Engineering',
    background: 'Specializes in high-durability storage systems, LSM-tree compaction, and zero-loss write-ahead logging.',
    imagePlaceholder: 'AC',
  },
  {
    name: 'Siddharth Patel',
    role: 'Director of Developer Platform',
    background: 'Veteran open-source maintainer focused on developer tooling, API ergonomics, and deterministic CI/CD workflows.',
    imagePlaceholder: 'SP',
  },
];

export const careerRolesData: CareerRole[] = [
  {
    id: 'staff-distributed-systems',
    title: 'Staff Distributed Systems Engineer',
    department: 'Distributed Systems',
    location: 'Remote (US/EU/APAC) or San Francisco Hub',
    type: 'Full-Time',
    experience: '7+ years',
    description: 'Lead the architecture and optimization of our Raft-based consensus protocol, zero-loss replication log, and topology-aware scheduling engine.',
    responsibilities: [
      'Design and benchmark high-throughput consensus protocols capable of surviving Byzantine failures and network partitions.',
      'Optimize write-ahead logging and memory-mapped LSM storage backends for sub-millisecond tail latencies.',
      'Author deterministic chaos testing harnesses simulating arbitrary packet drops, clock drift, and host restarts.',
      'Collaborate directly with enterprise platform architects on mission-critical deployments.',
    ],
    requirements: [
      'Deep fluency in systems programming (Go, Rust, or modern C++).',
      'Production experience with distributed consensus algorithms (Raft, Paxos, Multi-Paxos).',
      'Solid grasp of Linux kernel primitives: epoll, io_uring, memory barriers, and NUMA architecture.',
      'Track record of debugging complex race conditions and state machine edge cases.',
    ],
  },
  {
    id: 'principal-edge-runtime',
    title: 'Principal Edge Runtime Engineer',
    department: 'Edge & Network',
    location: 'Zurich / Remote (EU)',
    type: 'Full-Time',
    experience: '8+ years',
    description: 'Drive the evolution of Orbital Edge—our zero-copy programmable proxy fabric operating at line-rate network speeds.',
    responsibilities: [
      'Implement zero-copy buffer management and asynchronous I/O architectures utilizing io_uring and eBPF.',
      'Enhance our embedded WebAssembly (Wasm) runtime for programmable header manipulation with microsecond budgets.',
      'Benchmark and harden TLS 1.3 session resumption and cryptographic handshakes.',
      'Maintain protocol parsers for HTTP/1.1, HTTP/2, and HTTP/3 (QUIC).',
    ],
    requirements: [
      'Expert proficiency in Rust with a strong focus on unsafe auditing and zero-allocation pipelines.',
      'Exhaustive understanding of TCP, QUIC, TLS 1.3, and modern AEAD cipher implementations.',
      'Hands-on experience with kernel bypass techniques or high-throughput packet processing frameworks.',
      'Demonstrated commitment to memory safety and defensive software architecture.',
    ],
  },
  {
    id: 'senior-platform-architect',
    title: 'Senior Site Reliability Architect',
    department: 'Operations',
    location: 'San Francisco / Remote',
    type: 'Full-Time',
    experience: '5+ years',
    description: 'Design reference multi-region deployment topologies, automated failure recovery playbooks, and self-healing infrastructure automation.',
    responsibilities: [
      'Architect highly resilient reference architectures for customer deployments across hybrid and multi-cloud footprints.',
      'Build continuous chaos injection pipelines validating automated quorum failover under synthetic disaster scenarios.',
      'Analyze high-resolution telemetry time-series to identify upstream latency bottlenecks and performance regressions.',
      'Contribute to public architecture guides and enterprise operational blueprints.',
    ],
    requirements: [
      'Extensive background in managing large-scale 24/7 mission-critical distributed systems.',
      'Deep working knowledge of Linux system administration, networking, and DNS failover strategies.',
      'Experience with infrastructure as code, declarative configuration, and container orchestration.',
      'Clear, empathetic technical communication skills.',
    ],
  },
  {
    id: 'dev-advocate-systems',
    title: 'Staff Developer Advocate — Systems & Cloud',
    department: 'Developer Experience',
    location: 'Remote (Worldwide)',
    type: 'Full-Time',
    experience: '4+ years',
    description: 'Bridge the engineering core with the global community through high-caliber technical guides, SDK tutorials, and open architecture workshops.',
    responsibilities: [
      'Create in-depth technical articles, architecture deep-dives, and reproducible benchmarking suites.',
      'Maintain official SDK examples across Go, TypeScript, Python, and Rust.',
      'Engage with systems engineers and platform architects to collect direct feedback on API design and documentation clarity.',
      'Present at systems engineering and infrastructure conferences.',
    ],
    requirements: [
      'Active background in software development or infrastructure engineering.',
      'Ability to write precise, compelling technical prose that respects senior engineering audiences.',
      'Experience building sample applications showcasing distributed architectures.',
      'Passion for developer ergonomics and clean documentation design.',
    ],
  },
];
