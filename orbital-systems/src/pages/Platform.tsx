import { useState } from 'react';
import {
  Network,
  Cpu,
  Radio,
  ShieldCheck,
  Server,
  Zap,
  Database,
  Lock,
  RefreshCw,
} from 'lucide-react';

import { Card } from '../components/ui/Card';
import { Badge } from '../components/ui/Badge';

import { SectionHeading, PageContainer } from '../components/layout/PageContainer';

export function Platform() {
  const [dataFlowStep, setDataFlowStep] = useState<number>(1);

  return (
    <PageContainer className="space-y-20">
      {/* Platform Hero */}
      <SectionHeading
        level={1}
        badge="Platform Architecture"
        title="Deterministic foundation for complex digital systems."
        description="A unified, low-overhead systems fabric engineered to replace fragmented brokers, bloated proxies, and fragile consensus engines."
      />

      {/* Layer Architecture Breakdown */}
      <div className="space-y-8 text-left">
        <div className="border-b border-slate-200 dark:border-slate-800 pb-4">
          <h3 className="text-2xl font-bold text-slate-900 dark:text-white">
            Four Architectural Tiers
          </h3>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
            Every incoming connection traverses cleanly isolated, verified subsystems.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
          <Card className="p-6 space-y-4">
            <div className="flex items-center justify-between">
              <div className="w-10 h-10 rounded-lg bg-emerald-50 dark:bg-emerald-950/60 text-emerald-700 dark:text-emerald-400 flex items-center justify-center">
                <Radio className="w-5 h-5" />
              </div>
              <span className="font-mono text-xs font-bold text-slate-600 dark:text-slate-400">TIER 1</span>
            </div>
            <div>
              <h4 className="text-base font-bold text-slate-900 dark:text-white">
                Edge Ingress & TLS
              </h4>
              <p className="text-xs font-mono text-slate-600 dark:text-slate-400 mt-0.5">Orbital Edge</p>
            </div>
            <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
              Zero-copy HTTP/3 & gRPC ingress gateway. Enforces mTLS 1.3, executes Wasm header policies, and resolves routes in O(1) time.
            </p>
            <div className="pt-2 border-t border-slate-100 dark:border-slate-800 text-[11px] font-mono text-slate-600 dark:text-slate-400">
              Median Overhead: &lt; 180µs
            </div>
          </Card>

          <Card className="p-6 space-y-4">
            <div className="flex items-center justify-between">
              <div className="w-10 h-10 rounded-lg bg-blue-50 dark:bg-blue-950/60 text-blue-600 dark:text-blue-400 flex items-center justify-center">
                <Network className="w-5 h-5" />
              </div>
              <span className="font-mono text-xs font-bold text-slate-600 dark:text-slate-400">TIER 2</span>
            </div>
            <div>
              <h4 className="text-base font-bold text-slate-900 dark:text-white">
                Nexus Dispatch Mesh
              </h4>
              <p className="text-xs font-mono text-slate-600 dark:text-slate-400 mt-0.5">Dynamic Interconnect</p>
            </div>
            <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
              Kernel-bypass socket communication using Linux io_uring. Manages node health heartbeats, topology routing, and socket pools.
            </p>
            <div className="pt-2 border-t border-slate-100 dark:border-slate-800 text-[11px] font-mono text-slate-600 dark:text-slate-400">
              Wire Protocol: gRPC / mTLS
            </div>
          </Card>

          <Card className="p-6 space-y-4">
            <div className="flex items-center justify-between">
              <div className="w-10 h-10 rounded-lg bg-indigo-50 dark:bg-indigo-950/60 text-indigo-600 dark:text-indigo-400 flex items-center justify-center">
                <Cpu className="w-5 h-5" />
              </div>
              <span className="font-mono text-xs font-bold text-slate-600 dark:text-slate-400">TIER 3</span>
            </div>
            <div>
              <h4 className="text-base font-bold text-slate-900 dark:text-white">
                Raft Consensus Machine
              </h4>
              <p className="text-xs font-mono text-slate-600 dark:text-slate-400 mt-0.5">Orbital Core</p>
            </div>
            <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
              Linearizable state transition engine. Replicates commits across majority quorum with automated leader re-election in &lt; 350ms.
            </p>
            <div className="pt-2 border-t border-slate-100 dark:border-slate-800 text-[11px] font-mono text-slate-600 dark:text-slate-400">
              Durability: 99.999%
            </div>
          </Card>

          <Card className="p-6 space-y-4">
            <div className="flex items-center justify-between">
              <div className="w-10 h-10 rounded-lg bg-amber-50 dark:bg-amber-950/60 text-amber-600 dark:text-amber-400 flex items-center justify-center">
                <Database className="w-5 h-5" />
              </div>
              <span className="font-mono text-xs font-bold text-slate-600 dark:text-slate-400">TIER 4</span>
            </div>
            <div>
              <h4 className="text-base font-bold text-slate-900 dark:text-white">
                LSM-Tree Journal & Sink
              </h4>
              <p className="text-xs font-mono text-slate-600 dark:text-slate-400 mt-0.5">Embedded Storage</p>
            </div>
            <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
              Zero external database. Synchronous write-ahead logging with memory-mapped immutable segment compaction and O_DIRECT persistence.
            </p>
            <div className="pt-2 border-t border-slate-100 dark:border-slate-800 text-[11px] font-mono text-slate-600 dark:text-slate-400">
              Artifact: Single Binary (38MB)
            </div>
          </Card>
        </div>
      </div>

      {/* Interactive Data Flow Simulation */}
      <div className="space-y-6 text-left">
        <div className="border-b border-slate-200 dark:border-slate-800 pb-4 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h3 className="text-2xl font-bold text-slate-900 dark:text-white">
              Deterministic Request Lifecycle
            </h3>
            <p className="text-sm text-slate-600 dark:text-slate-400">Click steps below to inspect exact packet execution</p>
          </div>
          <Badge variant="brand" size="sm">P99 Boundary: 1.18ms</Badge>
        </div>

        {/* Step Buttons */}
        <div className="grid grid-cols-1 sm:grid-cols-4 gap-3">
          {[
            { step: 1, label: '1. Ingress & TLS Handshake', time: '0.12ms' },
            { step: 2, label: '2. Radix Route & Wasm Filter', time: '0.04ms' },
            { step: 3, label: '3. Raft Log Quorum Commit', time: '0.68ms' },
            { step: 4, label: '4. State Apply & Acknowledgement', time: '0.34ms' },
          ].map((s) => {
            const isCurrent = dataFlowStep === s.step;
            return (
              <button
                key={s.step}
                type="button"
                onClick={() => setDataFlowStep(s.step)}
                className={`p-4 rounded-xl border text-left transition-all cursor-pointer ${
                  isCurrent
                    ? 'bg-blue-50 dark:bg-blue-950/50 border-blue-500 text-blue-950 dark:text-blue-100 shadow-sm'
                    : 'bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300 hover:border-slate-300'
                }`}
              >
                <div className="text-xs font-bold">{s.label}</div>
                <div className="text-[11px] font-mono text-slate-600 dark:text-slate-400 mt-1">Elapsed: {s.time}</div>
              </button>
            );
          })}
        </div>

        {/* Step Visualizer Card */}
        <Card className="p-6 !bg-slate-950 !text-slate-200 font-mono text-xs space-y-3">
          <div className="flex items-center justify-between text-slate-400 pb-2 border-b border-slate-800">
            <span>STAGE {dataFlowStep} OF 4</span>
            <span className="text-emerald-400">Zero Unbounded Queues</span>
          </div>

          {dataFlowStep === 1 && (
            <div className="space-y-2 font-sans">
              <h4 className="text-base font-bold text-white">Ingress & TLS 1.3 Termination</h4>
              <p className="text-xs text-slate-300">
                Connection arrives at the nearest Orbital Edge point of presence. The hardware crypto accelerator executes TLS 1.3 key exchange using Curve25519 and ChaCha20-Poly1305.
              </p>
              <div className="p-3 rounded bg-slate-900 border border-slate-800 font-mono text-[11px] text-slate-300">
                [NET] TCP handshake syn/ack: 0.12ms | ALPN: h2, h3 | Cipher: TLS_AES_256_GCM_SHA384
              </div>
            </div>
          )}

          {dataFlowStep === 2 && (
            <div className="space-y-2 font-sans">
              <h4 className="text-base font-bold text-white">Radix Route Evaluation & Wasm Policy</h4>
              <p className="text-xs text-slate-300">
                Path matched against prefix trees in O(1) cycles. Embedded WebAssembly bytecode validates request authorization tokens without blocking worker threads.
              </p>
              <div className="p-3 rounded bg-slate-900 border border-slate-800 font-mono text-[11px] text-slate-300">
                [WASM] Auth module executed (34 instructions, 2.1µs) | Route: /v2/orders -&gt; upstream_pool_a
              </div>
            </div>
          )}

          {dataFlowStep === 3 && (
            <div className="space-y-2 font-sans">
              <h4 className="text-base font-bold text-white">Raft Log Quorum Synchronization</h4>
              <p className="text-xs text-slate-300">
                The Raft leader writes the command to its synchronous append log and broadcasts AppendEntries to voting followers. Majority acknowledgment is reached in 0.68ms.
              </p>
              <div className="p-3 rounded bg-slate-900 border border-slate-800 font-mono text-[11px] text-slate-300">
                [RAFT] Log offset #1849205 | Voters: 3/3 committed | Quorum latency: 0.68ms
              </div>
            </div>
          )}

          {dataFlowStep === 4 && (
            <div className="space-y-2 font-sans">
              <h4 className="text-base font-bold text-white">State Apply & Monotonic Acknowledgement</h4>
              <p className="text-xs text-slate-300">
                The deterministic state machine applies the mutation, registers the workflow actor, and transmits HTTP 200/201 response back to the client.
              </p>
              <div className="p-3 rounded bg-slate-900 border border-slate-800 font-mono text-[11px] text-slate-300">
                [STATE] State version monotonically advanced to 42.1849205 | HTTP 201 Created dispatched
              </div>
            </div>
          )}
        </Card>
      </div>

      {/* Deployment Models */}
      <div className="space-y-8 text-left">
        <div className="border-b border-slate-200 dark:border-slate-800 pb-4">
          <h3 className="text-2xl font-bold text-slate-900 dark:text-white">
            Deployment Topologies
          </h3>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
            Run identically anywhere without vendor lock-in or proprietary hypervisors.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
          <Card className="p-6 space-y-3">
            <div className="w-10 h-10 rounded-lg bg-slate-100 dark:bg-slate-800 text-slate-800 dark:text-slate-200 flex items-center justify-center">
              <Server className="w-5 h-5" />
            </div>
            <h4 className="text-base font-bold text-slate-900 dark:text-white">
              Self-Hosted Bare Metal
            </h4>
            <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
              Direct execution on physical Linux hardware. Zero hypervisor overhead, full access to raw NVMe storage speeds and NUMA topology scheduling.
            </p>
            <div className="text-[11px] font-mono text-slate-600 dark:text-slate-400 pt-2 border-t border-slate-100 dark:border-slate-800">
              Ideal for low-latency fintech & telecom
            </div>
          </Card>

          <Card className="p-6 space-y-3">
            <div className="w-10 h-10 rounded-lg bg-slate-100 dark:bg-slate-800 text-slate-800 dark:text-slate-200 flex items-center justify-center">
              <Network className="w-5 h-5" />
            </div>
            <h4 className="text-base font-bold text-slate-900 dark:text-white">
              Private Cloud VPC Peering
            </h4>
            <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
              Deploy inside your own AWS, GCP, or Azure VPC subnets. All data remains strictly inside your cryptographic boundary without external egress.
            </p>
            <div className="text-[11px] font-mono text-slate-600 dark:text-slate-400 pt-2 border-t border-slate-100 dark:border-slate-800">
              Seamless Kubernetes & VM integration
            </div>
          </Card>

          <Card className="p-6 space-y-3">
            <div className="w-10 h-10 rounded-lg bg-slate-100 dark:bg-slate-800 text-slate-800 dark:text-slate-200 flex items-center justify-center">
              <RefreshCw className="w-5 h-5" />
            </div>
            <h4 className="text-base font-bold text-slate-900 dark:text-white">
              Geo-Distributed Hybrid Fabric
            </h4>
            <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
              Span on-premise datacenters with cloud regions under a single unified Raft consensus ring with topology-aware multi-region failover.
            </p>
            <div className="text-[11px] font-mono text-slate-600 dark:text-slate-400 pt-2 border-t border-slate-100 dark:border-slate-800">
              Continuous 99.999% uptime resilience
            </div>
          </Card>
        </div>
      </div>

      {/* Reliability & Fault Recovery Principles */}
      <div className="rounded-2xl bg-slate-900 text-white p-8 md:p-10 border border-slate-800 space-y-6 text-left">
        <h3 className="text-2xl font-bold">Reliability Principles by Design</h3>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6 text-xs text-slate-300 leading-relaxed">
          <div className="space-y-2">
            <div className="font-bold text-white text-sm flex items-center gap-1.5">
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
              Split-Brain Mitigation
            </div>
            <p>
              When a network partition occurs, only the majority partition can achieve quorum. Minority nodes automatically freeze write mutations, ensuring zero state corruption.
            </p>
          </div>
          <div className="space-y-2">
            <div className="font-bold text-white text-sm flex items-center gap-1.5">
              <Zap className="w-4 h-4 text-blue-400" />
              Sub-350ms Leader Election
            </div>
            <p>
              If a leader node terminates abruptly, follower randomized election timers fire within 300ms. A new leader is elected and accepting writes in under 350ms.
            </p>
          </div>
          <div className="space-y-2">
            <div className="font-bold text-white text-sm flex items-center gap-1.5">
              <Lock className="w-4 h-4 text-amber-400" />
              Cryptographic Invariants
            </div>
            <p>
              All state transitions are appended with SHA-256 Merkle hashes. Any node experiencing bit-rot or memory corruption fails verification and re-syncs from quorum.
            </p>
          </div>
        </div>
      </div>
    </PageContainer>
  );
}
