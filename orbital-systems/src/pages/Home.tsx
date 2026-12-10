import { useState } from 'react';
import { ArrowRight, Terminal, CheckCircle2 } from 'lucide-react';
import { DataIcon } from '../components/ui/DataIcon';
import { Link } from '../context/RouterContext';
import { Button } from '../components/ui/Button';
import { Card } from '../components/ui/Card';
import { CodeBlock } from '../components/ui/CodeBlock';
import { Badge } from '../components/ui/Badge';
import { SectionHeading } from '../components/layout/PageContainer';
import { productsData } from '../data/products';

export function Home() {
  const [activeCodeLang, setActiveCodeLang] = useState<'go' | 'typescript' | 'cli'>('go');
  const [activeLayer, setActiveLayer] = useState<number>(1);

  const sampleCode = {
    go: `package main

import (
	"context"
	"log"
	"github.com/orbitalsystems/orbital-go/cluster"
)

func main() {
	// Connect to local or remote cluster quorum
	c, err := cluster.NewClient(cluster.Config{
		Endpoints: []string{"core-node-1.internal:8443", "core-node-2.internal:8443"},
		ClusterID: "nx-prod-east-01",
	})
	if err != nil {
		log.Fatalf("Quorum connection failed: %v", err)
	}
	defer c.Close()

	// Submit task with deterministic Raft-committed ordering
	task, err := c.SubmitWorkload(context.Background(), cluster.WorkloadSpec{
		Name:         "ledger-settlement",
		Replicas:     3,
		QuorumPolicy: cluster.StrictLeaderMajority,
	})

	log.Printf("Workload committed at consensus index %d", task.ConsensusIndex)
}`,
    typescript: `import { OrbitalFlow } from '@orbitalsystems/flow-sdk';

const flow = new OrbitalFlow({
  endpoint: 'flow.internal.orbital:443',
  apiKey: process.env.ORBITAL_API_KEY,
});

// Coordinate multi-step distributed saga with exact-once semantics
const saga = flow.defineWorkflow('payment-authorization', { timeoutMs: 5000 });

saga
  .step('verify-balance', async (ctx) => ctx.callService('ledger', '/balance'))
  .step('hold-funds', async (ctx, prev) => ctx.callService('payment', '/hold', prev))
  .compensate('hold-funds', async (ctx, prev) => ctx.callService('payment', '/release', prev));

await flow.register(saga);
console.log('Saga registered successfully with automated rollback');`,
    cli: `# Verify cluster consensus and active member topologies
orbital cluster status --verbose

# Deploy an edge-routed workload with automated failover
orbital workload deploy -f ./deployments/billing-api.yaml

# Stream live distributed traces across edge and core
orbital telemetry trace --follow --service="billing-api"`,
  };

  return (
    <div className="space-y-24 md:space-y-32 pb-20">
      {/* Hero Section */}
      <section className="relative pt-12 md:pt-20 pb-12 overflow-hidden">
        {/* Subtle geometric background grid */}
        <div className="absolute inset-0 bg-[linear-gradient(to_right,#e2e8f0_1px,transparent_1px),linear-gradient(to_bottom,#e2e8f0_1px,transparent_1px)] dark:bg-[linear-gradient(to_right,#1e293b_1px,transparent_1px),linear-gradient(to_bottom,#1e293b_1px,transparent_1px)] bg-[size:4rem_4rem] [mask-image:radial-gradient(ellipse_60%_50%_at_50%_0%,#000_70%,transparent_100%)] opacity-40 -z-10" />

        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 text-center">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-slate-100 dark:bg-slate-800/80 border border-slate-200 dark:border-slate-700 text-xs font-semibold text-slate-700 dark:text-slate-300 mb-6">
            <span className="w-2 h-2 rounded-full bg-blue-600" />
            <span>Deterministic Infrastructure Platform</span>
          </div>

          <h1 className="text-4xl sm:text-5xl lg:text-6xl font-extrabold tracking-tight text-slate-900 dark:text-white max-w-4xl mx-auto leading-[1.15]">
            Infrastructure for systems that cannot afford guesswork.
          </h1>

          <p className="mt-6 text-base sm:text-lg lg:text-xl text-slate-600 dark:text-slate-300 max-w-2xl mx-auto leading-relaxed">
            Orbital Systems unifies distributed consensus, line-rate edge routing, and stateful workflow execution into a single, deterministic runtime built for high-concurrency operations.
          </p>

          <div className="mt-8 flex flex-col sm:flex-row items-center justify-center gap-3">
            <Link to="/platform" id="hero-cta-platform">
              <Button size="lg" rightIcon={<ArrowRight className="w-4 h-4" />}>
                Explore Platform Architecture
              </Button>
            </Link>
            <Link to="/docs" id="hero-cta-docs">
              <Button size="lg" variant="outline">
                Read Documentation
              </Button>
            </Link>
          </div>

          {/* Interactive Cluster Topology Preview Visualizer */}
          <div className="mt-14 max-w-5xl mx-auto rounded-2xl border border-slate-200 dark:border-slate-800 bg-white/80 dark:bg-slate-900/90 shadow-2xl p-6 backdrop-blur-md text-left">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between pb-4 border-b border-slate-200 dark:border-slate-800 gap-2">
              <div className="flex items-center gap-3">
                <div className="flex items-center gap-1.5">
                  <span className="w-3 h-3 rounded-full bg-emerald-500 inline-block animate-pulse" />
                  <span className="text-xs font-mono font-semibold text-slate-900 dark:text-white">
                    QUORUM ACTIVE
                  </span>
                </div>
                <span className="text-xs text-slate-600 dark:text-slate-400 font-mono">
                  Cluster ID: nx-east-prod (Term 42)
                </span>
              </div>
              <div className="flex items-center gap-2 text-xs font-mono text-slate-600 dark:text-slate-400">
                <span>Dispatch P99: 0.84ms</span>
                <span>•</span>
                <span>Throughput: 142,500 ops/s</span>
              </div>
            </div>

            {/* Architecture Node Grid */}
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4 py-6">
              <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-700/60 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400">
                    Leader Node
                  </span>
                  <Badge variant="success" size="sm">VOTING</Badge>
                </div>
                <div className="font-mono text-sm font-bold text-slate-900 dark:text-white">
                  core-leader-01
                </div>
                <div className="text-xs text-slate-600 dark:text-slate-400 flex justify-between pt-2 border-t border-slate-200 dark:border-slate-700">
                  <span>Commit Index</span>
                  <span className="font-mono text-slate-800 dark:text-slate-200 font-semibold">1,849,204</span>
                </div>
              </div>

              <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-700/60 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400">
                    Follower Node A
                  </span>
                  <Badge variant="neutral" size="sm">SYNCHRONIZED</Badge>
                </div>
                <div className="font-mono text-sm font-bold text-slate-900 dark:text-white">
                  core-follower-02
                </div>
                <div className="text-xs text-slate-600 dark:text-slate-400 flex justify-between pt-2 border-t border-slate-200 dark:border-slate-700">
                  <span>Replication Delta</span>
                  <span className="font-mono text-emerald-700 dark:text-emerald-400 font-semibold">0 ms (0 logs)</span>
                </div>
              </div>

              <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-700/60 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400">
                    Edge Ingress Mesh
                  </span>
                  <Badge variant="brand" size="sm">TLS 1.3 0-RTT</Badge>
                </div>
                <div className="font-mono text-sm font-bold text-slate-900 dark:text-white">
                  edge-proxy-fabric
                </div>
                <div className="text-xs text-slate-600 dark:text-slate-400 flex justify-between pt-2 border-t border-slate-200 dark:border-slate-700">
                  <span>Active Connections</span>
                  <span className="font-mono text-slate-800 dark:text-slate-200 font-semibold">48,210 conns</span>
                </div>
              </div>
            </div>

            <div className="pt-3 border-t border-slate-200 dark:border-slate-800 flex items-center text-xs text-slate-600 dark:text-slate-400">
              <span className="flex items-center gap-1.5">
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-700 dark:text-emerald-400" />
                Zero uncommitted state transitions detected
              </span>
            </div>
          </div>
        </div>
      </section>

      {/* Protocol Interoperability Strip */}
      <section className="border-y border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-900/40 py-8">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
          <p className="text-center text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400 mb-6">
            Engineered to integrate seamlessly with open enterprise standards & protocols
          </p>
          <div className="grid grid-cols-2 sm:grid-cols-4 md:grid-cols-7 gap-6 text-center text-xs font-mono font-medium text-slate-600 dark:text-slate-400 items-center justify-center">
            <div className="p-2 rounded-lg bg-white dark:bg-slate-800/80 border border-slate-200 dark:border-slate-700">
              Kubernetes CRD
            </div>
            <div className="p-2 rounded-lg bg-white dark:bg-slate-800/80 border border-slate-200 dark:border-slate-700">
              OpenTelemetry
            </div>
            <div className="p-2 rounded-lg bg-white dark:bg-slate-800/80 border border-slate-200 dark:border-slate-700">
              gRPC / HTTP2
            </div>
            <div className="p-2 rounded-lg bg-white dark:bg-slate-800/80 border border-slate-200 dark:border-slate-700">
              Linux eBPF
            </div>
            <div className="p-2 rounded-lg bg-white dark:bg-slate-800/80 border border-slate-200 dark:border-slate-700">
              Prometheus
            </div>
            <div className="p-2 rounded-lg bg-white dark:bg-slate-800/80 border border-slate-200 dark:border-slate-700">
              SPIFFE / mTLS
            </div>
            <div className="p-2 rounded-lg bg-white dark:bg-slate-800/80 border border-slate-200 dark:border-slate-700">
              WebAssembly
            </div>
          </div>
        </div>
      </section>

      {/* Product Family Overview Cards */}
      <section className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        <SectionHeading
          badge="Product Suite"
          title="Engineered for mission-critical digital operations."
          description="Four coordinated systems providing orchestration, event flow, edge connectivity, and real-time operational telemetry."
        />

        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          {Object.values(productsData).map((product) => {

            return (
              <Card key={product.id} className="p-6 flex flex-col justify-between">
                <div className="space-y-4">
                  <div className="flex items-center justify-between">
                    <div className="w-10 h-10 rounded-lg bg-slate-100 dark:bg-slate-800 flex items-center justify-center">
                      <DataIcon name={product.icon} />
                    </div>
                    <Badge variant="neutral" size="sm">{product.category}</Badge>
                  </div>

                  <div>
                    <h3 className="text-xl font-bold text-slate-900 dark:text-white">
                      {product.name}
                    </h3>
                    <p className="text-xs font-mono text-slate-600 dark:text-slate-400 mt-0.5">
                      {product.tagline}
                    </p>
                  </div>

                  <p className="text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
                    {product.shortDescription}
                  </p>

                  <div className="grid grid-cols-2 gap-2 pt-2 border-t border-slate-100 dark:border-slate-800 text-xs">
                    {product.metrics.slice(0, 2).map((m, i) => (
                      <div key={i} className="p-2 rounded bg-slate-50 dark:bg-slate-800/50">
                        <div className="text-[11px] text-slate-600 dark:text-slate-400">{m.label}</div>
                        <div className="font-mono font-bold text-slate-900 dark:text-white text-sm">{m.value}</div>
                      </div>
                    ))}
                  </div>
                </div>

                <div className="pt-6">
                  <Link to={`/products/${product.id}`} className="w-full">
                    <Button variant="outline" size="sm" className="w-full" rightIcon={<ArrowRight className="w-4 h-4" />}>
                      Explore {product.name}
                    </Button>
                  </Link>
                </div>
              </Card>
            );
          })}
        </div>
      </section>

      {/* Deep Platform Architecture Layer Breakdown */}
      <section className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        <SectionHeading
          badge="Architecture"
          title="Layered for deterministic convergence."
          description="From boundary ingress to quorum consensus, each tier is isolated, independently verifiable, and compiled to lean static artifacts."
        />

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
          {/* Layer Selector */}
          <div className="lg:col-span-5 space-y-3">
            {[
              {
                id: 1,
                title: 'Layer 1: Edge Ingress & TLS Termination',
                summary: 'Terminates TLS 1.3 with 0-RTT session resumption in under 1.1ms. Routes inbound requests via Peak EWMA load balancing.',
                badge: 'Median 180µs',
              },
              {
                id: 2,
                title: 'Layer 2: Nexus Dispatch & Routing Fabric',
                summary: 'Coordinates service discovery and inter-cluster routing using zero-copy io_uring socket pipelines.',
                badge: 'Zero-Copy',
              },
              {
                id: 3,
                title: 'Layer 3: Raft Consensus State Machine',
                summary: 'Enforces linearizable state order and automated leader election with sub-350ms failover recovery.',
                badge: '99.999% Durability',
              },
              {
                id: 4,
                title: 'Layer 4: LSM-Tree Storage & WAL Journal',
                summary: 'Synchronous write-ahead log commits state mutations directly to disk prior to quorum confirmation.',
                badge: 'Zero External DB',
              },
            ].map((layer) => {
              const isSelected = activeLayer === layer.id;
              return (
                <div
                  key={layer.id}
                  onClick={() => setActiveLayer(layer.id)}
                  className={`p-5 rounded-xl border transition-all cursor-pointer select-none text-left ${
                    isSelected
                      ? 'bg-white dark:bg-slate-800 border-blue-500 shadow-md ring-1 ring-blue-500/20'
                      : 'bg-slate-50/80 dark:bg-slate-900/50 border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700'
                  }`}
                >
                  <div className="flex items-center justify-between mb-1">
                    <span className="font-semibold text-sm text-slate-900 dark:text-white">
                      {layer.title}
                    </span>
                    <Badge variant={isSelected ? 'brand' : 'neutral'} size="sm">
                      {layer.badge}
                    </Badge>
                  </div>
                  <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                    {layer.summary}
                  </p>
                </div>
              );
            })}
          </div>

          {/* Interactive Layer Visual Detail */}
          <div className="lg:col-span-7 rounded-2xl border border-slate-200 dark:border-slate-800 bg-[#0b0f19] p-6 text-slate-200 font-mono text-xs shadow-xl min-h-[380px] flex flex-col justify-between">
            <div className="space-y-4">
              <div className="flex items-center justify-between pb-3 border-b border-slate-800 text-slate-400">
                <span className="uppercase tracking-wider text-[11px] font-semibold text-blue-400">
                  Active Inspector: Layer {activeLayer}
                </span>
                <span className="text-[11px]">Subsystem Verification: OK</span>
              </div>

              {activeLayer === 1 && (
                <div className="space-y-3 font-sans">
                  <h4 className="text-base font-bold text-white">Edge Ingress & TLS Acceleration</h4>
                  <p className="text-xs text-slate-300 leading-relaxed">
                    Operates at the public perimeter. By utilizing Linux kernel socket steering and memory-mapped buffers, Edge handles over 1.2 million concurrent keep-alive streams per 16GB host.
                  </p>
                  <div className="p-3 rounded-lg bg-slate-900/80 border border-slate-800 font-mono text-[11px] text-slate-300 space-y-1">
                    <div>[INGRESS] 0-RTT TLS_AES_256_GCM handshake verified (1.08ms)</div>
                    <div>[ROUTING] Radix route evaluation: /api/v2/settle -&gt; pool_east_12 (O(1))</div>
                    <div>[CIRCUIT] Upstream health probe: 200 OK, latency EWMA: 0.72ms</div>
                  </div>
                </div>
              )}

              {activeLayer === 2 && (
                <div className="space-y-3 font-sans">
                  <h4 className="text-base font-bold text-white">Nexus Dispatch Fabric</h4>
                  <p className="text-xs text-slate-300 leading-relaxed">
                    Routes workload placement demands to candidate compute nodes based on NUMA locality, accelerator presence, and network latency matrix.
                  </p>
                  <div className="p-3 rounded-lg bg-slate-900/80 border border-slate-800 font-mono text-[11px] text-slate-300 space-y-1">
                    <div>[DISPATCH] Topology scan: 64 active compute units detected</div>
                    <div>[AFFINITY] Target node: nx-node-03 (Socket 0, NUMA Domain 1)</div>
                    <div>[MEMBER] Node heartbeat jitter: &lt; 0.12ms (gRPC mTLS 1.3 channel)</div>
                  </div>
                </div>
              )}

              {activeLayer === 3 && (
                <div className="space-y-3 font-sans">
                  <h4 className="text-base font-bold text-white">Raft Consensus State Machine</h4>
                  <p className="text-xs text-slate-300 leading-relaxed">
                    Maintains cluster state coherence across geo-distributed nodes. Automated majority quorum prevents split-brain anomalies under arbitrary network disruptions.
                  </p>
                  <div className="p-3 rounded-lg bg-slate-900/80 border border-slate-800 font-mono text-[11px] text-slate-300 space-y-1">
                    <div>[RAFT] Term 42 Leader: nx-node-01 (Quorum: 3 of 3 voters committed)</div>
                    <div>[STATE] Sequential log replication: committed offset #1849204</div>
                    <div>[SNAPSHOT] Compaction delta streamed to replica 02 in 45ms</div>
                  </div>
                </div>
              )}

              {activeLayer === 4 && (
                <div className="space-y-3 font-sans">
                  <h4 className="text-base font-bold text-white">LSM-Tree Storage & WAL Journal</h4>
                  <p className="text-xs text-slate-300 leading-relaxed">
                    Embedded storage layer designed for crash-proof persistence. Zero dependency on external Postgres or SQLite runtimes.
                  </p>
                  <div className="p-3 rounded-lg bg-slate-900/80 border border-slate-800 font-mono text-[11px] text-slate-300 space-y-1">
                    <div>[JOURNAL] O_DIRECT synchronous fsync commit confirmed (0.35ms)</div>
                    <div>[STORAGE] Segment #894 compacted to Immutable Level-1 Block</div>
                    <div>[INTEGRITY] SHA-256 block checksum matches state header</div>
                  </div>
                </div>
              )}
            </div>

            <div className="pt-4 border-t border-slate-800 flex items-center justify-between text-slate-400">
              <span>Deterministic State Guarantee</span>
              <Link to="/platform" className="text-blue-400 hover:text-blue-300 font-sans text-xs underline">
                View full platform specification &rarr;
              </Link>
            </div>
          </div>
        </div>
      </section>

      {/* Developer Experience Code Section */}
      <section className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        <SectionHeading
          badge="Developer First"
          title="Built to be integrated in minutes, not quarters."
          description="Ergonomic SDKs for Go, TypeScript, and Python, paired with an intuitive CLI for deployment and telemetry."
        />

        <div className="max-w-4xl mx-auto space-y-4">
          <div className="flex items-center justify-between border-b border-slate-200 dark:border-slate-800 pb-3">
            <div className="flex items-center gap-2">
              <Terminal className="w-4 h-4 text-slate-600 dark:text-slate-400" />
              <span className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                Integration Examples
              </span>
            </div>

            <div className="flex items-center gap-1.5 p-1 rounded-lg bg-slate-100 dark:bg-slate-800 text-xs">
              <button
                onClick={() => setActiveCodeLang('go')}
                className={`px-3 py-1 rounded font-medium transition-colors cursor-pointer ${
                  activeCodeLang === 'go'
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-sm'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900'
                }`}
              >
                Go SDK
              </button>
              <button
                onClick={() => setActiveCodeLang('typescript')}
                className={`px-3 py-1 rounded font-medium transition-colors cursor-pointer ${
                  activeCodeLang === 'typescript'
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-sm'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900'
                }`}
              >
                TypeScript
              </button>
              <button
                onClick={() => setActiveCodeLang('cli')}
                className={`px-3 py-1 rounded font-medium transition-colors cursor-pointer ${
                  activeCodeLang === 'cli'
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-sm'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900'
                }`}
              >
                Orbital CLI
              </button>
            </div>
          </div>

          <CodeBlock
            code={sampleCode[activeCodeLang]}
            language={activeCodeLang}
            filename={activeCodeLang === 'cli' ? 'Terminal' : `example.${activeCodeLang}`}
          />

          <div className="flex items-center justify-between text-xs text-slate-600 dark:text-slate-400 pt-2">
            <span>Official client libraries available under Apache-2.0</span>
            <Link to="/developers" className="text-blue-600 dark:text-blue-400 hover:underline font-medium">
              Explore Developer Hub &rarr;
            </Link>
          </div>
        </div>
      </section>

      {/* Clearly Fictional / Product Specifications Strip */}
      <section className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        <div className="rounded-2xl bg-slate-900 text-white p-8 md:p-12 shadow-xl border border-slate-800">
          <div className="text-center max-w-2xl mx-auto mb-10">
            <span className="text-xs uppercase tracking-widest text-blue-400 font-semibold">
              Product Specification Benchmarks
            </span>
            <h3 className="text-2xl sm:text-3xl font-bold mt-2">
              Performance verified on commodity hardware.
            </h3>
            <p className="text-xs text-slate-400 mt-2">
              Tested on 3x standard 8-core, 32GB RAM compute nodes across US and EU data regions.
            </p>
          </div>

          <div className="grid grid-cols-2 md:grid-cols-4 gap-6 text-center">
            <div className="p-4 rounded-xl bg-slate-800/60 border border-slate-700/60">
              <div className="text-3xl sm:text-4xl font-extrabold font-mono text-blue-400">
                &lt; 1.2ms
              </div>
              <div className="text-xs font-medium text-slate-300 mt-2">P99 Dispatch Latency</div>
              <div className="text-[11px] text-slate-400 mt-1">Across 500-node cluster</div>
            </div>

            <div className="p-4 rounded-xl bg-slate-800/60 border border-slate-700/60">
              <div className="text-3xl sm:text-4xl font-extrabold font-mono text-emerald-400">
                99.999%
              </div>
              <div className="text-xs font-medium text-slate-300 mt-2">Target Quorum Durability</div>
              <div className="text-[11px] text-slate-400 mt-1">Raft log consensus</div>
            </div>

            <div className="p-4 rounded-xl bg-slate-800/60 border border-slate-700/60">
              <div className="text-3xl sm:text-4xl font-extrabold font-mono text-indigo-400">
                14.2M/s
              </div>
              <div className="text-xs font-medium text-slate-300 mt-2">Sustained Event Ingest</div>
              <div className="text-[11px] text-slate-400 mt-1">Orbital Flow stream bus</div>
            </div>

            <div className="p-4 rounded-xl bg-slate-800/60 border border-slate-700/60">
              <div className="text-3xl sm:text-4xl font-extrabold font-mono text-amber-400">
                0
              </div>
              <div className="text-xs font-medium text-slate-300 mt-2">External DB Dependencies</div>
              <div className="text-[11px] text-slate-400 mt-1">Single static binary</div>
            </div>
          </div>
        </div>
      </section>

      {/* CTA Section */}
      <section className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 text-center">
        <div className="p-10 md:p-16 rounded-3xl bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-6">
          <h2 className="text-3xl sm:text-4xl font-bold tracking-tight text-slate-900 dark:text-white">
            Ready to inspect the Orbital platform?
          </h2>
          <p className="text-slate-600 dark:text-slate-400 max-w-xl mx-auto text-sm sm:text-base leading-relaxed">
            Review the technical documentation, spin up an experimental cluster locally, or speak with our platform architects about your workload requirements.
          </p>
          <div className="flex flex-col sm:flex-row items-center justify-center gap-3 pt-2">
            <Link to="/contact">
              <Button size="lg">Contact Platform Engineering</Button>
            </Link>
            <Link to="/docs">
              <Button size="lg" variant="outline">Browse Documentation</Button>
            </Link>
          </div>
        </div>
      </section>
    </div>
  );
}
