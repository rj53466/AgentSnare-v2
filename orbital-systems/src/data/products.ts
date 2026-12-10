import { ProductInfo } from '../types';

export const productsData: Record<string, ProductInfo> = {
  core: {
    id: 'core',
    name: 'Orbital Core',
    tagline: 'Deterministic Distributed Orchestration Engine',
    shortDescription: 'Sub-millisecond scheduling, raft-based consensus, and fault-tolerant state synchronization across heterogeneous clusters.',
    fullDescription: 'Orbital Core provides the foundational orchestration plane for mission-critical digital operations. By coupling deterministic state machine replication with Raft-grade consensus, Core executes complex workload coordination with sub-millisecond dispatch times and zero single points of failure.',
    category: 'Orchestration',
    status: 'GA',
    icon: 'Cpu',
    metrics: [
      { label: 'Dispatch Latency', value: '< 1.2ms', detail: 'P99 across 500-node topology' },
      { label: 'Cluster Scale', value: '10,000+', detail: 'Verified active compute units' },
      { label: 'Consensus Durability', value: '99.999%', detail: 'Crash-resilient quorum verification' },
      { label: 'Binary Footprint', value: '38 MB', detail: 'Single static compiled artifact' },
    ],
    capabilities: [
      {
        title: 'Deterministic State Machine',
        description: 'Replicates operations across distributed nodes with mathematically guaranteed order and reproducible convergence.',
        icon: 'Boxes',
      },
      {
        title: 'Byzantine-Resilient Quorum',
        description: 'Automated leader election, heartbeats, and cluster membership reconfiguration with zero downtime.',
        icon: 'ShieldCheck',
      },
      {
        title: 'Heterogeneous Node Scheduling',
        description: 'Topology-aware workload placement taking into account NUMA domains, network hops, and hardware accelerators.',
        icon: 'Network',
      },
      {
        title: 'Zero-Dependency Deployment',
        description: 'Compiled to a single standalone statically linked binary without external database or zookeeper prerequisites.',
        icon: 'PackageCheck',
      },
    ],
    specifications: [
      { label: 'Consensus Protocol', value: 'Enhanced Raft with pipelined log compaction' },
      { label: 'Network Transport', value: 'gRPC over HTTP/2 with mTLS 1.3' },
      { label: 'State Storage Backend', value: 'LSM-Tree with memory-mapped write-ahead logging' },
      { label: 'Scheduling Throughput', value: '120,000 scheduling decisions / sec' },
      { label: 'Supported Platforms', value: 'Linux x86_64, aarch64, Darwin ARM64' },
      { label: 'Fault Recovery Time', value: '< 350ms automatic leader re-election' },
    ],
    architecturePoints: [
      'Stateless control agents communicate with the Raft leader using pinned mTLS channels.',
      'Log records are synchronously committed to quorum before applying to the state engine.',
      'Local snapshotting and incremental delta transfers ensure new nodes bootstrap within seconds.',
      'Pluggable scheduler plugins allow customized placement strategies for latency-sensitive tasks.',
    ],
    codeExample: {
      language: 'go',
      code: `package main

import (
	"context"
	"log"
	"github.com/orbitalsystems/orbital-go/cluster"
)

func main() {
	// Initialize deterministic cluster client
	client, err := cluster.NewClient(cluster.Config{
		Endpoints:   []string{"core-node-1.internal:8443", "core-node-2.internal:8443"},
		ClusterID:   "nx-prod-east-01",
		TLSKeyPath:  "/etc/orbital/certs/agent.key",
		TLSCertPath: "/etc/orbital/certs/agent.crt",
	})
	if err != nil {
		log.Fatalf("failed to connect to cluster: %v", err)
	}
	defer client.Close()

	// Register orchestrated task with deterministic execution constraints
	job, err := client.SubmitJob(context.Background(), cluster.JobSpec{
		Name:          "payment-settlement-worker",
		Replicas:      3,
		QuorumPolicy:  cluster.QuorumStrict,
		MaxLatencyMS:  5,
	})
	if err != nil {
		log.Fatalf("failed to submit job: %v", err)
	}

	log.Printf("Job submitted successfully with state ID: %s", job.ID)
}`,
    },
    faq: [
      {
        question: 'Does Orbital Core require external databases like etcd or Postgres?',
        answer: 'No. Orbital Core uses an embedded, crash-safe LSM-Tree storage engine with its own Raft-based consensus protocol. It runs as a self-contained binary with zero external database dependencies.',
      },
      {
        question: 'How does Core handle network partitions?',
        answer: 'In the event of a network split, the minority partition automatically halts state mutations to prevent split-brain anomalies, while the majority partition maintains normal operation. Once connectivity is restored, log synchronization catches up automatically.',
      },
      {
        question: 'Can I run Orbital Core in hybrid cloud or bare-metal environments?',
        answer: 'Yes. Orbital Core is cloud-agnostic and runs identically on physical servers, virtual machines, and cloud VPC environments without requiring proprietary hypervisors.',
      },
    ],
  },
  flow: {
    id: 'flow',
    name: 'Orbital Flow',
    tagline: 'Event Streaming & Workflow State Machine',
    shortDescription: 'High-throughput event bus and stateful workflow execution engine with exact-once processing semantics.',
    fullDescription: 'Orbital Flow bridges streaming event ingestion with durable, multi-step workflow execution. Built for high-volume pipelines, Flow guarantees exact-once execution semantics, transactional saga coordination, and zero-loss buffer durability even during abrupt node terminations.',
    category: 'Workflows',
    status: 'GA',
    icon: 'GitFork',
    metrics: [
      { label: 'Event Throughput', value: '14.2M/s', detail: 'Sustained ingestion per 3-node cluster' },
      { label: 'End-to-End Latency', value: '< 2.4ms', detail: 'Ingest to consumer dispatch' },
      { label: 'Durability', value: 'Zero Loss', detail: 'Synchronous fsync write-ahead journal' },
      { label: 'Concurrent Sagas', value: '250,000+', detail: 'Active workflow states tracked' },
    ],
    capabilities: [
      {
        title: 'Exact-Once Processing',
        description: 'Deduplicated event streams with monotonic offset tracking prevent duplicate task side-effects.',
        icon: 'CheckCircle2',
      },
      {
        title: 'Durable Saga Orchestration',
        description: 'Automated compensating transactions and state rollbacks when distributed steps encounter failure.',
        icon: 'Repeat',
      },
      {
        title: 'Dynamic Stream Partitioning',
        description: 'Autonomous rebalancing of event partitions across consumers without message stall or starvation.',
        icon: 'Layers',
      },
      {
        title: 'Time-Travel Event Replay',
        description: 'Inspect and replay historical event streams from any millisecond offset for regression testing and debugging.',
        icon: 'History',
      },
    ],
    specifications: [
      { label: 'Ingestion Protocol', value: 'HTTP/2, gRPC, and Kafka-compatible wire protocol' },
      { label: 'Storage Engine', value: 'Segmented append-only log with sparse index' },
      { label: 'State Machine Engine', value: 'Durable actor model with checkpointed memory' },
      { label: 'Backpressure Control', value: 'Reactive token-bucket flow limits' },
      { label: 'Retention Model', value: 'Configurable by time, volume, or tiered S3/GCS archiving' },
      { label: 'Encryption', value: 'Envelope encryption with AES-256-GCM per topic' },
    ],
    architecturePoints: [
      'Producers stream events to edge ingestion nodes which assign ordered 64-bit sequence IDs.',
      'Events are committed to write-ahead segments before acknowledging producers.',
      'Workflow actors subscribe to filtered event channels and checkpoint state transitions.',
      'Compensating actions execute automatically if downstream timeouts or explicit failures occur.',
    ],
    codeExample: {
      language: 'typescript',
      code: `import { OrbitalFlow } from '@orbitalsystems/flow-sdk';

const flow = new OrbitalFlow({
  endpoint: 'flow.internal.orbital:443',
  apiKey: process.env.ORBITAL_FLOW_KEY,
});

// Define a resilient 3-step distributed saga
const orderWorkflow = flow.defineWorkflow('order-fulfillment', {
  retries: 3,
  timeoutMs: 30000,
});

orderWorkflow
  .step('reserve-inventory', async (ctx, payload) => {
    return await ctx.callService('inventory-service', '/reserve', payload);
  })
  .onFailure('reserve-inventory', async (ctx) => {
    await ctx.log('Inventory reservation failed - aborting workflow');
  })
  .step('charge-card', async (ctx, prev) => {
    return await ctx.callService('payment-service', '/charge', { amount: prev.total });
  })
  .compensate('charge-card', async (ctx, prev) => {
    // Automated compensation if settlement fails later
    await ctx.callService('payment-service', '/refund', { chargeId: prev.chargeId });
  });

await flow.register(orderWorkflow);
console.log('Workflow registered with exact-once semantics');`,
    },
    faq: [
      {
        question: 'How does Flow differ from traditional message brokers like RabbitMQ or Kafka?',
        answer: 'Flow merges streaming event transport with durable, stateful workflow logic in a single engine. You do not need a separate orchestrator like Airflow or Temporal on top of your message queue.',
      },
      {
        question: 'Can Flow guarantee exact-once delivery over the network?',
        answer: 'Yes. Through unique deterministic event hashing, monotonic sequence numbers, and consumer state checkpoints, duplicate deliveries are recognized and handled as idempotent reads.',
      },
      {
        question: 'What happens to workflows if an infrastructure node reboots?',
        answer: 'Flow continuously persists workflow checkpoints. When a node restarts, the surviving cluster members or the recovered node immediately rehydrate the actor state and resume the workflow from its last valid checkpoint.',
      },
    ],
  },
  edge: {
    id: 'edge',
    name: 'Orbital Edge',
    tagline: 'Low-Latency Distributed Ingress & Proxy Fabric',
    shortDescription: 'Global traffic dispatch, TLS 1.3 termination, and zero-overhead programmable request filtering.',
    fullDescription: 'Orbital Edge acts as the distributed perimeter for enterprise architectures. It manages TLS termination, Layer 4/7 routing, real-time rate limiting, and programmable traffic manipulation within a memory-safe, ultra-compact proxy footprint.',
    category: 'Networking',
    status: 'GA',
    icon: 'Radio',
    metrics: [
      { label: 'Proxy Overhead', value: '< 180µs', detail: 'Median request latency overhead' },
      { label: 'Concurrent Conns', value: '1.2M', detail: 'Active connections per 16GB edge node' },
      { label: 'TLS Handshake', value: '< 1.1ms', detail: 'Session resumption & 0-RTT support' },
      { label: 'Memory Footprint', value: '16 MB', detail: 'Baseline runtime memory usage' },
    ],
    capabilities: [
      {
        title: 'Zero-Copy Traffic Proxying',
        description: 'Kernel-bypass network acceleration and zero-copy buffers achieve exceptional throughput at near wire-speed.',
        icon: 'Zap',
      },
      {
        title: 'Dynamic Circuit Breaking',
        description: 'Real-time health probing with progressive back-off and outlier eviction stops cascading service failures.',
        icon: 'Activity',
      },
      {
        title: 'Edge Filter Plugins (Wasm)',
        description: 'Execute custom WebAssembly filters on request/response headers with microsecond overhead.',
        icon: 'Code2',
      },
      {
        title: 'Automated Certificate Renewal',
        description: 'Seamless ACME protocol integration and zero-downtime hot reloading of TLS keypairs.',
        icon: 'Lock',
      },
    ],
    specifications: [
      { label: 'Protocol Support', value: 'HTTP/1.1, HTTP/2, HTTP/3 (QUIC), gRPC, TCP, WebSockets' },
      { label: 'Load Balancing Algorithms', value: 'Consistent Hashing, Peak EWMA, Least Loaded, Round Robin' },
      { label: 'Security Protocols', value: 'TLS 1.3, TLS 1.2, ALPN, OCSP Stapling, ChaCha20-Poly1305' },
      { label: 'Hot Reload Time', value: '< 15ms without dropping active connections' },
      { label: 'Configuration API', value: 'Dynamic gRPC control plane & YAML discovery' },
      { label: 'Telemetry Export', value: 'Prometheus, OpenTelemetry, StatsD native format' },
    ],
    architecturePoints: [
      'Edge instances receive inbound client connections and terminate TLS at the closest network point.',
      'Traffic is matched against route tables compiled into radix trees for O(1) path evaluation.',
      'Upstream connections use persistent connection pooling to avoid backend TCP handshake churn.',
      'Continuous telemetry feeds real-time latency distributions back to the global routing mesh.',
    ],
    codeExample: {
      language: 'yaml',
      code: `# orbital-edge-routes.yaml
apiVersion: orbital.io/v1alpha1
kind: EdgeRoute
metadata:
  name: api-gateway-ingress
spec:
  listener:
    port: 443
    tls:
      minVersion: TLS13
      cipherSuites: ["TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"]
  routes:
    - pathPrefix: /api/v2/payments
      upstreamCluster: payments-prod-pool
      timeout: 2500ms
      circuitBreaker:
        maxConcurrentRequests: 2000
        consecutive5xxErrors: 5
        ejectionPeriodMs: 15000
      rateLimit:
        tokensPerSecond: 5000
        burstSize: 1000
    - pathPrefix: /api/v2
      upstreamCluster: core-gateway-pool
      retries:
        attempts: 2
        retryOn: ["503", "connect-failure"]`,
    },
    faq: [
      {
        question: 'How does Orbital Edge compare to Envoy or NGINX?',
        answer: 'Orbital Edge is engineered natively in Rust for strict memory safety, lower baseline memory consumption (16MB vs 100MB+), and instant hot-reload (<15ms) without worker process respawns.',
      },
      {
        question: 'Does Edge support HTTP/3 over QUIC?',
        answer: 'Yes, HTTP/3 and QUIC are supported out of the box with zero configuration changes required on the upstream application side.',
      },
      {
        question: 'Can I route traffic based on HTTP headers or JWT claims?',
        answer: 'Yes. Edge supports rich header pattern matching, cookie routing, and embedded JWT payload validation without reaching upstream services.',
      },
    ],
  },
  insight: {
    id: 'insight',
    name: 'Orbital Insight',
    tagline: 'Zero-Overhead Operational Observability Mesh',
    shortDescription: 'Unified metrics aggregation, distributed tracing, and automated anomaly diagnosis for complex systems.',
    fullDescription: 'Orbital Insight provides operational visibility across distributed infrastructure. With negligible CPU overhead and high-resolution metrics sampling, Insight aggregates traces, system logs, and cluster events into an actionable operational intelligence view.',
    category: 'Observability',
    status: 'GA',
    icon: 'LineChart',
    metrics: [
      { label: 'CPU Overhead', value: '< 0.8%', detail: 'Target host agent utilization' },
      { label: 'Metric Ingestion', value: '50M/sec', detail: 'High-cardinality time series' },
      { label: 'Trace Sampling', value: '100%', detail: 'Intelligent tail-based sampling' },
      { label: 'Query Response', value: '< 85ms', detail: 'P90 on multi-billion datapoint sets' },
    ],
    capabilities: [
      {
        title: 'Native OpenTelemetry Mesh',
        description: 'Drop-in compatibility with OTel SDKs, traces, metrics, and logs with no code modification.',
        icon: 'Target',
      },
      {
        title: 'High-Cardinality Time Series',
        description: 'Store and slice millions of unique dimensions (container IDs, customer tokens, IP ranges) without slowdown.',
        icon: 'Database',
      },
      {
        title: 'Automated Topology Mapping',
        description: 'Auto-discovers service relationships and network dependency graphs from wire telemetry.',
        icon: 'GitPullRequest',
      },
      {
        title: 'Deterministic Alert Rule Engine',
        description: 'Statistically grounded anomaly alerts eliminate alert fatigue and phantom pager calls.',
        icon: 'BellRing',
      },
    ],
    specifications: [
      { label: 'Ingest Protocols', value: 'OTLP (gRPC/HTTP), Prometheus remote write, Jaeger' },
      { label: 'Storage Architecture', value: 'Columnar compressed block storage with columnar indexing' },
      { label: 'Query Interface', value: 'NexQL (SQL-dialect optimized for time series) & PromQL' },
      { label: 'Retention Policies', value: 'Tiered 30d raw, 1y downsampled 1m, indefinite cold archive' },
      { label: 'Agent Footprint', value: '18 MB binary, < 24 MB resident memory' },
      { label: 'Alerting Sinks', value: 'Webhooks, PagerDuty, Slack, OpsGenie, Custom gRPC' },
    ],
    architecturePoints: [
      'Host agents leverage eBPF probes for kernel-level socket and process tracking with zero app patching.',
      'Time-series data is vectorized and compressed in memory using modified Gorilla algorithms.',
      'Tail-based trace samplers preserve error paths and anomalous latency traces with 100% fidelity.',
      'Decentralized query nodes execute parallel analytical queries over local and remote storage blocks.',
    ],
    codeExample: {
      language: 'python',
      code: `from orbital.insight import TelemetryMesh, MetricType

# Initialize lightweight telemetry agent
telemetry = TelemetryMesh(
    endpoint="insight-collector.internal:4317",
    service_name="payment-processor",
    environment="production"
)

# Record high-resolution histogram with high-cardinality metadata
with telemetry.trace_span("execute_settlement") as span:
    span.set_attribute("settlement.currency", "USD")
    span.set_attribute("settlement.method", "ACH")
    
    # Process payment execution
    result = process_settlement()
    
    telemetry.record_metric(
        name="settlement.duration_ms",
        value=result.duration_ms,
        metric_type=MetricType.HISTOGRAM,
        labels={"status": result.status, "bank_code": result.bank_code}
    )

print("Telemetry dispatched with zero impact on processing thread")`,
    },
    faq: [
      {
        question: 'Does Insight require installing third-party agents on every server?',
        answer: 'Insight can run as an eBPF host daemon or as a sidecar. In Kubernetes or container setups, a single daemonset per node provides full cluster visibility without modifying application containers.',
      },
      {
        question: 'Can I import my existing Prometheus or Grafana dashboards?',
        answer: 'Yes. Orbital Insight implements the Prometheus query API natively, allowing you to connect Grafana or existing dashboard tooling directly without changes.',
      },
      {
        question: 'How is data retention managed to prevent storage blowup?',
        answer: 'Insight automatically downsamples time series past 30 days into 1-minute and 1-hour rollup aggregates, drastically reducing storage costs while retaining long-term trend analysis.',
      },
    ],
  },
};
