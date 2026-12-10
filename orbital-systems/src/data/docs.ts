import { DocArticle } from '../types';

export const docsCategories = [
  'Getting Started',
  'Core Architecture',
  'Protocols & API',
  'Workflows & State',
  'Edge & Network',
  'Observability',
  'Operations & Reliability',
];

export const docsArticles: DocArticle[] = [
  {
    id: 'getting-started',
    category: 'Getting Started',
    title: 'Overview & Quickstart',
    summary: 'Initialize a Orbital cluster, deploy your first deterministic workload, and verify consensus health.',
    readTime: '4 min',
    lastUpdated: 'Sept 2026',
    content: `### Introduction to Orbital Systems

Orbital Systems is an intelligent infrastructure platform designed for distributed systems that require deterministic execution, sub-millisecond dispatch latency, and high operational resilience.

Unlike traditional microservice topologies that glue together separate brokers, databases, and sidecar proxies, Orbital unifies workload scheduling, event routing, and cluster consensus into a streamlined, high-performance binary.

### Prerequisites

- A modern 64-bit Linux (x86_64, aarch64) or macOS system
- Network access between nodes on TCP ports 8443 (Control/Consensus) and 443 (Edge Ingress)
- \`curl\` or standard package manager for binary retrieval

### Quick Installation

You can download the static standalone binary for your architecture using the standard installation script:`,
    codeSnippets: [
      {
        title: 'Terminal / Shell',
        language: 'bash',
        code: `# Download and verify the Orbital CLI binary
curl -fsSL https://get.orbital.internal/install.sh | bash

# Verify CLI version and environment capability
orbital version --verbose

# Output:
# orbital-cli version 2.8.0 (commit: 7f3b89a, target: x86_64-unknown-linux-musl)
# Kernel features detected: eBPF (supported), io_uring (supported)`,
      },
      {
        title: 'Cluster Bootstrapping',
        language: 'bash',
        code: `# Initialize a new local 3-node development cluster
orbital cluster init --nodes=3 --name="dev-cluster" --bind=127.0.0.1

# Check cluster consensus quorum
orbital cluster status

# Expected output:
# Node ID          Role      Address           Health    Raft Term
# nx-node-01 (L)   Leader    127.0.0.1:8443    Healthy   12
# nx-node-02       Follower  127.0.0.1:8444    Healthy   12
# nx-node-03       Follower  127.0.0.1:8445    Healthy   12`,
      },
    ],
  },
  {
    id: 'core-concepts',
    category: 'Core Architecture',
    title: 'Architecture & Topologies',
    summary: 'Understand the deterministic state machine, quorum leader election, and distributed consensus model.',
    readTime: '7 min',
    lastUpdated: 'Sept 2026',
    content: `### The Deterministic State Machine Model

At the heart of every Orbital cluster lies a deterministic replicated state machine. Workload scheduling decisions, route updates, and cluster configurations are not stored as mutable records in an external database. Instead, they are committed as sequentially ordered entries in an append-only write-ahead log.

Every cluster node executes the exact same state transitions in the exact same order, guaranteeing that any healthy node reaches an identical state without distributed locking conflicts.

### Quorum and Leader Election

Orbital implements an optimized variant of the Raft consensus protocol:
1. **Leader Election:** Heartbeats are transmitted every 100ms. If followers miss 3 consecutive intervals (300ms), a randomized election timer initiates an election.
2. **Log Compaction:** Log segments are periodically compacted into immutable snapshots while delta logs stream to catch up lagging followers.
3. **Partition Resilience:** During network partitions, minority splits cannot achieve write quorum, preventing split-brain corruption.`,
    codeSnippets: [
      {
        title: 'Cluster Topology Spec (topology.yaml)',
        language: 'yaml',
        code: `apiVersion: orbital.io/v1alpha1
kind: ClusterTopology
metadata:
  name: us-east-production
spec:
  quorum:
    minVoters: 3
    heartbeatIntervalMs: 100
    electionTimeoutRangeMs: [300, 500]
  zones:
    - name: us-east-1a
      nodes: ["node-1.us-east-1a.internal"]
    - name: us-east-1b
      nodes: ["node-2.us-east-1b.internal"]
    - name: us-east-1c
      nodes: ["node-3.us-east-1c.internal"]
  storage:
    walDirectory: /var/lib/orbital/wal
    syncOnCommit: true`,
      },
    ],
  },
  {
    id: 'authentication',
    category: 'Protocols & API',
    title: 'Authentication & API Tokens',
    summary: 'Authenticate control plane requests using short-lived cryptographically signed tokens and mutual TLS.',
    readTime: '5 min',
    lastUpdated: 'Sept 2026',
    content: `### Security First Design

All communication with Orbital control planes and edge ingress endpoints requires strict cryptographic authentication. Unauthenticated requests are rejected at the TCP/TLS layer before parsing HTTP request bodies.

### Authentication Methods

1. **Mutual TLS (mTLS 1.3):** Recommended for internal service-to-service communication and node clustering.
2. **Bearer API Tokens:** Scoped access tokens generated via the control CLI or Admin console for CI/CD automation.

### Header Specification

API requests must include the \`Authorization\` header containing a valid bearer token with the \`Bearer nx_\` prefix:

\`\`\`http
Authorization: Bearer nx_live_9f8231a478b09214e9f7832...
Content-Type: application/json
\`\`\``,
    codeSnippets: [
      {
        title: 'cURL Example',
        language: 'bash',
        code: `# Authenticated API request to list cluster workloads
curl -X GET "https://api.orbital.internal/v2/workloads" \\
  -H "Authorization: Bearer nx_live_prod_8a92374b6201" \\
  -H "Accept: application/json"`,
      },
      {
        title: 'TypeScript SDK Auth',
        language: 'typescript',
        code: `import { OrbitalClient } from '@orbitalsystems/sdk';

const client = new OrbitalClient({
  endpoint: 'https://api.orbital.internal',
  token: process.env.ORBITAL_API_TOKEN,
  tls: {
    caCertPath: '/etc/ssl/certs/orbital-ca.pem'
  }
});

const clusters = await client.clusters.list();
console.log('Connected to clusters:', clusters);`,
      },
    ],
  },
  {
    id: 'workflows',
    category: 'Workflows & State',
    title: 'Workflow State Machine & Flow',
    summary: 'Coordinate multi-step distributed sagas, automatic compensations, and state checkpoints with Orbital Flow.',
    readTime: '6 min',
    lastUpdated: 'Sept 2026',
    content: `### Stateful Workflow Orchestration

Orbital Flow allows engineers to write mission-critical business logic as deterministic, multi-step workflows. If any step fails due to a network error or downstream timeout, the engine executes defined compensating transactions in reverse order.

### Key Guarantees
- **Exact-Once Execution:** Deduplication tokens ensure retried API calls do not double-process payments or orders.
- **Durable Checkpoints:** Workflows persist intermediate state to append-only journals. A node crash restarts workflows from the last checkpoint within milliseconds.`,
    codeSnippets: [
      {
        title: 'Go Workflow Definition',
        language: 'go',
        code: `flow := orbital.NewFlow(clusterConn)

workflow := flow.DefineSaga("provision-tenant")
workflow.AddStep("allocate-compute", func(ctx context.Context) error {
    return computeService.Provision(ctx, tenantID)
}).WithCompensation(func(ctx context.Context) error {
    return computeService.Deprovision(ctx, tenantID)
})

workflow.AddStep("bind-routes", func(ctx context.Context) error {
    return edgeGateway.BindDomain(ctx, tenantDomain)
})

err := workflow.Execute(ctx)`,
      },
    ],
  },
  {
    id: 'edge-routing',
    category: 'Edge & Network',
    title: 'Edge Ingress & Load Balancing',
    summary: 'Configure low-latency Layer 4/7 reverse proxies, TLS 1.3 termination, and intelligent traffic steering.',
    readTime: '5 min',
    lastUpdated: 'Sept 2026',
    content: `### Edge Ingress Architecture

Orbital Edge serves as the programmable ingress gateway for enterprise traffic. Operating at median latencies under 180µs, it executes TLS termination, certificate management, rate-limiting, and upstream routing with zero thread contention.

### Load Balancing Policies
- **Consistent Hashing:** Routes requests based on client IP or session tokens for cache affinity.
- **Peak EWMA (Exponentially Weighted Moving Average):** Dynamically steers traffic toward upstreams with the lowest recent response latency.
- **Least Loaded:** Minimizes queue depth across backend pools.`,
    codeSnippets: [
      {
        title: 'Edge Route Definition (YAML)',
        language: 'yaml',
        code: `apiVersion: orbital.io/v1alpha1
kind: IngressRoute
metadata:
  name: billing-edge-route
spec:
  host: billing.internal.orbital
  tls:
    mode: AutoCert
  balancing: PeakEWMA
  upstreams:
    - addr: 10.0.4.12:8080
      weight: 100
    - addr: 10.0.4.13:8080
      weight: 100
  circuitBreaker:
    consecutiveErrors: 3
    sleepWindowMs: 5000`,
      },
    ],
  },
  {
    id: 'telemetry',
    category: 'Observability',
    title: 'Telemetry & OpenTelemetry Integration',
    summary: 'Export high-resolution metrics, distributed traces, and wire telemetry using standard OTLP protocols.',
    readTime: '6 min',
    lastUpdated: 'Sept 2026',
    content: `### Built-in Observability Mesh

Orbital incorporates a native zero-overhead telemetry mesh. Systems emit metrics, span logs, and connection health without requiring heavyweight secondary monitoring agents.

### OpenTelemetry Compatibility

All internal traces and metrics are natively formatted in OpenTelemetry OTLP standard. You can stream telemetry to any collector (Prometheus, Grafana Tempo, Datadog) using standard gRPC endpoints.`,
    codeSnippets: [
      {
        title: 'OpenTelemetry Collector Config',
        language: 'yaml',
        code: `receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317

exporters:
  prometheus:
    endpoint: 0.0.0.0:8889

service:
  pipelines:
    metrics:
      receivers: [otlp]
      exporters: [prometheus]`,
      },
    ],
  },
  {
    id: 'error-codes',
    category: 'Operations & Reliability',
    title: 'Error Codes & Diagnostic Matrix',
    summary: 'Standardized error classifications, HTTP mappings, and diagnostic troubleshooting steps.',
    readTime: '4 min',
    lastUpdated: 'Sept 2026',
    content: `### Error Code Standards

Orbital returns machine-readable error responses adhering to RFC 7807 Problem Details. Each error includes a domain classification code, a human-readable diagnosis, and an incident correlation ID.

| Error Code | HTTP Status | Description | Action Required |
|------------|-------------|-------------|-----------------|
| \`ERR_QUORUM_LOST\` | 503 | Cluster has fewer than majority voting nodes online. | Verify network connectivity or reboot offline quorum members. |
| \`ERR_TOKEN_EXPIRED\` | 401 | The supplied bearer token has exceeded its TTL. | Generate a fresh token via the Control CLI or Admin panel. |
| \`ERR_RATE_EXCEEDED\` | 429 | Request rate token bucket depleted. | Implement client-side exponential back-off and retry. |
| \`ERR_CIRCUIT_OPEN\` | 502 | Upstream service failed consecutive health probes. | Check upstream logs; circuit will auto-probe after sleep window. |`,
    codeSnippets: [
      {
        title: 'Error Response Payload (JSON)',
        language: 'json',
        code: `{
  "type": "https://orbital.systems/errors/ERR_QUORUM_LOST",
  "title": "Quorum Inaccessible",
  "status": 503,
  "detail": "Cluster 'nx-prod-east' currently has 1 of 3 voter nodes online. Mutations suspended.",
  "instance": "/clusters/nx-prod-east/workloads/submit",
  "correlationId": "req_89ab34cd-1234-5678"
}`,
      },
    ],
  },
  {
    id: 'rate-limits',
    category: 'Operations & Reliability',
    title: 'Rate Limits & Circuit Breakers',
    summary: 'Configure token-bucket rate limiters, concurrent connection caps, and automated upstream recovery.',
    readTime: '5 min',
    lastUpdated: 'Sept 2026',
    content: `### Token Bucket Rate Limiting

Orbital Edge implements decentralized token-bucket algorithms that protect internal services from traffic spikes while allowing controlled micro-bursts.

### Adaptive Circuit Breaking

When an upstream endpoint emits consecutive 5xx errors or breaches latency thresholds, Edge trips the circuit into an **Open** state. Incoming traffic receives fast-fail 502 responses instead of hanging on timeouts. After a configurable sleep window, Edge enters **Half-Open** mode to test upstream recovery before restoring normal flow.`,
    codeSnippets: [
      {
        title: 'Circuit Breaker Spec',
        language: 'yaml',
        code: `spec:
  circuitBreakers:
    - upstream: order-processing
      errorThresholdPercentage: 15
      minRequestVolume: 50
      sleepWindowMs: 10000
      halfOpenAllowedProbes: 5`,
      },
    ],
  },
];
