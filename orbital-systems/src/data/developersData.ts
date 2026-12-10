export interface QuickstartSnippet {
  id: string;
  name: string;
  language: string;
  filename: string;
  installCommand: string;
  code: string;
}

export interface ApiPlaygroundEndpoint {
  id: string;
  name: string;
  method: 'GET' | 'POST' | 'DELETE' | 'PUT';
  path: string;
  category: 'Cluster' | 'Workload' | 'Telemetry' | 'Workflows' | 'Edge';
  description: string;
  headers: Record<string, string>;
  defaultBody?: string;
  defaultParams?: Record<string, string>;
  mockLatencyMs: number;
  mockResponse: {
    status: number;
    data: any;
  };
}

export interface SdkItem {
  id: string;
  name: string;
  language: string;
  version: string;
  description: string;
  installCmd: string;
  githubUrl: string;
  docsUrl: string;
  badge: string;
  features: string[];
}

export interface DeveloperTool {
  id: string;
  name: string;
  type: string;
  version: string;
  description: string;
  installCmd: string;
  features: string[];
}

export interface ArchitectureRecipe {
  id: string;
  title: string;
  category: string;
  complexity: 'Beginner' | 'Intermediate' | 'Advanced';
  timeEstimate: string;
  description: string;
  productsUsed: string[];
  codeSnippet: string;
  language: string;
}

export const quickstartSnippets: QuickstartSnippet[] = [
  {
    id: 'curl',
    name: 'cURL / Shell',
    language: 'bash',
    filename: 'terminal.sh',
    installCommand: 'curl -fsSL https://get.orbital.internal/install.sh | bash',
    code: `# 1. Authenticate with your Orbital Sandbox or Live Token
export ORBITAL_API_KEY="nx_test_98b7c2a10e4f8d"

# 2. Query cluster consensus topology & active voters
curl -X GET "https://api.orbital.internal/v2/clusters" \\
  -H "Authorization: Bearer $ORBITAL_API_KEY" \\
  -H "Accept: application/json"

# 3. Dispatch a deterministic idempotent workload
curl -X POST "https://api.orbital.internal/v2/workloads" \\
  -H "Authorization: Bearer $ORBITAL_API_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{
    "workloadId": "job-order-sync-981",
    "clusterId": "nx-prod-us-east",
    "priority": "HIGH",
    "idempotencyKey": "idem_8f7b2c91",
    "payload": { "batchSize": 500, "strictConsensus": true }
  }'`,
  },
  {
    id: 'typescript',
    name: 'TypeScript',
    language: 'typescript',
    filename: 'client.ts',
    installCommand: 'npm install @orbital/sdk',
    code: `import { OrbitalClient } from '@orbital/sdk';

// Initialize the client with your API key
const orbital = new OrbitalClient({
  apiKey: process.env.ORBITAL_API_KEY || 'nx_test_98b7c2a10e4f8d',
  endpoint: 'https://api.orbital.internal',
  timeoutMs: 5000,
});

async function run() {
  // 1. Inspect cluster consensus status
  const cluster = await orbital.clusters.get('nx-prod-us-east');
  console.log('Leader Node:', cluster.leaderNode, 'Raft Term:', cluster.raftTerm);

  // 2. Dispatch a deterministic workload with idempotency guarantee
  const execution = await orbital.workloads.dispatch({
    clusterId: cluster.id,
    idempotencyKey: 'idem_' + Date.now(),
    payload: {
      action: 'RECONCILE_TRANSACTIONS',
      timestampUtc: new Date().toISOString(),
    },
  });

  console.log('Workload Committed in Raft Log:', execution.commitIndex);
}

run().catch(console.error);`,
  },
  {
    id: 'go',
    name: 'Go',
    language: 'go',
    filename: 'main.go',
    installCommand: 'go get github.com/orbital/sdk-go@v2',
    code: `package main

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/orbital/sdk-go/v2/orbital"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Initialize high-throughput client with connection pooling
	client, err := orbital.NewClient(&orbital.Config{
		APIKey:   "nx_test_98b7c2a10e4f8d",
		Endpoint: "https://api.orbital.internal",
	})
	if err != nil {
		log.Fatalf("Failed to initialize Orbital client: %v", err)
	}

	// Dispatch deterministic workload
	res, err := client.Workloads.Dispatch(ctx, &orbital.WorkloadRequest{
		ClusterID:      "nx-prod-us-east",
		IdempotencyKey: "idem_txn_004921",
		Priority:       orbital.PriorityHigh,
		StrictQuorum:   true,
	})
	if err != nil {
		log.Fatalf("Workload dispatch error: %v", err)
	}

	fmt.Printf("Workload %s committed at term %d (latency: %v)\\n",
		res.WorkloadID, res.RaftTerm, res.Duration)
}`,
  },
  {
    id: 'python',
    name: 'Python',
    language: 'python',
    filename: 'main.py',
    installCommand: 'pip install orbital-python',
    code: `import os
import asyncio
from orbital import AsyncOrbitalClient, WorkloadPriority

async def main():
    # Instantiate asynchronous client with auto-retries on quorum shifts
    async with AsyncOrbitalClient(
        api_key=os.getenv("ORBITAL_API_KEY", "nx_test_98b7c2a10e4f8d")
    ) as client:
        # Check active cluster topology
        clusters = await client.clusters.list()
        print(f"Active voter nodes: {clusters[0].active_nodes}")

        # Dispatch deterministic payload
        result = await client.workloads.dispatch(
            cluster_id="nx-prod-us-east",
            idempotency_key="job-sync-5401",
            priority=WorkloadPriority.CRITICAL,
            payload={"operation": "SETTLE_LEDGER", "batch_id": 921},
        )
        print(f"Status: {result.status} | Commit Log Index: {result.commit_index}")

if __name__ == "__main__":
    asyncio.run(main())`,
  },
  {
    id: 'rust',
    name: 'Rust',
    language: 'rust',
    filename: 'main.rs',
    installCommand: 'cargo add orbital',
    code: `use orbital::{Client, WorkloadBuilder, Priority};
use std::time::Duration;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Zero-copy Tokio-driven Orbital client
    let client = Client::builder()
        .api_key("nx_test_98b7c2a10e4f8d")
        .timeout(Duration::from_millis(1500))
        .build()?;

    let workload = WorkloadBuilder::new("nx-prod-us-east")
        .idempotency_key("order_match_8841")
        .priority(Priority::High)
        .build();

    let receipt = client.workloads().dispatch(workload).await?;
    println!("Committed at Raft index: {} in {:?}", receipt.commit_index, receipt.elapsed);

    Ok(())
}`,
  },
];

export const apiPlaygroundEndpoints: ApiPlaygroundEndpoint[] = [
  {
    id: 'get-clusters',
    name: 'List Active Clusters',
    method: 'GET',
    path: '/v2/clusters',
    category: 'Cluster',
    description: 'Fetch real-time cluster status, voter topology, leader leases, and Raft consensus terms.',
    headers: {
      'Accept': 'application/json',
      'X-Orbital-Client-Version': 'v2.8.0',
    },
    defaultParams: {
      region: 'us-east-1',
      limit: '5',
    },
    mockLatencyMs: 1.2,
    mockResponse: {
      status: 200,
      data: {
        status: 'success',
        data: {
          total: 3,
          clusters: [
            {
              id: 'nx-prod-us-east',
              name: 'Production US East',
              status: 'HEALTHY',
              region: 'us-east-1',
              leaderNode: 'nx-core-leader-01.us-east-1.internal',
              activeNodes: 5,
              raftTerm: 42,
              dispatchLatencyMs: 0.84,
              storageEngine: 'LSM-Tree + io_uring',
              updatedAt: '2026-09-19T04:35:00Z',
            },
            {
              id: 'nx-prod-eu-west',
              name: 'Production EU Central',
              status: 'HEALTHY',
              region: 'eu-central-1',
              leaderNode: 'nx-core-leader-02.eu-central-1.internal',
              activeNodes: 3,
              raftTerm: 19,
              dispatchLatencyMs: 1.12,
              storageEngine: 'LSM-Tree + io_uring',
              updatedAt: '2026-09-19T04:35:00Z',
            },
            {
              id: 'nx-prod-apac-sg',
              name: 'Production APAC Singapore',
              status: 'HEALTHY',
              region: 'ap-southeast-1',
              leaderNode: 'nx-core-leader-03.ap-southeast-1.internal',
              activeNodes: 3,
              raftTerm: 28,
              dispatchLatencyMs: 1.35,
              storageEngine: 'LSM-Tree + io_uring',
              updatedAt: '2026-09-19T04:35:00Z',
            },
          ],
        },
      },
    },
  },
  {
    id: 'post-workload',
    name: 'Submit Deterministic Workload',
    method: 'POST',
    path: '/v2/workloads',
    category: 'Workload',
    description: 'Dispatch a deterministic execution job guaranteed against Raft consensus quorum with idempotent deduplication.',
    headers: {
      'Content-Type': 'application/json',
      'Accept': 'application/json',
    },
    defaultBody: `{
  "clusterId": "nx-prod-us-east",
  "workloadType": "TRANSACTION_BATCH",
  "priority": "HIGH",
  "idempotencyKey": "idem_batch_2026_0919",
  "payload": {
    "recordsProcessed": 1250,
    "strictSerializability": true,
    "maxClockSkewMs": 1.5
  }
}`,
    mockLatencyMs: 2.1,
    mockResponse: {
      status: 201,
      data: {
        status: 'success',
        data: {
          workloadId: 'wkl_98a72b4c10ef',
          clusterId: 'nx-prod-us-east',
          state: 'COMMITTED',
          raftIndex: 1489201,
          raftTerm: 42,
          committedAt: '2026-09-19T04:36:12.841Z',
          executionTimeMs: 0.76,
          replicatedNodes: [
            'nx-core-leader-01',
            'nx-core-follower-02',
            'nx-core-follower-03'
          ],
          idempotentReplay: false
        },
      },
    },
  },
  {
    id: 'get-telemetry',
    name: 'Zero-Overhead Node Telemetry',
    method: 'GET',
    path: '/v2/telemetry/nodes',
    category: 'Telemetry',
    description: 'Stream kernel-level eBPF performance metrics directly from ring buffers with zero user-space latency.',
    headers: {
      'Accept': 'application/json',
    },
    defaultParams: {
      clusterId: 'nx-prod-us-east',
      resolution: '5s',
    },
    mockLatencyMs: 0.9,
    mockResponse: {
      status: 200,
      data: {
        status: 'success',
        timestamp: '2026-09-19T04:36:00Z',
        summary: {
          totalNodes: 5,
          aggregateThroughputRps: 58920,
          p99TransitLatencyMs: 2.16,
          ringBufferOverheadCpu: '0.04%'
        },
        nodes: [
          { id: 'nx-core-leader-01', cpuPercent: 32, ramPercent: 44, walSyncMs: 0.18, raftLagMs: 0.04 },
          { id: 'nx-core-follower-02', cpuPercent: 28, ramPercent: 39, walSyncMs: 0.19, raftLagMs: 0.11 },
          { id: 'nx-core-follower-03', cpuPercent: 26, ramPercent: 37, walSyncMs: 0.17, raftLagMs: 0.09 },
        ]
      },
    },
  },
  {
    id: 'post-workflow-run',
    name: 'Trigger Exact-Once Saga Workflow',
    method: 'POST',
    path: '/v2/workflows/run',
    category: 'Workflows',
    description: 'Instantiate a distributed multi-step saga workflow with automatic compensated rollback on failure.',
    headers: {
      'Content-Type': 'application/json',
    },
    defaultBody: `{
  "workflowDefinition": "order-fulfillment-v3",
  "correlationId": "ord_592182749",
  "steps": [
    { "name": "reserveInventory", "timeoutMs": 800 },
    { "name": "authorizePayment", "timeoutMs": 1200 },
    { "name": "commitOrderLog", "strictConsensus": true }
  ]
}`,
    mockLatencyMs: 3.4,
    mockResponse: {
      status: 200,
      data: {
        status: 'success',
        runId: 'run_49182a0b',
        state: 'IN_PROGRESS',
        activeStep: 'authorizePayment',
        stepIndex: 1,
        completedSteps: ['reserveInventory'],
        rollbackPlanRegistered: true,
        startedAt: '2026-09-19T04:36:20.102Z'
      },
    },
  },
  {
    id: 'get-edge-routes',
    name: 'Inspect TLS 1.3 Ingress Routes',
    method: 'GET',
    path: '/v2/edge/routes',
    category: 'Edge',
    description: 'Retrieve active zero-copy eBPF packet filter routing tables and TLS 1.3 termination endpoints.',
    headers: {
      'Accept': 'application/json',
    },
    defaultParams: {
      status: 'active',
    },
    mockLatencyMs: 0.8,
    mockResponse: {
      status: 200,
      data: {
        status: 'success',
        routesCount: 4,
        tlsProtocol: 'TLS_1_3_STRICT',
        zeroRttEnabled: true,
        routes: [
          { host: 'api.orbital.io', upstream: 'core-ingress-pool', zeroCopy: true, wasmFilter: 'rate-limiter-token-bucket' },
          { host: 'events.orbital.io', upstream: 'flow-stream-pool', zeroCopy: true, wasmFilter: 'payload-validator' },
        ]
      },
    },
  },
];

export const developerSdks: SdkItem[] = [
  {
    id: 'sdk-go',
    name: 'Go Client SDK',
    language: 'Go',
    version: 'v2.4.1',
    description: 'Native goroutine-friendly client featuring Raft consensus pool failover, gRPC bidirectional streaming, and context timeouts.',
    installCmd: 'go get github.com/orbital/sdk-go@v2',
    githubUrl: 'https://github.com/orbital/sdk-go',
    docsUrl: '/docs',
    badge: 'Production Stable',
    features: ['gRPC & REST Multiplexing', 'Automatic Quorum Failover', 'Zero Allocations Path'],
  },
  {
    id: 'sdk-ts',
    name: 'TypeScript / Node.js',
    language: 'TypeScript',
    version: 'v2.5.0',
    description: 'Fully typed asynchronous client for Node 18+, Bun, and Cloudflare Workers with Zod schema verification and SSE streaming.',
    installCmd: 'npm install @orbital/sdk',
    githubUrl: 'https://github.com/orbital/sdk-js',
    docsUrl: '/docs',
    badge: 'Production Stable',
    features: ['Isomorphic ESM/CJS', 'End-to-end Type Safety', 'EventSource Streaming'],
  },
  {
    id: 'sdk-python',
    name: 'Python Client',
    language: 'Python',
    version: 'v2.3.2',
    description: 'Modern Python 3.10+ client with native AsyncIO, Pydantic v2 schemas, and connection keep-alive pools.',
    installCmd: 'pip install orbital-python',
    githubUrl: 'https://github.com/orbital/sdk-python',
    docsUrl: '/docs',
    badge: 'Production Stable',
    features: ['AsyncIO & Sync Dual Engine', 'Pydantic v2 Models', 'Jupyter Playground Support'],
  },
  {
    id: 'sdk-rust',
    name: 'Rust Crate',
    language: 'Rust',
    version: 'v0.18.0',
    description: 'High-performance Tokio client with zero-copy binary deserialization and eBPF trace carrier support.',
    installCmd: 'cargo add orbital',
    githubUrl: 'https://github.com/orbital/orbital-rs',
    docsUrl: '/docs',
    badge: 'Production Stable',
    features: ['Zero-Copy Serde', 'Tokio Async Core', 'Custom Allocator Hooks'],
  },
  {
    id: 'sdk-java',
    name: 'Java / Kotlin SDK',
    language: 'Java / Kotlin',
    version: 'v1.9.0',
    description: 'Reactive client built on Netty and Project Reactor, designed for high-concurrency Spring Boot microservices.',
    installCmd: 'implementation("com.orbital:orbital-client:1.9.0")',
    githubUrl: 'https://github.com/orbital/sdk-jvm',
    docsUrl: '/docs',
    badge: 'Enterprise Stable',
    features: ['Project Reactor Reactive Streams', 'Spring Boot Autoconfigure', 'Netty Transport'],
  },
  {
    id: 'sdk-ebpf',
    name: 'eBPF Probe Agent',
    language: 'C / eBPF',
    version: 'v1.2.0',
    description: 'Kernel-level non-intrusive probe compiling to BPF bytecode for zero-overhead transit tracing on Linux 5.15+.',
    installCmd: 'curl -fsSL https://get.orbital.internal/probe.sh | bash',
    githubUrl: 'https://github.com/orbital/orbital-probe',
    docsUrl: '/docs',
    badge: 'High Performance',
    features: ['RingBuffer IO', 'Kernel 5.15+ CO-RE', 'Zero User-space Context Switching'],
  },
];

export const developerTools: DeveloperTool[] = [
  {
    id: 'tool-cli',
    name: 'Orbital CLI Toolchain',
    type: 'Command-Line Interface',
    version: 'v2.8.0',
    description: 'Unified command line utility for bootstrapping local 3-node quorums, verifying Raft snapshots, and streaming live WAL events.',
    installCmd: 'curl -fsSL https://get.orbital.internal/install.sh | bash',
    features: ['orbital cluster init', 'orbital wal inspect', 'orbital trace --live'],
  },
  {
    id: 'tool-tf',
    name: 'Terraform Provider',
    type: 'Infrastructure as Code',
    version: 'v1.4.0',
    description: 'Declarative HCL resource manager to provision Orbital clusters, edge proxy ingress certificates, and storage tier policies.',
    installCmd: 'terraform { required_providers { orbital = { source = "hashicorp/orbital" } } }',
    features: ['orbital_cluster', 'orbital_edge_route', 'orbital_workload_policy'],
  },
  {
    id: 'tool-vscode',
    name: 'VS Code Extension',
    type: 'Developer IDE Integration',
    version: 'v1.1.2',
    description: 'Language server syntax highlighting, schema autocomplete, and DAG visualization for Orbital Flow workflows.',
    installCmd: 'ext install orbital.systems-flow-ide',
    features: ['DAG Graph Preview', 'Deterministic Linting', 'Simulated Quorum Step Debugger'],
  },
  {
    id: 'tool-gha',
    name: 'GitHub Actions Runner',
    type: 'CI/CD Pipeline Step',
    version: 'v2.0.1',
    description: 'Automated CI step to spin up ephemeral cluster nodes and run deterministic integration tests on pull requests.',
    installCmd: 'uses: orbital-actions/ephemeral-cluster@v2',
    features: ['Spin-up in 1.4s', 'Consensus Verification', 'Automated Leak Check'],
  },
];

export const architectureRecipes: ArchitectureRecipe[] = [
  {
    id: 'recipe-financial-ledger',
    title: 'Strict Order Matching with Quorum Consensus',
    category: 'Fintech & Exchanges',
    complexity: 'Advanced',
    timeEstimate: '15 min read',
    description: 'Ensure absolute serializability and sub-millisecond dispatch for dual-sided transaction order matching engines using Orbital Core.',
    productsUsed: ['Orbital Core', 'Orbital Insight'],
    language: 'typescript',
    codeSnippet: `// Financial Ledger Transaction Dispatch
import { OrbitalClient } from '@orbital/sdk';

const orbital = new OrbitalClient({ apiKey: process.env.ORBITAL_PROD_KEY! });

export async function submitOrder(order: OrderPayload) {
  // Dispatch with deterministic idempotency to avoid double-spend
  return await orbital.workloads.dispatch({
    clusterId: 'nx-prod-us-east',
    idempotencyKey: \`order_\${order.accountId}_\${order.nonce}\`,
    priority: 'CRITICAL',
    payload: {
      account: order.accountId,
      instrument: order.symbol,
      amount: order.quantity,
      side: order.side,
      timestamp: Date.now(),
    },
  });
}`,
  },
  {
    id: 'recipe-exact-once-flow',
    title: 'Multi-Region Distributed Saga with Automatic Rollback',
    category: 'Workflows & State',
    complexity: 'Intermediate',
    timeEstimate: '10 min read',
    description: 'Orchestrate distributed transactions spanning payment gateways, inventory locks, and customer notifications with guaranteed rollback.',
    productsUsed: ['Orbital Flow', 'Orbital Edge'],
    language: 'typescript',
    codeSnippet: `// Exact-Once Saga Definition with Orbital Flow
import { defineWorkflow, step } from '@orbital/sdk/flow';

export const checkoutSaga = defineWorkflow({
  name: 'ecommerce-checkout-saga',
  steps: [
    step('lockInventory', {
      action: async (ctx) => inventoryService.hold(ctx.orderId, ctx.items),
      compensation: async (ctx) => inventoryService.release(ctx.orderId),
      timeoutMs: 500,
    }),
    step('chargeCard', {
      action: async (ctx) => paymentGateway.charge(ctx.amount, ctx.token),
      compensation: async (ctx) => paymentGateway.refund(ctx.chargeId),
      timeoutMs: 1500,
    }),
    step('recordLedger', {
      action: async (ctx) => ledgerService.commitEntry(ctx.receipt),
      strictConsensus: true,
    }),
  ],
});`,
  },
  {
    id: 'recipe-zero-copy-ingress',
    title: '0-RTT TLS Ingress with Wasm eBPF Rate Limiting',
    category: 'Networking & Edge',
    complexity: 'Advanced',
    timeEstimate: '12 min read',
    description: 'Configure high-throughput edge reverse proxy terminating TLS 1.3 in 0.4ms and filtering malicious DDoS bursts using compiled WebAssembly.',
    productsUsed: ['Orbital Edge'],
    language: 'bash',
    codeSnippet: `# Deploy Orbital Edge Ingress Rule with Wasm Token Bucket Filter
orbital edge route create \\
  --host="api.company.com" \\
  --upstream="http://10.0.4.12:8443" \\
  --tls-mode="strict-tls-1.3" \\
  --wasm-filter="./filters/token_bucket.wasm" \\
  --rate-limit="100000/sec" \\
  --zero-copy=true`,
  },
];
