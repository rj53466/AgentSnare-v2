import { ChangelogRelease } from '../types';

export const changelogData: ChangelogRelease[] = [
  {
    version: 'v2.8.0',
    date: 'September 14, 2026',
    badge: 'Major',
    summary: 'Sub-millisecond dispatch engine, native io_uring zero-copy buffer support, and automated multi-region quorum failover.',
    highlights: [
      'Introduced io_uring kernel-bypass socket pipelines in Orbital Edge, achieving 180µs median proxy latency.',
      'Deterministic state machine replication throughput increased by 38% under high concurrency.',
      'Automated multi-region quorum rebalancing allows surviving majorities to safely repartition without human intervention.',
      'Added native OpenTelemetry trace propagation headers across all gRPC and HTTP/2 control planes.',
    ],
    breakingChanges: [
      'Configuration format for Edge routes now requires TLS 1.3 as default minimum version; TLS 1.2 requires explicit opt-in.',
      'Deprecated legacy /v1/clusters API in favor of /v2/clusters.',
    ],
    fixes: [
      'Resolved race condition in Raft follower snapshot decompression during rapid node recycles.',
      'Fixed memory leak in long-lived SSE telemetry subscriptions on Darwin hosts.',
      'Corrected token bucket burst calculation during clock skew transitions.',
    ],
  },
  {
    version: 'v2.7.4',
    date: 'August 22, 2026',
    badge: 'Patch',
    summary: 'Maintenance release resolving edge proxy socket keep-alives and improving CLI output formatting.',
    highlights: [
      'Upstream connection pooling now recycles stale TCP sockets 30% faster.',
      'Added interactive cluster topology visualizer to the orbital cluster status CLI command.',
    ],
    fixes: [
      'Prevented occasional HTTP/2 RST_STREAM propagation when upstream resets during graceful drain.',
      'Corrected metrics Prometheus exporter timestamp alignment.',
    ],
  },
  {
    version: 'v2.7.0',
    date: 'July 18, 2026',
    badge: 'Minor',
    summary: 'Orbital Flow saga state machine engine GA, exact-once event deduplication, and WebAssembly edge filters.',
    highlights: [
      'Released Orbital Flow out of beta with verified zero-loss durability benchmarks.',
      'Embedded Wasm runtime allows custom request header manipulation and policy enforcement directly on edge ingress.',
      'Added Go, TypeScript, and Python SDK client libraries for automated workflow registration.',
    ],
    fixes: [
      'Fixed partition reassignment stall during consumer group rebalance.',
      'Optimized LSM-tree compaction thread pool sizing on high-core NUMA systems.',
    ],
  },
  {
    version: 'v2.6.2',
    date: 'May 30, 2026',
    badge: 'Security',
    summary: 'Cryptographic hardening of control plane communication and automated certificate rotation.',
    highlights: [
      'Enforced AEAD cipher suites (TLS_AES_256_GCM_SHA384 and CHACHA20_POLY1305_SHA256) across internal cluster gossip.',
      'Automated mTLS certificate rotation reduced downtime to 0ms via atomic keypair swapping.',
    ],
    fixes: [
      'Addressed timing variance in bearer token verification to guarantee constant-time string comparisons.',
    ],
  },
  {
    version: 'v2.5.0',
    date: 'April 12, 2026',
    badge: 'Minor',
    summary: 'Initial release of Orbital Insight observability mesh with columnar metrics storage and high-cardinality indexing.',
    highlights: [
      'Compressed time-series storage engine with 12:1 compression ratio on high-cardinality tags.',
      'NexQL query engine support for sub-100ms analytical aggregation across billions of datapoints.',
    ],
    fixes: [
      'Resolved intermittent lock contention on write-ahead segment rollover.',
    ],
  },
];
