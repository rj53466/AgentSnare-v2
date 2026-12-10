import { ApiEndpoint } from '../types';

export const apiEndpointsData: ApiEndpoint[] = [
  {
    id: 'get-clusters',
    method: 'GET',
    path: '/v2/clusters',
    tag: 'Clusters',
    summary: 'List active clusters',
    description: 'Retrieve a paginated list of all active Orbital clusters, their consensus health, Raft term, and voter node topology.',
    parameters: [
      { name: 'region', type: 'string', in: 'query', required: false, description: 'Filter clusters by geographic region (e.g. us-east-1, eu-central-1)' },
      { name: 'limit', type: 'integer', in: 'query', required: false, description: 'Maximum number of items to return (default: 20, max: 100)' },
      { name: 'Authorization', type: 'string', in: 'header', required: true, description: 'Bearer API token: Bearer nx_live_...' },
    ],
    response200Example: `{
  "status": "success",
  "data": {
    "total": 3,
    "clusters": [
      {
        "id": "nx-prod-us-east",
        "name": "Production US East",
        "status": "HEALTHY",
        "region": "us-east-1",
        "leaderNode": "node-1.us-east-1a.internal",
        "activeNodes": 5,
        "raftTerm": 42,
        "dispatchLatencyMs": 0.84,
        "updatedAt": "2026-09-19T04:00:00Z"
      },
      {
        "id": "nx-prod-eu-west",
        "name": "Production EU Central",
        "status": "HEALTHY",
        "region": "eu-central-1",
        "leaderNode": "node-2.eu-central-1b.internal",
        "activeNodes": 3,
        "raftTerm": 19,
        "dispatchLatencyMs": 1.12,
        "updatedAt": "2026-09-19T04:00:00Z"
      }
    ]
  }
}`,
    responseErrorExample: `{
  "status": "error",
  "code": "ERR_UNAUTHORIZED",
  "message": "Supplied API bearer token is invalid or expired."
}`,
  },
  {
    id: 'post-workload',
    method: 'POST',
    path: '/v2/workloads',
    tag: 'Workloads',
    summary: 'Submit deterministic workload',
    description: 'Register and execute a new deterministic workload on the designated cluster with Raft-committed constraints.',
    parameters: [
      { name: 'Authorization', type: 'string', in: 'header', required: true, description: 'Bearer API token: Bearer nx_live_...' },
      { name: 'X-Cluster-ID', type: 'string', in: 'header', required: true, description: 'Target cluster identifier' },
    ],
    requestBodyExample: `{
  "name": "settlement-pipeline-v2",
  "replicas": 3,
  "executionMode": "DETERMINISTIC",
  "maxLatencyMs": 5,
  "environment": {
    "LOG_LEVEL": "info",
    "BATCH_SIZE": "5000"
  },
  "resourceLimits": {
    "cpuCores": 4.0,
    "memoryMb": 8192
  }
}`,
    response200Example: `{
  "status": "success",
  "data": {
    "workloadId": "wkl_89f023e1-77b4-429a",
    "status": "PROVISIONED",
    "clusterId": "nx-prod-us-east",
    "assignedNodes": [
      "node-1.us-east-1a.internal",
      "node-2.us-east-1b.internal",
      "node-3.us-east-1c.internal"
    ],
    "committedTerm": 42,
    "consensusIndex": 1849204,
    "createdAt": "2026-09-19T04:15:30Z"
  }
}`,
    responseErrorExample: `{
  "status": "error",
  "code": "ERR_INSUFFICIENT_QUORUM",
  "message": "Target cluster does not have minimum voting nodes to guarantee deterministic placement."
}`,
  },
  {
    id: 'get-workloads',
    method: 'GET',
    path: '/v2/workloads',
    tag: 'Workloads',
    summary: 'List running workloads',
    description: 'Query all active workloads across registered clusters with operational state, replica health, and latency statistics.',
    parameters: [
      { name: 'clusterId', type: 'string', in: 'query', required: false, description: 'Filter by specific cluster' },
      { name: 'status', type: 'string', in: 'query', required: false, description: 'Filter by state: RUNNING, PAUSED, DEGRADED' },
      { name: 'Authorization', type: 'string', in: 'header', required: true, description: 'Bearer API token' },
    ],
    response200Example: `{
  "status": "success",
  "data": {
    "count": 2,
    "items": [
      {
        "id": "wkl_89f023e1",
        "name": "payment-settlement-worker",
        "clusterId": "nx-prod-us-east",
        "status": "RUNNING",
        "healthyReplicas": 3,
        "targetReplicas": 3,
        "p99LatencyMs": 1.15
      }
    ]
  }
}`,
    responseErrorExample: `{
  "status": "error",
  "code": "ERR_FORBIDDEN",
  "message": "Token lacks read permission for specified namespace."
}`,
  },
  {
    id: 'post-routes',
    method: 'POST',
    path: '/v2/edge/routes',
    tag: 'Edge Ingress',
    summary: 'Configure edge routing rule',
    description: 'Deploy or hot-reload an ingress route on the Orbital Edge proxy mesh with microsecond reconfiguration.',
    parameters: [
      { name: 'Authorization', type: 'string', in: 'header', required: true, description: 'Bearer API token' },
    ],
    requestBodyExample: `{
  "host": "api.production.internal",
  "pathPrefix": "/api/v2/stream",
  "upstreamPool": "stream-workers-pool",
  "timeoutMs": 1500,
  "circuitBreaker": {
    "consecutiveErrors": 5,
    "recoveryWindowMs": 10000
  }
}`,
    response200Example: `{
  "status": "success",
  "data": {
    "routeId": "rt_2901a8c3",
    "status": "PROPAGATED",
    "propagationTimeMs": 12.4,
    "edgeNodesUpdated": 28
  }
}`,
    responseErrorExample: `{
  "status": "error",
  "code": "ERR_INVALID_ROUTE_SYNTAX",
  "message": "Specified pathPrefix contains illegal regex tokens."
}`,
  },
  {
    id: 'get-metrics',
    method: 'GET',
    path: '/v2/metrics/query',
    tag: 'Observability',
    summary: 'Query telemetry time-series',
    description: 'Execute high-speed time-series queries over cluster latency, throughput, and error rates using NexQL or PromQL.',
    parameters: [
      { name: 'query', type: 'string', in: 'query', required: true, description: 'NexQL expression (e.g. rate(cluster_reqs_total[5m]))' },
      { name: 'step', type: 'string', in: 'query', required: false, description: 'Sampling resolution (e.g. 15s, 1m)' },
      { name: 'Authorization', type: 'string', in: 'header', required: true, description: 'Bearer API token' },
    ],
    response200Example: `{
  "status": "success",
  "data": {
    "resultType": "matrix",
    "result": [
      {
        "metric": { "service": "payment-api", "cluster": "nx-prod-us-east" },
        "values": [
          [1789785600, "14205.2"],
          [1789785615, "14310.8"],
          [1789785630, "14189.5"]
        ]
      }
    ]
  }
}`,
    responseErrorExample: `{
  "status": "error",
  "code": "ERR_QUERY_TIMEOUT",
  "message": "Query exceeded maximum execution window of 5000ms."
}`,
  },
];
