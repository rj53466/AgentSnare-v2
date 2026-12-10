export interface TrafficDataPoint {
  time: string;
  requests: number;        // Requests per second (RPS)
  bandwidthMBps: number;   // Ingress + Egress MB/s
  success2xx: number;      // 2xx count
  client4xx: number;       // 4xx count
  server5xx: number;       // 5xx count
  edgeUS: number;          // RPS routed to Americas
  edgeEU: number;          // RPS routed to EMEA
  edgeAPAC: number;        // RPS routed to APAC
}

export interface PerformanceDataPoint {
  time: string;
  p50Ms: number;
  p95Ms: number;
  p99Ms: number;
  avgCpuPercent: number;
  avgMemoryPercent: number;
  iops: number;
  raftLagMs: number;
}

export interface NodeMetricComparison {
  name: string;
  role: string;
  cpu: number;
  memory: number;
  iops: number;
  networkGbps: number;
}

// 24-hour hourly dataset
export const hourly24TrafficData: TrafficDataPoint[] = [
  { time: '00:00', requests: 18200, bandwidthMBps: 340, success2xx: 18120, client4xx: 76, server5xx: 4, edgeUS: 9100, edgeEU: 5900, edgeAPAC: 3200 },
  { time: '01:00', requests: 16100, bandwidthMBps: 310, success2xx: 16035, client4xx: 62, server5xx: 3, edgeUS: 7800, edgeEU: 5100, edgeAPAC: 3200 },
  { time: '02:00', requests: 14400, bandwidthMBps: 280, success2xx: 14348, client4xx: 50, server5xx: 2, edgeUS: 6600, edgeEU: 4600, edgeAPAC: 3200 },
  { time: '03:00', requests: 13900, bandwidthMBps: 270, success2xx: 13852, client4xx: 46, server5xx: 2, edgeUS: 6100, edgeEU: 4300, edgeAPAC: 3500 },
  { time: '04:00', requests: 15800, bandwidthMBps: 300, success2xx: 15740, client4xx: 58, server5xx: 2, edgeUS: 6500, edgeEU: 5200, edgeAPAC: 4100 },
  { time: '05:00', requests: 19400, bandwidthMBps: 380, success2xx: 19325, client4xx: 72, server5xx: 3, edgeUS: 7400, edgeEU: 7100, edgeAPAC: 4900 },
  { time: '06:00', requests: 25600, bandwidthMBps: 510, success2xx: 25490, client4xx: 104, server5xx: 6, edgeUS: 9800, edgeEU: 9900, edgeAPAC: 5900 },
  { time: '07:00', requests: 33100, bandwidthMBps: 680, success2xx: 32950, client4xx: 142, server5xx: 8, edgeUS: 13200, edgeEU: 13100, edgeAPAC: 6800 },
  { time: '08:00', requests: 42800, bandwidthMBps: 870, success2xx: 42610, client4xx: 181, server5xx: 9, edgeUS: 18400, edgeEU: 16700, edgeAPAC: 7700 },
  { time: '09:00', requests: 49200, bandwidthMBps: 990, success2xx: 48980, client4xx: 208, server5xx: 12, edgeUS: 22100, edgeEU: 18800, edgeAPAC: 8300 },
  { time: '10:00', requests: 52400, bandwidthMBps: 1060, success2xx: 52160, client4xx: 226, server5xx: 14, edgeUS: 24200, edgeEU: 19700, edgeAPAC: 8500 },
  { time: '11:00', requests: 54100, bandwidthMBps: 1110, success2xx: 53850, client4xx: 235, server5xx: 15, edgeUS: 25300, edgeEU: 20100, edgeAPAC: 8700 },
  { time: '12:00', requests: 51900, bandwidthMBps: 1040, success2xx: 51670, client4xx: 218, server5xx: 12, edgeUS: 24100, edgeEU: 19400, edgeAPAC: 8400 },
  { time: '13:00', requests: 53800, bandwidthMBps: 1090, success2xx: 53560, client4xx: 227, server5xx: 13, edgeUS: 25200, edgeEU: 20100, edgeAPAC: 8500 },
  { time: '14:00', requests: 56700, bandwidthMBps: 1180, success2xx: 56450, client4xx: 236, server5xx: 14, edgeUS: 27100, edgeEU: 20800, edgeAPAC: 8800 },
  { time: '15:00', requests: 58900, bandwidthMBps: 1230, success2xx: 58630, client4xx: 254, server5xx: 16, edgeUS: 28900, edgeEU: 21100, edgeAPAC: 8900 },
  { time: '16:00', requests: 57400, bandwidthMBps: 1200, success2xx: 57150, client4xx: 238, server5xx: 12, edgeUS: 28400, edgeEU: 20300, edgeAPAC: 8700 },
  { time: '17:00', requests: 52100, bandwidthMBps: 1080, success2xx: 51880, client4xx: 211, server5xx: 9, edgeUS: 25900, edgeEU: 18100, edgeAPAC: 8100 },
  { time: '18:00', requests: 46300, bandwidthMBps: 940, success2xx: 46110, client4xx: 182, server5xx: 8, edgeUS: 23400, edgeEU: 15600, edgeAPAC: 7300 },
  { time: '19:00', requests: 41200, bandwidthMBps: 820, success2xx: 41030, client4xx: 163, server5xx: 7, edgeUS: 21100, edgeEU: 13700, edgeAPAC: 6400 },
  { time: '20:00', requests: 36700, bandwidthMBps: 710, success2xx: 36550, client4xx: 144, server5xx: 6, edgeUS: 18900, edgeEU: 12100, edgeAPAC: 5700 },
  { time: '21:00', requests: 31200, bandwidthMBps: 610, success2xx: 31080, client4xx: 115, server5xx: 5, edgeUS: 16200, edgeEU: 10100, edgeAPAC: 4900 },
  { time: '22:00', requests: 25800, bandwidthMBps: 490, success2xx: 25700, client4xx: 96, server5xx: 4, edgeUS: 13300, edgeEU: 8200, edgeAPAC: 4300 },
  { time: '23:00', requests: 21400, bandwidthMBps: 410, success2xx: 21310, client4xx: 86, server5xx: 4, edgeUS: 10900, edgeEU: 6900, edgeAPAC: 3600 },
];

export const hourly24PerformanceData: PerformanceDataPoint[] = [
  { time: '00:00', p50Ms: 0.72, p95Ms: 1.41, p99Ms: 2.12, avgCpuPercent: 22, avgMemoryPercent: 34, iops: 4200, raftLagMs: 0.18 },
  { time: '01:00', p50Ms: 0.69, p95Ms: 1.38, p99Ms: 2.05, avgCpuPercent: 20, avgMemoryPercent: 34, iops: 3900, raftLagMs: 0.17 },
  { time: '02:00', p50Ms: 0.68, p95Ms: 1.34, p99Ms: 1.98, avgCpuPercent: 19, avgMemoryPercent: 33, iops: 3600, raftLagMs: 0.16 },
  { time: '03:00', p50Ms: 0.67, p95Ms: 1.32, p99Ms: 1.94, avgCpuPercent: 18, avgMemoryPercent: 33, iops: 3500, raftLagMs: 0.16 },
  { time: '04:00', p50Ms: 0.70, p95Ms: 1.36, p99Ms: 2.02, avgCpuPercent: 21, avgMemoryPercent: 34, iops: 3800, raftLagMs: 0.17 },
  { time: '05:00', p50Ms: 0.74, p95Ms: 1.44, p99Ms: 2.15, avgCpuPercent: 25, avgMemoryPercent: 35, iops: 4400, raftLagMs: 0.19 },
  { time: '06:00', p50Ms: 0.79, p95Ms: 1.55, p99Ms: 2.34, avgCpuPercent: 32, avgMemoryPercent: 38, iops: 5600, raftLagMs: 0.22 },
  { time: '07:00', p50Ms: 0.85, p95Ms: 1.68, p99Ms: 2.58, avgCpuPercent: 39, avgMemoryPercent: 41, iops: 6900, raftLagMs: 0.25 },
  { time: '08:00', p50Ms: 0.94, p95Ms: 1.84, p99Ms: 2.85, avgCpuPercent: 48, avgMemoryPercent: 45, iops: 8400, raftLagMs: 0.29 },
  { time: '09:00', p50Ms: 1.02, p95Ms: 1.96, p99Ms: 3.10, avgCpuPercent: 54, avgMemoryPercent: 48, iops: 9500, raftLagMs: 0.32 },
  { time: '10:00', p50Ms: 1.05, p95Ms: 2.02, p99Ms: 3.22, avgCpuPercent: 56, avgMemoryPercent: 50, iops: 9900, raftLagMs: 0.34 },
  { time: '11:00', p50Ms: 1.08, p95Ms: 2.08, p99Ms: 3.31, avgCpuPercent: 58, avgMemoryPercent: 51, iops: 10200, raftLagMs: 0.35 },
  { time: '12:00', p50Ms: 1.04, p95Ms: 1.99, p99Ms: 3.18, avgCpuPercent: 55, avgMemoryPercent: 49, iops: 9800, raftLagMs: 0.33 },
  { time: '13:00', p50Ms: 1.07, p95Ms: 2.05, p99Ms: 3.28, avgCpuPercent: 57, avgMemoryPercent: 50, iops: 10100, raftLagMs: 0.34 },
  { time: '14:00', p50Ms: 1.11, p95Ms: 2.14, p99Ms: 3.42, avgCpuPercent: 61, avgMemoryPercent: 52, iops: 10700, raftLagMs: 0.37 },
  { time: '15:00', p50Ms: 1.14, p95Ms: 2.19, p99Ms: 3.52, avgCpuPercent: 63, avgMemoryPercent: 54, iops: 11200, raftLagMs: 0.39 },
  { time: '16:00', p50Ms: 1.12, p95Ms: 2.15, p99Ms: 3.44, avgCpuPercent: 62, avgMemoryPercent: 53, iops: 10900, raftLagMs: 0.38 },
  { time: '17:00', p50Ms: 1.06, p95Ms: 2.04, p99Ms: 3.24, avgCpuPercent: 56, avgMemoryPercent: 50, iops: 9900, raftLagMs: 0.34 },
  { time: '18:00', p50Ms: 0.98, p95Ms: 1.91, p99Ms: 2.98, avgCpuPercent: 50, avgMemoryPercent: 47, iops: 8900, raftLagMs: 0.30 },
  { time: '19:00', p50Ms: 0.92, p95Ms: 1.78, p99Ms: 2.76, avgCpuPercent: 45, avgMemoryPercent: 44, iops: 8000, raftLagMs: 0.27 },
  { time: '20:00', p50Ms: 0.87, p95Ms: 1.69, p99Ms: 2.59, avgCpuPercent: 41, avgMemoryPercent: 42, iops: 7200, raftLagMs: 0.25 },
  { time: '21:00', p50Ms: 0.81, p95Ms: 1.58, p99Ms: 2.41, avgCpuPercent: 35, avgMemoryPercent: 39, iops: 6300, raftLagMs: 0.23 },
  { time: '22:00', p50Ms: 0.77, p95Ms: 1.49, p99Ms: 2.26, avgCpuPercent: 29, avgMemoryPercent: 37, iops: 5400, raftLagMs: 0.20 },
  { time: '23:00', p50Ms: 0.73, p95Ms: 1.43, p99Ms: 2.16, avgCpuPercent: 24, avgMemoryPercent: 35, iops: 4700, raftLagMs: 0.18 },
];

// 7-day daily dataset
export const daily7TrafficData: TrafficDataPoint[] = [
  { time: 'Mon', requests: 46200, bandwidthMBps: 920, success2xx: 46010, client4xx: 180, server5xx: 10, edgeUS: 22100, edgeEU: 16200, edgeAPAC: 7900 },
  { time: 'Tue', requests: 51800, bandwidthMBps: 1050, success2xx: 51590, client4xx: 198, server5xx: 12, edgeUS: 24800, edgeEU: 18400, edgeAPAC: 8600 },
  { time: 'Wed', requests: 55400, bandwidthMBps: 1140, success2xx: 55180, client4xx: 206, server5xx: 14, edgeUS: 26600, edgeEU: 19800, edgeAPAC: 9000 },
  { time: 'Thu', requests: 54900, bandwidthMBps: 1120, success2xx: 54685, client4xx: 202, server5xx: 13, edgeUS: 26300, edgeEU: 19600, edgeAPAC: 9000 },
  { time: 'Fri', requests: 57800, bandwidthMBps: 1190, success2xx: 57570, client4xx: 215, server5xx: 15, edgeUS: 27900, edgeEU: 20500, edgeAPAC: 9400 },
  { time: 'Sat', requests: 38200, bandwidthMBps: 760, success2xx: 38080, client4xx: 114, server5xx: 6, edgeUS: 18400, edgeEU: 13500, edgeAPAC: 6300 },
  { time: 'Sun', requests: 34100, bandwidthMBps: 680, success2xx: 33990, client4xx: 105, server5xx: 5, edgeUS: 16500, edgeEU: 12100, edgeAPAC: 5500 },
];

export const daily7PerformanceData: PerformanceDataPoint[] = [
  { time: 'Mon', p50Ms: 0.92, p95Ms: 1.82, p99Ms: 2.82, avgCpuPercent: 46, avgMemoryPercent: 45, iops: 8300, raftLagMs: 0.28 },
  { time: 'Tue', p50Ms: 1.01, p95Ms: 1.98, p99Ms: 3.12, avgCpuPercent: 52, avgMemoryPercent: 49, iops: 9400, raftLagMs: 0.32 },
  { time: 'Wed', p50Ms: 1.06, p95Ms: 2.06, p99Ms: 3.32, avgCpuPercent: 57, avgMemoryPercent: 51, iops: 10100, raftLagMs: 0.35 },
  { time: 'Thu', p50Ms: 1.04, p95Ms: 2.02, p99Ms: 3.25, avgCpuPercent: 56, avgMemoryPercent: 50, iops: 9900, raftLagMs: 0.34 },
  { time: 'Fri', p50Ms: 1.12, p95Ms: 2.18, p99Ms: 3.49, avgCpuPercent: 62, avgMemoryPercent: 53, iops: 10800, raftLagMs: 0.38 },
  { time: 'Sat', p50Ms: 0.84, p95Ms: 1.62, p99Ms: 2.48, avgCpuPercent: 37, avgMemoryPercent: 40, iops: 6700, raftLagMs: 0.24 },
  { time: 'Sun', p50Ms: 0.79, p95Ms: 1.54, p99Ms: 2.32, avgCpuPercent: 33, avgMemoryPercent: 38, iops: 5900, raftLagMs: 0.21 },
];

// 1-hour 5-minute dataset
export const hour1TrafficData: TrafficDataPoint[] = [
  { time: '10:00', requests: 51200, bandwidthMBps: 1040, success2xx: 50980, client4xx: 208, server5xx: 12, edgeUS: 23800, edgeEU: 19100, edgeAPAC: 8300 },
  { time: '10:05', requests: 51800, bandwidthMBps: 1050, success2xx: 51570, client4xx: 218, server5xx: 12, edgeUS: 24100, edgeEU: 19300, edgeAPAC: 8400 },
  { time: '10:10', requests: 52400, bandwidthMBps: 1070, success2xx: 52170, client4xx: 216, server5xx: 14, edgeUS: 24300, edgeEU: 19600, edgeAPAC: 8500 },
  { time: '10:15', requests: 53100, bandwidthMBps: 1090, success2xx: 52860, client4xx: 227, server5xx: 13, edgeUS: 24700, edgeEU: 19800, edgeAPAC: 8600 },
  { time: '10:20', requests: 52900, bandwidthMBps: 1080, success2xx: 52665, client4xx: 222, server5xx: 13, edgeUS: 24500, edgeEU: 19800, edgeAPAC: 8600 },
  { time: '10:25', requests: 53800, bandwidthMBps: 1110, success2xx: 53560, client4xx: 226, server5xx: 14, edgeUS: 25100, edgeEU: 20000, edgeAPAC: 8700 },
  { time: '10:30', requests: 54600, bandwidthMBps: 1130, success2xx: 54350, client4xx: 235, server5xx: 15, edgeUS: 25600, edgeEU: 20200, edgeAPAC: 8800 },
  { time: '10:35', requests: 55200, bandwidthMBps: 1140, success2xx: 54950, client4xx: 236, server5xx: 14, edgeUS: 25900, edgeEU: 20400, edgeAPAC: 8900 },
  { time: '10:40', requests: 54900, bandwidthMBps: 1130, success2xx: 54660, client4xx: 226, server5xx: 14, edgeUS: 25700, edgeEU: 20300, edgeAPAC: 8900 },
  { time: '10:45', requests: 54200, bandwidthMBps: 1120, success2xx: 53965, client4xx: 222, server5xx: 13, edgeUS: 25300, edgeEU: 20100, edgeAPAC: 8800 },
  { time: '10:50', requests: 53700, bandwidthMBps: 1100, success2xx: 53470, client4xx: 218, server5xx: 12, edgeUS: 25000, edgeEU: 20000, edgeAPAC: 8700 },
  { time: '10:55', requests: 54100, bandwidthMBps: 1110, success2xx: 53870, client4xx: 217, server5xx: 13, edgeUS: 25200, edgeEU: 20200, edgeAPAC: 8700 },
];

export const hour1PerformanceData: PerformanceDataPoint[] = [
  { time: '10:00', p50Ms: 1.02, p95Ms: 1.98, p99Ms: 3.14, avgCpuPercent: 54, avgMemoryPercent: 49, iops: 9700, raftLagMs: 0.33 },
  { time: '10:05', p50Ms: 1.04, p95Ms: 2.01, p99Ms: 3.19, avgCpuPercent: 55, avgMemoryPercent: 49, iops: 9800, raftLagMs: 0.33 },
  { time: '10:10', p50Ms: 1.05, p95Ms: 2.03, p99Ms: 3.22, avgCpuPercent: 56, avgMemoryPercent: 50, iops: 9900, raftLagMs: 0.34 },
  { time: '10:15', p50Ms: 1.07, p95Ms: 2.06, p99Ms: 3.27, avgCpuPercent: 57, avgMemoryPercent: 50, iops: 10100, raftLagMs: 0.34 },
  { time: '10:20', p50Ms: 1.06, p95Ms: 2.04, p99Ms: 3.25, avgCpuPercent: 56, avgMemoryPercent: 50, iops: 10000, raftLagMs: 0.34 },
  { time: '10:25', p50Ms: 1.08, p95Ms: 2.08, p99Ms: 3.30, avgCpuPercent: 58, avgMemoryPercent: 51, iops: 10200, raftLagMs: 0.35 },
  { time: '10:30', p50Ms: 1.10, p95Ms: 2.11, p99Ms: 3.36, avgCpuPercent: 59, avgMemoryPercent: 51, iops: 10400, raftLagMs: 0.36 },
  { time: '10:35', p50Ms: 1.12, p95Ms: 2.14, p99Ms: 3.40, avgCpuPercent: 60, avgMemoryPercent: 52, iops: 10600, raftLagMs: 0.36 },
  { time: '10:40', p50Ms: 1.10, p95Ms: 2.12, p99Ms: 3.38, avgCpuPercent: 59, avgMemoryPercent: 52, iops: 10500, raftLagMs: 0.35 },
  { time: '10:45', p50Ms: 1.08, p95Ms: 2.09, p99Ms: 3.32, avgCpuPercent: 58, avgMemoryPercent: 51, iops: 10300, raftLagMs: 0.35 },
  { time: '10:50', p50Ms: 1.06, p95Ms: 2.06, p99Ms: 3.28, avgCpuPercent: 57, avgMemoryPercent: 50, iops: 10100, raftLagMs: 0.34 },
  { time: '10:55', p50Ms: 1.07, p95Ms: 2.07, p99Ms: 3.31, avgCpuPercent: 58, avgMemoryPercent: 51, iops: 10200, raftLagMs: 0.35 },
];

// Node resource comparison
export const nodeMetricComparisons: NodeMetricComparison[] = [
  { name: 'nx-node-01', role: 'Leader', cpu: 24, memory: 38, iops: 11200, networkGbps: 8.4 },
  { name: 'nx-node-02', role: 'Follower', cpu: 19, memory: 36, iops: 9400, networkGbps: 7.2 },
  { name: 'nx-node-03', role: 'Follower', cpu: 21, memory: 37, iops: 9600, networkGbps: 7.5 },
  { name: 'nx-edge-01', role: 'Edge Ingress', cpu: 45, memory: 22, iops: 4800, networkGbps: 18.6 },
  { name: 'nx-edge-02', role: 'Edge Ingress', cpu: 41, memory: 23, iops: 4500, networkGbps: 17.9 },
  { name: 'nx-flow-01', role: 'Ingest Sink', cpu: 58, memory: 64, iops: 14200, networkGbps: 12.1 },
];

export const httpStatusDistribution = [
  { code: '2xx Success', count: 1248920, percentage: 99.45, fill: '#10b981' },
  { code: '3xx Redirect', count: 4210, percentage: 0.34, fill: '#3b82f6' },
  { code: '4xx Client Err', count: 2410, percentage: 0.19, fill: '#f59e0b' },
  { code: '5xx Server Err', count: 182, percentage: 0.02, fill: '#ef4444' },
];
