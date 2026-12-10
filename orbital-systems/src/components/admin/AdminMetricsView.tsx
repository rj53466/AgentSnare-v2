import { useState, useEffect } from 'react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  LineChart,
  Line,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
} from 'recharts';
import {
  ArrowUpRight,
  ArrowDownRight,
  TrendingUp,
  Cpu,
  Clock,
  Radio,
  Layers,
  Globe2,
  HardDrive,
  ShieldCheck,
  Zap,
  Download,
  Check,
} from 'lucide-react';
import { Card } from '../ui/Card';
import { Tabs } from '../ui/Tabs';
import { Badge } from '../ui/Badge';
import { Button } from '../ui/Button';
import {
  hourly24TrafficData,
  hourly24PerformanceData,
  daily7TrafficData,
  daily7PerformanceData,
  hour1TrafficData,
  hour1PerformanceData,
  nodeMetricComparisons,
  httpStatusDistribution,
  TrafficDataPoint,
  PerformanceDataPoint,
} from '../../data/adminMetrics';

type TimeRange = '1h' | '24h' | '7d';
type TrafficMetricMode = 'requests' | 'bandwidth' | 'regions';
type PerfMetricMode = 'latency' | 'resources' | 'raft';

const chartMargin = { top: 10, right: 10, left: -20, bottom: 0 };
const gridProps = { strokeDasharray: '3 3', stroke: '#94a3b8', strokeOpacity: 0.2 } as const;
const xAxisProps = { dataKey: 'time', stroke: '#94a3b8', fontSize: 11, tickLine: false } as const;
const yAxisProps = { stroke: '#94a3b8', fontSize: 11, tickLine: false, axisLine: false } as const;
const legendProps = {
  verticalAlign: 'top',
  align: 'right',
  wrapperStyle: { paddingBottom: '10px', fontSize: '11px' },
  // Default legend text inherits the series colour; force a readable one, keep the swatch.
  formatter: (value: string) => (
    <span className="text-slate-700 dark:text-slate-300">{value}</span>
  ),
} as const;

function kpiTiles(timeRange: TimeRange, perfData: PerformanceDataPoint[]) {
  const latest = perfData[perfData.length - 1];
  return [
    {
      label: 'Total Edge Volume',
      icon: Globe2,
      tone: 'text-blue-600 dark:text-blue-400',
      value: timeRange === '7d' ? '342.8M' : timeRange === '1h' ? '3.2M' : '58.9k / s',
      delta: '+14.2%',
      deltaIcon: <ArrowUpRight className="w-3.5 h-3.5" />,
      good: true,
      footnote: 'Peak ingress 1,230 MB/s across 3 global regions',
    },
    {
      label: 'P99 Transit Latency',
      icon: Clock,
      tone: 'text-amber-500',
      value: `${latest?.p99Ms ?? 2.16}ms`,
      delta: '-0.12ms',
      deltaIcon: <ArrowDownRight className="w-3.5 h-3.5" />,
      good: true,
      footnote: 'P50 median: 0.73ms | SLA target < 2.50ms',
    },
    {
      label: 'Cluster CPU Saturation',
      icon: Cpu,
      tone: 'text-indigo-500',
      value: `${latest?.avgCpuPercent ?? 24}%`,
      delta: 'Target < 75%',
      deltaIcon: null,
      good: false,
      footnote: 'Aggregate memory utilization: 35% nominal',
    },
    {
      label: 'Success Rate (2xx)',
      icon: ShieldCheck,
      tone: 'text-emerald-700 dark:text-emerald-400',
      value: '99.98%',
      delta: '0.02% 5xx',
      deltaIcon: null,
      good: true,
      footnote: 'Zero active circuit-breaker trips recorded',
    },
  ];
}

export function AdminMetricsView() {
  const [timeRange, setTimeRange] = useState<TimeRange>('24h');
  const [trafficMode, setTrafficMode] = useState<TrafficMetricMode>('requests');
  const [perfMode, setPerfMode] = useState<PerfMetricMode>('latency');
  const [isLiveStreaming, setIsLiveStreaming] = useState(false);

  // Active datasets based on time range
  const [trafficData, setTrafficData] = useState<TrafficDataPoint[]>(hourly24TrafficData);
  const [perfData, setPerfData] = useState<PerformanceDataPoint[]>(hourly24PerformanceData);

  // Update datasets when time range changes
  useEffect(() => {
    if (timeRange === '1h') {
      setTrafficData(hour1TrafficData);
      setPerfData(hour1PerformanceData);
    } else if (timeRange === '7d') {
      setTrafficData(daily7TrafficData);
      setPerfData(daily7PerformanceData);
    } else {
      setTrafficData(hourly24TrafficData);
      setPerfData(hourly24PerformanceData);
    }
  }, [timeRange]);

  // Live simulation tick: injects subtle realistic fluctuation when live streaming is toggled
  useEffect(() => {
    if (!isLiveStreaming) return;

    const interval = setInterval(() => {
      setTrafficData((prev) => {
        if (!prev.length) return prev;
        const lastIdx = prev.length - 1;
        const lastItem = prev[lastIdx];
        const variance = (Math.random() - 0.48) * 600;
        const updatedLast: TrafficDataPoint = {
          ...lastItem,
          requests: Math.max(5000, Math.round(lastItem.requests + variance)),
          bandwidthMBps: Math.max(100, Math.round(lastItem.bandwidthMBps + variance * 0.02)),
        };
        const updated = [...prev];
        updated[lastIdx] = updatedLast;
        return updated;
      });

      setPerfData((prev) => {
        if (!prev.length) return prev;
        const lastIdx = prev.length - 1;
        const lastItem = prev[lastIdx];
        const updatedLast: PerformanceDataPoint = {
          ...lastItem,
          p99Ms: Number(Math.max(1.5, Math.min(4.5, lastItem.p99Ms + (Math.random() - 0.5) * 0.1)).toFixed(2)),
          avgCpuPercent: Math.max(15, Math.min(85, Math.round(lastItem.avgCpuPercent + (Math.random() - 0.5) * 3))),
        };
        const updated = [...prev];
        updated[lastIdx] = updatedLast;
        return updated;
      });
    }, 2400);

    return () => clearInterval(interval);
  }, [isLiveStreaming]);

  const [isExporting, setIsExporting] = useState(false);
  const [exportNotice, setExportNotice] = useState<string | null>(null);

  const handleExportCSV = () => {
    setIsExporting(true);
    try {
      // Build RFC 4180 standard CSV containing currently visualized telemetry metrics
      const headers = [
        'Timestamp',
        'Time_Range',
        'Requests_Per_Sec_RPS',
        'Bandwidth_MBps',
        'HTTP_2xx_Success',
        'HTTP_4xx_Client_Error',
        'HTTP_5xx_Server_Error',
        'Americas_Edge_RPS',
        'EMEA_Edge_RPS',
        'APAC_Edge_RPS',
        'P50_Latency_ms',
        'P95_Latency_ms',
        'P99_Latency_ms',
        'Cluster_Avg_CPU_Percent',
        'Cluster_Avg_Memory_Percent',
        'Storage_IOPS',
        'Raft_Consensus_Lag_ms',
      ];

      const rows = trafficData.map((traffic, index) => {
        const perf = perfData[index];
        return [
          traffic.time,
          timeRange,
          traffic.requests,
          traffic.bandwidthMBps,
          traffic.success2xx,
          traffic.client4xx,
          traffic.server5xx,
          traffic.edgeUS,
          traffic.edgeEU,
          traffic.edgeAPAC,
          perf ? perf.p50Ms : '',
          perf ? perf.p95Ms : '',
          perf ? perf.p99Ms : '',
          perf ? perf.avgCpuPercent : '',
          perf ? perf.avgMemoryPercent : '',
          perf ? perf.iops : '',
          perf ? perf.raftLagMs : '',
        ];
      });

      const csvRows = [
        headers.join(','),
        ...rows.map((row) =>
          row
            .map((val) => {
              const cell = val === null || val === undefined ? '' : String(val);
              return cell.includes(',') || cell.includes('"') || cell.includes('\n')
                ? `"${cell.replace(/"/g, '""')}"`
                : cell;
            })
            .join(',')
        ),
      ];

      const csvString = csvRows.join('\r\n');
      const blob = new Blob([csvString], { type: 'text/csv;charset=utf-8;' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      const dateStr = new Date().toISOString().slice(0, 10);
      const filename = `orbital-performance-metrics-${timeRange}-${dateStr}.csv`;
      link.setAttribute('href', url);
      link.setAttribute('download', filename);
      link.style.visibility = 'hidden';
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      URL.revokeObjectURL(url);

      setExportNotice(`Exported ${rows.length} rows (${timeRange}) to ${filename}`);
      setTimeout(() => setExportNotice(null), 3500);
    } catch (error) {
      console.error('Failed to export metrics to CSV:', error);
    } finally {
      setIsExporting(false);
    }
  };

  // Custom Chart Tooltip
  const CustomChartTooltip = ({ active, payload, label }: any) => {
    if (active && payload && payload.length) {
      return (
        <div className="bg-slate-900/95 dark:bg-slate-950/95 backdrop-blur-md border border-slate-700/80 p-3 rounded-lg shadow-xl text-left text-xs space-y-1.5 min-w-44 z-50">
          <div className="font-mono font-semibold text-slate-300 border-b border-slate-800 pb-1 flex items-center justify-between">
            <span>Time: {label}</span>
            <span className="text-[10px] text-blue-400 uppercase tracking-wider">Telemetry</span>
          </div>
          <div className="space-y-1 pt-1">
            {payload.map((entry: any, index: number) => (
              <div key={`item-${index}`} className="flex items-center justify-between gap-3">
                <div className="flex items-center gap-1.5">
                  <span
                    className="w-2.5 h-2.5 rounded-sm inline-block"
                    style={{ backgroundColor: entry.color || entry.stroke || entry.fill }}
                  />
                  <span className="text-slate-600 dark:text-slate-400 capitalize">{entry.name}:</span>
                </div>
                <span className="font-mono font-bold text-white">
                  {typeof entry.value === 'number'
                    ? entry.value > 1000
                      ? entry.value.toLocaleString()
                      : entry.value
                    : entry.value}
                  {entry.unit ? ` ${entry.unit}` : ''}
                </span>
              </div>
            ))}
          </div>
        </div>
      );
    }
    return null;
  };

  return (
    <div className="space-y-8 text-left">
      {/* Telemetry Control Bar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 shadow-sm">
        <div className="flex items-center gap-3">
          <div className="w-9 h-9 rounded-lg bg-blue-50 dark:bg-blue-950/60 border border-blue-200 dark:border-blue-900 flex items-center justify-center text-blue-600 dark:text-blue-400">
            <TrendingUp className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-sm sm:text-base font-bold text-slate-900 dark:text-white">
              Real-Time Traffic & System Performance Telemetry
            </h2>
            <p className="text-xs text-slate-600 dark:text-slate-400">
              Interactive metrics gathered from edge proxies, Raft quorum nodes, and storage WAL sinks
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2.5 flex-wrap">
          <Tabs
            activeTab={timeRange}
            onChange={(id) => setTimeRange(id as TimeRange)}
            tabs={[
              { id: '1h', label: '1H' },
              { id: '24h', label: '24H' },
              { id: '7d', label: '7D' },
            ]}
          />

          {/* Live streaming switch */}
          <button
            type="button"
            onClick={() => setIsLiveStreaming(!isLiveStreaming)}
            className={`px-3 py-1.5 rounded-lg text-xs font-semibold flex items-center gap-1.5 transition-colors cursor-pointer border ${
              isLiveStreaming
                ? 'bg-emerald-50 dark:bg-emerald-950/50 border-emerald-300 dark:border-emerald-800 text-emerald-700 dark:text-emerald-400'
                : 'bg-slate-50 dark:bg-slate-800 border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-400'
            }`}
          >
            <Radio className={`w-3.5 h-3.5 ${isLiveStreaming ? 'animate-pulse text-emerald-700 dark:text-emerald-400' : 'text-slate-600 dark:text-slate-400'}`} />
            <span>{isLiveStreaming ? 'Live Active' : 'Live Off'}</span>
          </button>

          {/* Export CSV button */}
          <Button
            id="admin-export-csv-btn"
            size="sm"
            variant="outline"
            onClick={handleExportCSV}
            isLoading={isExporting}
            leftIcon={exportNotice ? <Check className="w-3.5 h-3.5 text-emerald-700 dark:text-emerald-400" /> : <Download className="w-3.5 h-3.5" />}
            className={`cursor-pointer transition-all ${
              exportNotice
                ? 'border-emerald-500 text-emerald-700 dark:text-emerald-400 bg-emerald-50 dark:bg-emerald-950/40'
                : 'hover:border-slate-400 dark:hover:border-slate-600'
            }`}
            title="Download currently visualized performance and traffic metrics as a flat CSV file"
          >
            {exportNotice ? 'Exported!' : 'Export CSV'}
          </Button>
        </div>
      </div>

      {/* Export Status Notification Banner */}
      {exportNotice && (
        <div className="flex items-center justify-between p-3.5 rounded-xl bg-emerald-50 dark:bg-emerald-950/60 border border-emerald-200 dark:border-emerald-800 text-xs text-emerald-800 dark:text-emerald-200 shadow-sm animate-in fade-in duration-200">
          <div className="flex items-center gap-2">
            <Check className="w-4 h-4 text-emerald-700 dark:text-emerald-400 shrink-0" />
            <span>
              <strong className="font-semibold">Performance Telemetry Exported:</strong> {exportNotice}
            </span>
          </div>
          <span className="font-mono text-[11px] text-emerald-700 dark:text-emerald-400 hidden sm:inline">
            Flat File Format (RFC 4180 CSV)
          </span>
        </div>
      )}

      {/* Primary KPI Tiles with Trends */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {kpiTiles(timeRange, perfData).map((kpi) => (
          <Card key={kpi.label} className="p-5 space-y-2">
            <div className="flex items-center justify-between text-xs text-slate-600 dark:text-slate-400">
              <span className="font-medium">{kpi.label}</span>
              <kpi.icon className={`w-4 h-4 ${kpi.tone}`} />
            </div>
            <div className="flex items-baseline justify-between">
              <span className="text-2xl font-mono font-bold text-slate-900 dark:text-white">
                {kpi.value}
              </span>
              <span
                className={`text-xs font-mono flex items-center ${
                  kpi.good
                    ? 'text-emerald-700 dark:text-emerald-400 font-bold'
                    : 'text-slate-600 dark:text-slate-400'
                }`}
              >
                {kpi.deltaIcon}
                {kpi.delta}
              </span>
            </div>
            <p className="text-[11px] text-slate-600 dark:text-slate-400">{kpi.footnote}</p>
          </Card>
        ))}
      </div>

      {/* Main Visualizations Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
        {/* Chart 1: Site Traffic & Ingress Throughput (AreaChart) */}
        <Card className="lg:col-span-12 p-6 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-100 dark:border-slate-800 pb-4">
            <div>
              <div className="flex items-center gap-2">
                <span className="font-bold text-base text-slate-900 dark:text-white">
                  Site Traffic & Request Volume
                </span>
                <Badge variant="brand" size="sm">Ingress & Proxy Layer</Badge>
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-400 mt-0.5">
                Real-time request throughput across edge points of presence
              </p>
            </div>

            <Tabs
              activeTab={trafficMode}
              onChange={(id) => setTrafficMode(id as TrafficMetricMode)}
              tabs={[
                { id: 'requests', label: 'Requests / sec' },
                { id: 'bandwidth', label: 'Bandwidth (MB/s)' },
                { id: 'regions', label: 'Regional Splitting' },
              ]}
            />
          </div>

          {/* Area Chart Container */}
          <div className="h-80 w-full min-w-0 pt-2">
            <ResponsiveContainer width="100%" height="100%">
              {trafficMode === 'requests' ? (
                <AreaChart data={trafficData} margin={chartMargin}>
                  <defs>
                    <linearGradient id="colorRequests" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.35} />
                      <stop offset="95%" stopColor="#3b82f6" stopOpacity={0.0} />
                    </linearGradient>
                    <linearGradient id="colorSuccess" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#10b981" stopOpacity={0.3} />
                      <stop offset="95%" stopColor="#10b981" stopOpacity={0.0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid {...gridProps} />
                  <XAxis {...xAxisProps} axisLine={{ stroke: '#cbd5e1', strokeOpacity: 0.3 }} />
                  <YAxis {...yAxisProps} tickFormatter={(val) => `${(val / 1000).toFixed(0)}k`} />
                  <Tooltip content={<CustomChartTooltip />} />
                  <Legend {...legendProps} />
                  <Area
                    type="monotone"
                    dataKey="requests"
                    name="Total RPS"
                    stroke="#3b82f6"
                    strokeWidth={2}
                    fillOpacity={1}
                    fill="url(#colorRequests)"
                  />
                  <Area
                    type="monotone"
                    dataKey="success2xx"
                    name="2xx Validated"
                    stroke="#10b981"
                    strokeWidth={1.5}
                    fillOpacity={1}
                    fill="url(#colorSuccess)"
                  />
                </AreaChart>
              ) : trafficMode === 'bandwidth' ? (
                <AreaChart data={trafficData} margin={chartMargin}>
                  <defs>
                    <linearGradient id="colorBandwidth" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#8b5cf6" stopOpacity={0.4} />
                      <stop offset="95%" stopColor="#8b5cf6" stopOpacity={0.0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid {...gridProps} />
                  <XAxis {...xAxisProps} />
                  <YAxis {...yAxisProps} tickFormatter={(val) => `${val} MB/s`} />
                  <Tooltip content={<CustomChartTooltip />} />
                  <Legend {...legendProps} />
                  <Area
                    type="monotone"
                    dataKey="bandwidthMBps"
                    name="Throughput (MB/s)"
                    stroke="#8b5cf6"
                    strokeWidth={2.5}
                    fillOpacity={1}
                    fill="url(#colorBandwidth)"
                  />
                </AreaChart>
              ) : (
                <AreaChart data={trafficData} margin={chartMargin}>
                  <CartesianGrid {...gridProps} />
                  <XAxis {...xAxisProps} />
                  <YAxis {...yAxisProps} />
                  <Tooltip content={<CustomChartTooltip />} />
                  <Legend {...legendProps} />
                  <Area type="monotone" dataKey="edgeUS" name="Americas POP" stackId="1" stroke="#3b82f6" fill="#3b82f6" fillOpacity={0.7} />
                  <Area type="monotone" dataKey="edgeEU" name="EMEA POP" stackId="1" stroke="#10b981" fill="#10b981" fillOpacity={0.7} />
                  <Area type="monotone" dataKey="edgeAPAC" name="APAC POP" stackId="1" stroke="#f59e0b" fill="#f59e0b" fillOpacity={0.7} />
                </AreaChart>
              )}
            </ResponsiveContainer>
          </div>
        </Card>

        {/* Chart 2: System Performance & Latency Percentiles (LineChart) */}
        <Card className="lg:col-span-7 p-6 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-100 dark:border-slate-800 pb-4">
            <div>
              <div className="flex items-center gap-2">
                <span className="font-bold text-base text-slate-900 dark:text-white">
                  Latency & Performance Dynamics
                </span>
                <Badge variant="neutral" size="sm">End-to-End SLA</Badge>
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-400 mt-0.5">
                Deterministic transit latency across percentiles (P50, P95, P99)
              </p>
            </div>

            <Tabs
              activeTab={perfMode}
              onChange={(id) => setPerfMode(id as PerfMetricMode)}
              tabs={[
                { id: 'latency', label: 'Latency (ms)' },
                { id: 'resources', label: 'CPU / RAM %' },
                { id: 'raft', label: 'Consensus Lag' },
              ]}
            />
          </div>

          <div className="h-72 w-full min-w-0 pt-2">
            <ResponsiveContainer width="100%" height="100%">
              {perfMode === 'latency' ? (
                <LineChart data={perfData} margin={chartMargin}>
                  <CartesianGrid {...gridProps} />
                  <XAxis {...xAxisProps} />
                  <YAxis {...yAxisProps} tickFormatter={(val) => `${val}ms`} />
                  <Tooltip content={<CustomChartTooltip />} />
                  <Legend {...legendProps} />
                  <Line
                    type="monotone"
                    dataKey="p99Ms"
                    name="P99 Latency (ms)"
                    stroke="#ef4444"
                    strokeWidth={2}
                    dot={false}
                    activeDot={{ r: 4 }}
                  />
                  <Line
                    type="monotone"
                    dataKey="p95Ms"
                    name="P95 Latency (ms)"
                    stroke="#f59e0b"
                    strokeWidth={2}
                    dot={false}
                    activeDot={{ r: 4 }}
                  />
                  <Line
                    type="monotone"
                    dataKey="p50Ms"
                    name="P50 Median (ms)"
                    stroke="#10b981"
                    strokeWidth={2}
                    dot={false}
                    activeDot={{ r: 4 }}
                  />
                </LineChart>
              ) : perfMode === 'resources' ? (
                <LineChart data={perfData} margin={chartMargin}>
                  <CartesianGrid {...gridProps} />
                  <XAxis {...xAxisProps} />
                  <YAxis {...yAxisProps} tickFormatter={(val) => `${val}%`} />
                  <Tooltip content={<CustomChartTooltip />} />
                  <Legend {...legendProps} />
                  <Line
                    type="monotone"
                    dataKey="avgCpuPercent"
                    name="Avg Cluster CPU (%)"
                    stroke="#3b82f6"
                    strokeWidth={2}
                    dot={false}
                  />
                  <Line
                    type="monotone"
                    dataKey="avgMemoryPercent"
                    name="Avg Memory (%)"
                    stroke="#8b5cf6"
                    strokeWidth={2}
                    dot={false}
                  />
                </LineChart>
              ) : (
                <LineChart data={perfData} margin={chartMargin}>
                  <CartesianGrid {...gridProps} />
                  <XAxis {...xAxisProps} />
                  <YAxis {...yAxisProps} tickFormatter={(val) => `${val}ms`} />
                  <Tooltip content={<CustomChartTooltip />} />
                  <Legend {...legendProps} />
                  <Line
                    type="monotone"
                    dataKey="raftLagMs"
                    name="Raft Commit Roundtrip (ms)"
                    stroke="#06b6d4"
                    strokeWidth={2.5}
                    dot={false}
                  />
                </LineChart>
              )}
            </ResponsiveContainer>
          </div>
        </Card>

        {/* Chart 3: Cluster Node Resource Saturation (BarChart) */}
        <Card className="lg:col-span-5 p-6 space-y-4">
          <div className="border-b border-slate-100 dark:border-slate-800 pb-4">
            <div className="flex items-center gap-2">
              <span className="font-bold text-base text-slate-900 dark:text-white">
                Cluster Node Saturation
              </span>
              <Badge variant="brand" size="sm">Hardware Matrix</Badge>
            </div>
            <p className="text-xs text-slate-600 dark:text-slate-400 mt-0.5">
              Comparative CPU vs Memory utilization across active quorum nodes
            </p>
          </div>

          <div className="h-72 w-full min-w-0 pt-2">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={nodeMetricComparisons}
                margin={chartMargin}
              >
                <CartesianGrid {...gridProps} />
                <XAxis {...xAxisProps} dataKey="name" fontSize={10} tickFormatter={(name) => name.replace('nx-', '')} />
                <YAxis {...yAxisProps} tickFormatter={(val) => `${val}%`} />
                <Tooltip content={<CustomChartTooltip />} />
                <Legend {...legendProps} />
                <Bar dataKey="cpu" name="CPU (%)" fill="#3b82f6" radius={[4, 4, 0, 0]} />
                <Bar dataKey="memory" name="Memory (%)" fill="#6366f1" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Card>
      </div>

      {/* Auxiliary Status & Network IOPS Strip */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="p-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-3">
          <div className="flex items-center justify-between text-xs">
            <span className="font-bold text-slate-900 dark:text-white flex items-center gap-1.5">
              <Zap className="w-4 h-4 text-emerald-700 dark:text-emerald-400" />
              HTTP Status Breakdown
            </span>
            <span className="font-mono text-emerald-700 dark:text-emerald-400 font-bold">99.45% 2xx</span>
          </div>

          {/* Mini progress bar distribution */}
          <div className="w-full h-3 rounded-full bg-slate-100 dark:bg-slate-800 flex overflow-hidden">
            {httpStatusDistribution.map((item, idx) => (
              <div
                key={idx}
                style={{ width: `${item.percentage}%`, backgroundColor: item.fill }}
                title={`${item.code}: ${item.count.toLocaleString()} (${item.percentage}%)`}
              />
            ))}
          </div>

          <div className="grid grid-cols-2 gap-2 text-[11px] pt-1">
            {httpStatusDistribution.map((item, idx) => (
              <div key={idx} className="flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full" style={{ backgroundColor: item.fill }} />
                <span className="text-slate-600 dark:text-slate-400 truncate">{item.code}:</span>
                <span className="font-mono font-bold text-slate-800 dark:text-slate-200">{item.percentage}%</span>
              </div>
            ))}
          </div>
        </div>

        <div className="p-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-3">
          <div className="flex items-center justify-between text-xs">
            <span className="font-bold text-slate-900 dark:text-white flex items-center gap-1.5">
              <HardDrive className="w-4 h-4 text-blue-600 dark:text-blue-400" />
              Disk WAL & Storage IOPS
            </span>
            <span className="font-mono text-blue-600 dark:text-blue-400 font-bold">11.2k IOPS</span>
          </div>
          <div className="text-xs text-slate-600 dark:text-slate-300 space-y-2">
            <div className="flex items-center justify-between">
              <span>Write-Ahead Log Sync:</span>
              <span className="font-mono font-bold text-slate-900 dark:text-white">0.18ms</span>
            </div>
            <div className="flex items-center justify-between">
              <span>SSTable Compaction Queue:</span>
              <span className="font-mono font-bold text-emerald-700 dark:text-emerald-400">0 pending</span>
            </div>
            <div className="flex items-center justify-between">
              <span>Zero-Copy io_uring Bypass:</span>
              <span className="font-mono font-bold text-blue-600 dark:text-blue-400">Active</span>
            </div>
          </div>
        </div>

        <div className="p-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-3">
          <div className="flex items-center justify-between text-xs">
            <span className="font-bold text-slate-900 dark:text-white flex items-center gap-1.5">
              <Layers className="w-4 h-4 text-purple-500" />
              Edge TLS Termination
            </span>
            <span className="font-mono text-purple-600 dark:text-purple-400 font-bold">TLS 1.3 Strict</span>
          </div>
          <div className="text-xs text-slate-600 dark:text-slate-300 space-y-2">
            <div className="flex items-center justify-between">
              <span>Handshake Time (0-RTT):</span>
              <span className="font-mono font-bold text-slate-900 dark:text-white">0.41ms</span>
            </div>
            <div className="flex items-center justify-between">
              <span>Cert Auto-Renewal:</span>
              <span className="font-mono font-bold text-emerald-700 dark:text-emerald-400">Valid (82d)</span>
            </div>
            <div className="flex items-center justify-between">
              <span>Wasm Edge Filters:</span>
              <span className="font-mono font-bold text-slate-900 dark:text-white">4 active rules</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
