import { useEffect, useState } from 'react';
import {
  Shield,
  ToggleLeft,
  ToggleRight,
  Save,
  Check,
  Activity,
  Server,
  Flag,
  Users,
  FileCode,
  ShieldCheck,
} from 'lucide-react';
import { Button } from '../components/ui/Button';
import { Card } from '../components/ui/Card';
import { Tabs } from '../components/ui/Tabs';
import { Badge } from '../components/ui/Badge';
import { PageContainer } from '../components/layout/PageContainer';
import { useRouter } from '../context/RouterContext';
import { AdminMetricsView } from '../components/admin/AdminMetricsView';
import {
  adminClusterNodes,
  adminRecentActivity,
  adminUsers,
  AdminClusterNode,
  AdminActivityItem,
} from '../data/adminData';

type AdminSection = 'metrics' | 'nodes' | 'users' | 'flags' | 'audit' | 'config';

const adminNav = [
  { id: 'metrics', label: 'Traffic & Performance', icon: <Activity className="w-3.5 h-3.5" /> },
  { id: 'nodes', label: 'Cluster Nodes', icon: <Server className="w-3.5 h-3.5" /> },
  { id: 'users', label: 'Users & Access', icon: <Users className="w-3.5 h-3.5" /> },
  { id: 'flags', label: 'Feature Flags', icon: <Flag className="w-3.5 h-3.5" /> },
  { id: 'audit', label: 'Audit Log', icon: <ShieldCheck className="w-3.5 h-3.5" /> },
  { id: 'config', label: 'Raw Config', icon: <FileCode className="w-3.5 h-3.5" /> },
];

export function Admin() {
  const { navigate } = useRouter();
  const [session, setSession] = useState<{ email: string; role: string } | null>(null);
  const [checkingSession, setCheckingSession] = useState(true);
  const [activeTab, setActiveTab] = useState<AdminSection>('metrics');
  const [nodes, setNodes] = useState<AdminClusterNode[]>(adminClusterNodes);

  useEffect(() => {
    let cancelled = false;
    fetch('/api/session')
      .then((res) => (res.ok ? res.json() : Promise.reject()))
      .then((data) => {
        if (cancelled) return;
        setSession({ email: data.email, role: data.role });
        setCheckingSession(false);
      })
      .catch(() => {
        if (cancelled) return;
        navigate('/login');
      });
    return () => {
      cancelled = true;
    };
  }, [navigate]);

  // Simulated feature flags state
  const [flags, setFlags] = useState([
    { key: 'enable_wasm_edge_filters', name: 'WebAssembly Edge Execution', enabled: true, env: 'production' },
    { key: 'strict_mtls_13_enforcement', name: 'Strict TLS 1.3 Cipher Pinning', enabled: true, env: 'production' },
    { key: 'iouring_zero_copy_sockets', name: 'Linux io_uring Kernel-Bypass', enabled: true, env: 'staging' },
    { key: 'experimental_geo_quorum_v2', name: 'Multi-Region Raft Quorum v2', enabled: false, env: 'canary' },
  ]);

  const [configSaved, setConfigSaved] = useState(false);
  const [rawConfig, setRawConfig] = useState(`cluster:
  id: "cl-prod-global-01"
  heartbeat_interval_ms: 150
  election_timeout_ms: 350
  max_uncommitted_entries: 5000
storage:
  sync_wal: true
  compaction_threshold_mb: 256
network:
  listen_port: 9443
  tls_enabled: true
  min_tls_version: "1.3"`);

  const toggleFlag = (flagKey: string) => {
    setFlags((prev) =>
      prev.map((f) => (f.key === flagKey ? { ...f, enabled: !f.enabled } : f))
    );
  };

  const pingNode = (nodeId: string) => {
    setNodes((prev) =>
      prev.map((n) =>
        n.id === nodeId ? { ...n, status: 'Healthy', cpuUsage: Math.floor(Math.random() * 15) + 15 } : n
      )
    );
  };

  const handleSaveConfig = () => {
    setConfigSaved(true);
    setTimeout(() => setConfigSaved(false), 3000);
  };

  if (checkingSession || !session) {
    return (
      <PageContainer className="space-y-8">
        <div className="p-3.5 rounded-xl bg-slate-100 dark:bg-slate-800 text-xs text-slate-600 dark:text-slate-300 border border-slate-200 dark:border-slate-700">
          Checking session…
        </div>
      </PageContainer>
    );
  }

  return (
    <PageContainer className="space-y-8">
      {/* Session Banner */}
      <div className="p-3.5 rounded-xl bg-slate-100 dark:bg-slate-800 text-xs text-slate-600 dark:text-slate-300 flex items-center justify-between border border-slate-200 dark:border-slate-700">
        <div className="flex items-center gap-2">
          <Shield className="w-4 h-4 text-blue-600 dark:text-blue-400" />
          <h1 className="text-xs font-semibold">Orbital Console</h1>
          <span className="font-mono text-[11px] text-slate-600 dark:text-slate-400">{session.email}</span>
        </div>
        <Badge variant="neutral" size="sm">Role: {session.role}</Badge>
      </div>

      {/* Top Stat Ribbon */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-left">
        <div className="p-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
          <div className="text-xs text-slate-600 dark:text-slate-400">Total Nodes in Quorum</div>
          <div className="text-2xl font-mono font-bold text-slate-900 dark:text-white mt-1">
            {nodes.length} / {nodes.length}
          </div>
          <div className="text-[11px] text-emerald-700 dark:text-emerald-400 font-semibold mt-0.5">Majority Quorum OK</div>
        </div>

        <div className="p-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
          <div className="text-xs text-slate-600 dark:text-slate-400">Raft Term / Leader</div>
          <div className="text-2xl font-mono font-bold text-slate-900 dark:text-white mt-1">
            Term #42
          </div>
          <div className="text-[11px] text-blue-600 dark:text-blue-400 font-semibold mt-0.5">Leader: nx-node-01</div>
        </div>

        <div className="p-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
          <div className="text-xs text-slate-600 dark:text-slate-400">P99 Transit Latency</div>
          <div className="text-2xl font-mono font-bold text-slate-900 dark:text-white mt-1">
            1.18ms
          </div>
          <div className="text-[11px] text-slate-600 dark:text-slate-400 mt-0.5">SLA target: &lt; 2.5ms</div>
        </div>

        <div className="p-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
          <div className="text-xs text-slate-600 dark:text-slate-400">Log Flush Backlog</div>
          <div className="text-2xl font-mono font-bold text-slate-900 dark:text-white mt-1">
            0 entries
          </div>
          <div className="text-[11px] text-emerald-700 dark:text-emerald-400 font-semibold mt-0.5">Zero lag recorded</div>
        </div>
      </div>

      <div className="flex flex-col md:flex-row gap-8 items-start">
        {/* Console sidebar (mobile falls back to a scrolling tab row) */}
        <aside className="w-full md:w-56 md:shrink-0 md:sticky md:top-20" aria-label="Console sections">
          <Tabs
            variant="sidebar"
            className="hidden md:flex"
            activeTab={activeTab}
            onChange={(id) => setActiveTab(id as AdminSection)}
            tabs={adminNav}
          />
          <Tabs
            variant="bar"
            className="md:hidden"
            activeTab={activeTab}
            onChange={(id) => setActiveTab(id as AdminSection)}
            tabs={adminNav}
          />
        </aside>

        <div className="flex-1 min-w-0 space-y-8">

          {/* Metrics & Performance Tab (Recharts Graphical Visualization) */}
          {activeTab === 'metrics' && <AdminMetricsView />}

          {/* Nodes Tab */}
          {activeTab === 'nodes' && (
            <div className="space-y-4 text-left">
              <div className="overflow-x-auto rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
                <table className="w-full text-xs text-left">
                  <thead className="bg-slate-50 dark:bg-slate-800/80 text-slate-600 dark:text-slate-400 font-semibold border-b border-slate-200 dark:border-slate-800">
                    <tr>
                      <th className="p-3.5">Node ID</th>
                      <th className="p-3.5">Name</th>
                      <th className="p-3.5">Role</th>
                      <th className="p-3.5">Region</th>
                      <th className="p-3.5">CPU</th>
                      <th className="p-3.5">RAM</th>
                      <th className="p-3.5">Uptime</th>
                      <th className="p-3.5">Status</th>
                      <th className="p-3.5 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800 font-mono text-[11px]">
                    {nodes.map((node: AdminClusterNode) => (
                      <tr key={node.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/30">
                        <td className="p-3.5 font-bold text-slate-900 dark:text-white">{node.id}</td>
                        <td className="p-3.5 text-slate-600 dark:text-slate-300 font-sans">{node.name}</td>
                        <td className="p-3.5">
                          <span className={`px-2 py-0.5 rounded font-semibold ${
                            node.role === 'Leader'
                              ? 'bg-blue-100 dark:bg-blue-950 text-blue-700 dark:text-blue-400'
                              : 'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-400'
                          }`}>
                            {node.role}
                          </span>
                        </td>
                        <td className="p-3.5 text-slate-600 dark:text-slate-400">{node.region}</td>
                        <td className="p-3.5 text-slate-600 dark:text-slate-400">{node.cpuUsage}%</td>
                        <td className="p-3.5 text-slate-600 dark:text-slate-400">{node.memoryUsage}%</td>
                        <td className="p-3.5 text-slate-600 dark:text-slate-400">{node.uptime}</td>
                        <td className="p-3.5">
                          <Badge variant="success" size="sm">{node.status}</Badge>
                        </td>
                        <td className="p-3.5 text-right">
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() => pingNode(node.id)}
                          >
                            Ping
                          </Button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* Users & Access Tab */}
          {activeTab === 'users' && (
            <div className="space-y-4 text-left">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                    Organization Members
                  </h3>
                  <p className="text-xs text-slate-600 dark:text-slate-400">
                    {adminUsers.length} seats provisioned · synthetic directory, no live identity provider
                  </p>
                </div>
                <Button size="sm" variant="outline">
                  Invite Member
                </Button>
              </div>

              <div className="overflow-x-auto rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
                <table className="w-full text-xs text-left">
                  <caption className="sr-only">Organization members and their access roles</caption>
                  <thead className="bg-slate-50 dark:bg-slate-800/80 text-slate-600 dark:text-slate-400 font-semibold border-b border-slate-200 dark:border-slate-800">
                    <tr>
                      <th scope="col" className="p-3.5">Member</th>
                      <th scope="col" className="p-3.5">Role</th>
                      <th scope="col" className="p-3.5">Team</th>
                      <th scope="col" className="p-3.5">MFA</th>
                      <th scope="col" className="p-3.5">Last Active</th>
                      <th scope="col" className="p-3.5">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                    {adminUsers.map((user) => (
                      <tr key={user.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                        <td className="p-3.5">
                          <div className="font-semibold text-slate-900 dark:text-white">{user.name}</div>
                          <div className="font-mono text-[11px] text-slate-600 dark:text-slate-400">{user.email}</div>
                        </td>
                        <td className="p-3.5 text-slate-600 dark:text-slate-300">{user.role}</td>
                        <td className="p-3.5 text-slate-600 dark:text-slate-400">{user.team}</td>
                        <td className="p-3.5">
                          <Badge variant={user.mfa ? 'success' : 'warning'} size="sm">
                            {user.mfa ? 'Enforced' : 'Missing'}
                          </Badge>
                        </td>
                        <td className="p-3.5 font-mono text-[11px] text-slate-600 dark:text-slate-400">{user.lastActive}</td>
                        <td className="p-3.5">
                          <Badge
                            variant={
                              user.status === 'Active'
                                ? 'success'
                                : user.status === 'Invited'
                                ? 'brand'
                                : 'danger'
                            }
                            size="sm"
                          >
                            {user.status}
                          </Badge>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* Feature Flags Tab */}
          {activeTab === 'flags' && (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-left">
              {flags.map((flag) => (
                <Card key={flag.key} className="p-5 flex items-center justify-between gap-4">
                  <div className="space-y-1">
                    <div className="flex items-center gap-2">
                      <span className="font-bold text-sm text-slate-900 dark:text-white">
                        {flag.name}
                      </span>
                      <Badge variant={flag.enabled ? 'brand' : 'neutral'} size="sm">
                        {flag.env}
                      </Badge>
                    </div>
                    <p className="text-xs text-slate-600 dark:text-slate-400 font-mono">
                      {flag.key}
                    </p>
                  </div>

                  <button
                    type="button"
                    onClick={() => toggleFlag(flag.key)}
                    className={`p-1.5 rounded-lg border transition-colors cursor-pointer ${
                      flag.enabled
                        ? 'bg-blue-50 dark:bg-blue-950/60 border-blue-300 dark:border-blue-800 text-blue-600 dark:text-blue-400'
                        : 'bg-slate-50 dark:bg-slate-800 border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-400'
                    }`}
                  >
                    {flag.enabled ? <ToggleRight className="w-7 h-7" /> : <ToggleLeft className="w-7 h-7" />}
                  </button>
                </Card>
              ))}
            </div>
          )}

          {/* Audit Log Tab */}
          {activeTab === 'audit' && (
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 text-left space-y-3">
              <div className="text-xs font-bold uppercase tracking-wider text-slate-600 dark:text-slate-400 pb-2 border-b border-slate-100 dark:border-slate-800">
                Immutable Audit Trail
              </div>
              <div className="divide-y divide-slate-100 dark:divide-slate-800 font-mono text-xs">
                {adminRecentActivity.map((act: AdminActivityItem) => (
                  <div key={act.id} className="py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                    <div className="space-y-0.5">
                      <span className="text-blue-600 dark:text-blue-400 font-bold mr-2 uppercase">[{act.type}]</span>
                      <span className="text-slate-600 dark:text-slate-300 font-sans">{act.message}</span>
                    </div>
                    <div className="text-slate-600 dark:text-slate-400 text-[11px] flex items-center gap-3">
                      <span>{act.timestamp}</span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Raw Config Tab */}
          {activeTab === 'config' && (
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 text-left space-y-4">
              <div className="flex items-center justify-between">
                <div>
                  <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                    Cluster Topology Manifest (YAML)
                  </h3>
                  <p className="text-xs text-slate-600 dark:text-slate-400">Live operational configuration</p>
                </div>
                <Button
                  size="sm"
                  onClick={handleSaveConfig}
                  rightIcon={configSaved ? <Check className="w-3.5 h-3.5" /> : <Save className="w-3.5 h-3.5" />}
                >
                  {configSaved ? 'Applied Successfully' : 'Apply Configuration'}
                </Button>
              </div>

              <textarea
                rows={10}
                value={rawConfig}
                onChange={(e) => setRawConfig(e.target.value)}
                className="w-full font-mono text-xs p-4 rounded-lg bg-slate-950 text-slate-200 border border-slate-800 focus:outline-none focus:ring-1 focus:ring-blue-500"
              />
            </div>
          )}
        </div>
      </div>
    </PageContainer>
  );
}
