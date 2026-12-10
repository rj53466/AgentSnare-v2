import { useState } from 'react';
import {
  Code2,
  Terminal,
  Key,
  Play,
  Copy,
  Check,
  Zap,
  Boxes,
  ArrowRight,
  RefreshCw,
  CheckCircle2,
  Sparkles,
} from 'lucide-react';
import { PageContainer, SectionHeading } from '../components/layout/PageContainer';
import { Card } from '../components/ui/Card';
import { Tabs } from '../components/ui/Tabs';
import { copyText } from '../lib/copy';
import { Badge } from '../components/ui/Badge';
import { Button } from '../components/ui/Button';
import { CodeBlock } from '../components/ui/CodeBlock';
import { Link } from '../context/RouterContext';
import {
  quickstartSnippets,
  apiPlaygroundEndpoints,
  developerSdks,
  developerTools,
  architectureRecipes,
  ApiPlaygroundEndpoint,
} from '../data/developersData';

export function Developers() {
  // Navigation section anchor tabs
  const [activeTab, setActiveTab] = useState<'quickstart' | 'playground' | 'keys' | 'sdks' | 'recipes'>('quickstart');

  // Quickstart state
  const [selectedLang, setSelectedLang] = useState('curl');
  const activeSnippet = quickstartSnippets.find((s) => s.id === selectedLang) || quickstartSnippets[0];

  // API Key & Sandbox State
  const [apiKeyName, setApiKeyName] = useState('dev-workstation-local');
  const [apiEnv, setApiEnv] = useState<'sandbox' | 'dev' | 'staging'>('sandbox');
  const [activeApiKey, setActiveApiKey] = useState('nx_test_98b7c2a10e4f8d99c42');
  const [copiedKey, setCopiedKey] = useState(false);
  const [keyNotice, setKeyNotice] = useState<string | null>(null);
  const [selectedScopes, setSelectedScopes] = useState<string[]>([
    'clusters:read',
    'workloads:write',
    'telemetry:read',
  ]);

  // API Playground State
  const [selectedEndpointId, setSelectedEndpointId] = useState<string>(apiPlaygroundEndpoints[0].id);
  const selectedEndpoint =
    apiPlaygroundEndpoints.find((ep) => ep.id === selectedEndpointId) || apiPlaygroundEndpoints[0];
  const [requestBody, setRequestBody] = useState<string>(selectedEndpoint.defaultBody || '');
  const [isExecuting, setIsExecuting] = useState(false);
  const [executionResult, setExecutionResult] = useState<{
    status: number;
    latencyMs: number;
    data: any;
  } | null>({
    status: selectedEndpoint.mockResponse.status,
    latencyMs: selectedEndpoint.mockLatencyMs,
    data: selectedEndpoint.mockResponse.data,
  });
  const [copiedResponse, setCopiedResponse] = useState(false);

  // Update request body when endpoint selection changes
  const handleSelectEndpoint = (endpoint: ApiPlaygroundEndpoint) => {
    setSelectedEndpointId(endpoint.id);
    setRequestBody(endpoint.defaultBody || '');
    setExecutionResult({
      status: endpoint.mockResponse.status,
      latencyMs: endpoint.mockLatencyMs,
      data: endpoint.mockResponse.data,
    });
  };

  // Run mock API execution
  const handleExecuteRequest = () => {
    setIsExecuting(true);
    setTimeout(() => {
      setIsExecuting(false);
      // Slight variation in latency
      const simulatedLatency = Number(
        (selectedEndpoint.mockLatencyMs + (Math.random() * 0.4 - 0.2)).toFixed(2)
      );
      setExecutionResult({
        status: selectedEndpoint.mockResponse.status,
        latencyMs: Math.max(0.4, simulatedLatency),
        data: selectedEndpoint.mockResponse.data,
      });
    }, 380);
  };

  // Generate new sandbox key
  const handleGenerateKey = () => {
    const randomHex = Array.from({ length: 16 }, () =>
      Math.floor(Math.random() * 16).toString(16)
    ).join('');
    const prefix = apiEnv === 'sandbox' ? 'nx_test_' : 'nx_dev_';
    const newKey = `${prefix}${randomHex}`;
    setActiveApiKey(newKey);
    setKeyNotice(`Generated new ${apiEnv.toUpperCase()} credential with ${selectedScopes.length} scopes.`);
    setTimeout(() => setKeyNotice(null), 3500);
  };

  // Copy API key to clipboard
  const handleCopyKey = async () => {
    if (!(await copyText(activeApiKey))) return;
    setCopiedKey(true);
    setTimeout(() => setCopiedKey(false), 2000);
  };

  // Copy playground response
  const handleCopyResponse = async () => {
    if (!executionResult) return;
    if (!(await copyText(JSON.stringify(executionResult.data, null, 2)))) return;
    setCopiedResponse(true);
    setTimeout(() => setCopiedResponse(false), 2000);
  };

  return (
    <div className="space-y-16 pb-20">
      {/* Hero Section */}
      <section className="relative overflow-hidden bg-slate-900 text-white border-b border-slate-800 pt-16 pb-20 px-4 sm:px-6 lg:px-8">
        <div className="absolute inset-0 bg-[radial-gradient(#3b82f6_1px,transparent_1px)] [background-size:24px_24px] opacity-15" />
        <div className="absolute top-0 right-0 -mr-24 -mt-24 w-96 h-96 bg-blue-600/15 rounded-full blur-3xl pointer-events-none" />

        <div className="relative max-w-7xl mx-auto text-left space-y-8">
          <div className="inline-flex items-center gap-2 px-3 py-1.5 rounded-full bg-blue-950/80 border border-blue-800/80 text-xs font-semibold text-blue-400">
            <Code2 className="w-3.5 h-3.5" />
            <span>Orbital Developer Platform & Ecosystem</span>
          </div>

          <div className="max-w-3xl space-y-4">
            <h1 className="text-3xl sm:text-5xl font-extrabold tracking-tight text-white leading-tight">
              Build Deterministic Distributed Systems at Speed
            </h1>
            <p className="text-base sm:text-lg text-slate-300 leading-relaxed">
              Explore interactive API endpoints, generate ephemeral sandbox credentials, integrate official
              first-party SDKs, and orchestrate sub-millisecond workloads with guaranteed consensus.
            </p>
          </div>

          {/* Quick Stats Banner */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 pt-4">
            <div className="p-4 rounded-xl bg-slate-800/60 border border-slate-700/60 backdrop-blur-sm">
              <div className="text-xs text-slate-400 font-medium">Global Dispatch P99</div>
              <div className="text-2xl font-mono font-bold text-white mt-1">0.84ms</div>
              <div className="text-[11px] text-emerald-400 mt-0.5">SLA Target &lt; 2.5ms</div>
            </div>
            <div className="p-4 rounded-xl bg-slate-800/60 border border-slate-700/60 backdrop-blur-sm">
              <div className="text-xs text-slate-400 font-medium">API Version</div>
              <div className="text-2xl font-mono font-bold text-white mt-1">v2.8.0</div>
              <div className="text-[11px] text-blue-400 mt-0.5">REST + gRPC + SSE</div>
            </div>
            <div className="p-4 rounded-xl bg-slate-800/60 border border-slate-700/60 backdrop-blur-sm">
              <div className="text-xs text-slate-400 font-medium">Supported Languages</div>
              <div className="text-2xl font-mono font-bold text-white mt-1">6 SDKs</div>
              <div className="text-[11px] text-purple-400 mt-0.5">Go, TS, Python, Rust...</div>
            </div>
            <div className="p-4 rounded-xl bg-slate-800/60 border border-slate-700/60 backdrop-blur-sm">
              <div className="text-xs text-slate-400 font-medium">Sandbox Isolation</div>
              <div className="text-2xl font-mono font-bold text-white mt-1">100% Mocked</div>
              <div className="text-[11px] text-emerald-400 mt-0.5">Instant Ephemeral Quorum</div>
            </div>
          </div>
        </div>
      </section>

      {/* Navigation Tabs Bar */}
      <PageContainer className="py-0">
        <Tabs
          variant="bar"
          activeTab={activeTab}
          onChange={(id) => setActiveTab(id as typeof activeTab)}
          tabs={[
            { id: 'quickstart', label: 'Quickstart & CLI', icon: <Terminal className="w-3.5 h-3.5" /> },
            { id: 'playground', label: 'Interactive API Playground', icon: <Play className="w-3.5 h-3.5" /> },
            { id: 'keys', label: 'Sandbox & API Keys', icon: <Key className="w-3.5 h-3.5" /> },
            { id: 'sdks', label: 'Client SDKs & Tools', icon: <Boxes className="w-3.5 h-3.5" /> },
            { id: 'recipes', label: 'Architecture Blueprints', icon: <Sparkles className="w-3.5 h-3.5" /> },
          ]}
        />
      </PageContainer>

      {/* SECTION 1: QUICKSTART & CLI */}
      {activeTab === 'quickstart' && (
        <PageContainer className="py-4 space-y-10">
          <SectionHeading
            badge="Getting Started"
            title="Bootstrap in Seconds with your Preferred Language"
            description="Install the native CLI binary or select your client SDK to execute your first deterministic workload against a local quorum."
            align="left"
          />

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
            {/* Language Selector List */}
            <div className="lg:col-span-4 space-y-3">
              <div className="text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400 mb-2">
                Select Platform Runtime
              </div>
              {quickstartSnippets.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setSelectedLang(item.id)}
                  className={`w-full text-left p-4 rounded-xl border transition-all cursor-pointer flex items-center justify-between ${
                    selectedLang === item.id
                      ? 'bg-blue-50/50 dark:bg-blue-950/40 border-blue-500/80 shadow-xs text-blue-950 dark:text-blue-200'
                      : 'bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700 text-slate-700 dark:text-slate-300'
                  }`}
                >
                  <div className="flex items-center gap-3">
                    <div
                      className={`w-8 h-8 rounded-lg flex items-center justify-center font-mono text-xs font-bold ${
                        selectedLang === item.id
                          ? 'bg-blue-600 text-white'
                          : 'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-400'
                      }`}
                    >
                      {item.id === 'curl' ? '$' : item.id.slice(0, 2).toUpperCase()}
                    </div>
                    <div>
                      <div className="text-sm font-semibold">{item.name}</div>
                      <div className="text-xs text-slate-600 dark:text-slate-400 font-mono">{item.filename}</div>
                    </div>
                  </div>
                  {selectedLang === item.id && <ArrowRight className="w-4 h-4 text-blue-600 dark:text-blue-400" />}
                </button>
              ))}

              <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-2 mt-6">
                <div className="text-xs font-semibold text-slate-900 dark:text-white flex items-center gap-1.5">
                  <Terminal className="w-3.5 h-3.5 text-blue-600 dark:text-blue-400" />
                  CLI Package Install
                </div>
                <div className="p-2 bg-slate-900 text-slate-200 font-mono text-xs rounded border border-slate-800 break-all select-all">
                  {activeSnippet.installCommand}
                </div>
                <p className="text-[11px] text-slate-600 dark:text-slate-400 leading-tight">
                  Standard static binary packaging with native eBPF and io_uring kernel probe support.
                </p>
              </div>
            </div>

            {/* Interactive Code Preview */}
            <div className="lg:col-span-8 space-y-4">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <span className="text-sm font-bold text-slate-900 dark:text-white">
                    Starter Implementation: {activeSnippet.name}
                  </span>
                  <Badge variant="brand" size="sm">
                    {activeSnippet.language}
                  </Badge>
                </div>
                <span className="text-xs text-slate-600 dark:text-slate-400 font-mono">
                  Target: {activeSnippet.filename}
                </span>
              </div>

              <CodeBlock
                code={activeSnippet.code}
                language={activeSnippet.language}
                filename={activeSnippet.filename}
                className="text-xs"
              />

              <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 flex flex-col sm:flex-row sm:items-center justify-between gap-4 text-xs">
                <div className="space-y-1">
                  <div className="font-semibold text-slate-900 dark:text-white flex items-center gap-1.5">
                    <CheckCircle2 className="w-4 h-4 text-emerald-700 dark:text-emerald-400" />
                    Automatic Quorum Consensus & Idempotency
                  </div>
                  <p className="text-slate-600 dark:text-slate-400 text-[11px]">
                    Every SDK client handles Raft leader lease changes, automatic exponential backoff, and socket multiplexing.
                  </p>
                </div>

                <Link to="/docs">
                  <Button size="sm" variant="outline" rightIcon={<ArrowRight className="w-3.5 h-3.5" />}>
                    Detailed Docs
                  </Button>
                </Link>
              </div>
            </div>
          </div>
        </PageContainer>
      )}

      {/* SECTION 2: INTERACTIVE API PLAYGROUND */}
      {activeTab === 'playground' && (
        <PageContainer className="py-4 space-y-10">
          <SectionHeading
            badge="Live Sandbox Console"
            title="Execute Real Requests in the Browser"
            description="Test Orbital REST API endpoints against your active Sandbox credentials with realistic latency, idempotency tokens, and payload validators."
            align="left"
          />

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
            {/* Endpoints Sidebar */}
            <div className="lg:col-span-4 space-y-2">
              <div className="text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400 mb-2">
                Available Endpoints
              </div>
              {apiPlaygroundEndpoints.map((endpoint) => (
                <button
                  key={endpoint.id}
                  type="button"
                  onClick={() => handleSelectEndpoint(endpoint)}
                  className={`w-full text-left p-3 rounded-xl border transition-all cursor-pointer flex flex-col gap-1.5 ${
                    selectedEndpointId === endpoint.id
                      ? 'bg-blue-50/60 dark:bg-blue-950/40 border-blue-500 shadow-xs'
                      : 'bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <span
                        className={`text-[10px] font-mono font-bold px-1.5 py-0.5 rounded ${
                          endpoint.method === 'GET'
                            ? 'bg-emerald-100 dark:bg-emerald-950/70 text-emerald-700 dark:text-emerald-400'
                            : 'bg-blue-100 dark:bg-blue-950/70 text-blue-700 dark:text-blue-400'
                        }`}
                      >
                        {endpoint.method}
                      </span>
                      <span className="font-mono text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">
                        {endpoint.path}
                      </span>
                    </div>
                    <Badge variant="neutral" size="sm">
                      {endpoint.category}
                    </Badge>
                  </div>
                  <p className="text-[11px] text-slate-600 dark:text-slate-400 line-clamp-1">{endpoint.description}</p>
                </button>
              ))}

              {/* Active Key Token Reminder in Playground */}
              <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-slate-900/80 border border-slate-200 dark:border-slate-800 mt-4 space-y-1.5">
                <div className="flex items-center justify-between text-xs">
                  <span className="text-slate-600 dark:text-slate-400 font-medium">Bound Sandbox Key:</span>
                  <button
                    type="button"
                    onClick={() => setActiveTab('keys')}
                    className="text-blue-600 dark:text-blue-400 hover:underline text-[11px]"
                  >
                    Manage
                  </button>
                </div>
                <div className="font-mono text-[11px] text-slate-800 dark:text-slate-200 truncate bg-slate-200/60 dark:bg-slate-800/80 px-2 py-1 rounded">
                  {activeApiKey}
                </div>
              </div>
            </div>

            {/* Request & Response Stage */}
            <div className="lg:col-span-8 space-y-6">
              {/* Request Configuration Card */}
              <Card className="p-5 space-y-4">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-100 dark:border-slate-800 pb-3">
                  <div className="flex items-center gap-2.5">
                    <span
                      className={`text-xs font-mono font-bold px-2 py-1 rounded ${
                        selectedEndpoint.method === 'GET'
                          ? 'bg-emerald-100 dark:bg-emerald-950/70 text-emerald-700 dark:text-emerald-400'
                          : 'bg-blue-100 dark:bg-blue-950/70 text-blue-700 dark:text-blue-400'
                      }`}
                    >
                      {selectedEndpoint.method}
                    </span>
                    <span className="font-mono text-sm font-bold text-slate-900 dark:text-white">
                      https://api.orbital.internal{selectedEndpoint.path}
                    </span>
                  </div>

                  <Button
                    id="execute-api-playground-btn"
                    size="sm"
                    variant="primary"
                    onClick={handleExecuteRequest}
                    isLoading={isExecuting}
                    leftIcon={<Play className="w-3.5 h-3.5 fill-current" />}
                  >
                    Send Request
                  </Button>
                </div>

                {/* Headers preview */}
                <div className="space-y-1.5">
                  <span className="text-xs font-semibold text-slate-600 dark:text-slate-400 uppercase tracking-wider">
                    Simulated Headers
                  </span>
                  <div className="bg-slate-100 dark:bg-slate-800/60 p-2.5 rounded-lg font-mono text-[11px] text-slate-700 dark:text-slate-300 space-y-1">
                    <div>
                      <span className="text-blue-600 dark:text-blue-400">Authorization:</span> Bearer{' '}
                      {activeApiKey}
                    </div>
                    {Object.entries(selectedEndpoint.headers).map(([k, v]) => (
                      <div key={k}>
                        <span className="text-blue-600 dark:text-blue-400">{k}:</span> {v}
                      </div>
                    ))}
                  </div>
                </div>

                {/* Body Editor for POST requests */}
                {selectedEndpoint.method === 'POST' && (
                  <div className="space-y-1.5">
                    <span className="text-xs font-semibold text-slate-600 dark:text-slate-400 uppercase tracking-wider">
                      Request Body (JSON)
                    </span>
                    <textarea
                      rows={5}
                      value={requestBody}
                      onChange={(e) => setRequestBody(e.target.value)}
                      className="w-full p-3 font-mono text-xs rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-1 focus:ring-blue-500"
                    />
                  </div>
                )}
              </Card>

              {/* Response Stage */}
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-3">
                    <span className="text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400">
                      Response Console
                    </span>
                    {executionResult && (
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-xs px-2 py-0.5 rounded bg-emerald-50 dark:bg-emerald-950/70 border border-emerald-300 dark:border-emerald-800 text-emerald-700 dark:text-emerald-400 font-bold">
                          {executionResult.status} OK
                        </span>
                        <span className="font-mono text-xs text-slate-600 dark:text-slate-400">
                          {executionResult.latencyMs}ms
                        </span>
                      </div>
                    )}
                  </div>

                  <button
                    type="button"
                    onClick={handleCopyResponse}
                    className="flex items-center gap-1.5 text-xs text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white cursor-pointer"
                  >
                    {copiedResponse ? (
                      <>
                        <Check className="w-3.5 h-3.5 text-emerald-700 dark:text-emerald-400" />
                        <span className="text-emerald-700 dark:text-emerald-400">Copied</span>
                      </>
                    ) : (
                      <>
                        <Copy className="w-3.5 h-3.5" />
                        <span>Copy JSON</span>
                      </>
                    )}
                  </button>
                </div>

                {executionResult ? (
                  <CodeBlock
                    code={JSON.stringify(executionResult.data, null, 2)}
                    language="json"
                    filename="response.json"
                  />
                ) : (
                  <div className="p-8 text-center border border-dashed border-slate-200 dark:border-slate-800 rounded-xl text-slate-600 dark:text-slate-400 text-xs">
                    Hit "Send Request" to trigger endpoint simulation.
                  </div>
                )}
              </div>
            </div>
          </div>
        </PageContainer>
      )}

      {/* SECTION 3: API KEYS & SANDBOX */}
      {activeTab === 'keys' && (
        <PageContainer className="py-4 space-y-10">
          <SectionHeading
            badge="Credentials & Authentication"
            title="Ephemeral Sandbox Tokens & Access Scopes"
            description="Provision isolated developer tokens for local integration testing, pipeline verification, or staging clusters."
            align="left"
          />

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
            {/* Key Provisioning Panel */}
            <Card className="lg:col-span-7 p-6 space-y-6">
              <div className="border-b border-slate-100 dark:border-slate-800 pb-4">
                <h3 className="text-base font-bold text-slate-900 dark:text-white flex items-center gap-2">
                  <Key className="w-4 h-4 text-blue-600 dark:text-blue-400" />
                  Provision Ephemeral Developer Credential
                </h3>
                <p className="text-xs text-slate-600 dark:text-slate-400 mt-1">
                  Tokens are valid for 30 days and operate within strict sandbox quotas.
                </p>
              </div>

              {keyNotice && (
                <div className="p-3.5 rounded-lg bg-emerald-50 dark:bg-emerald-950/60 border border-emerald-200 dark:border-emerald-800 text-xs text-emerald-800 dark:text-emerald-300 flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 text-emerald-700 dark:text-emerald-400 shrink-0" />
                  <span>{keyNotice}</span>
                </div>
              )}

              <div className="space-y-4 text-xs">
                {/* Key Label Input */}
                <div className="space-y-1.5">
                  <label className="font-semibold text-slate-700 dark:text-slate-300">
                    Credential Name / Workstation Tag
                  </label>
                  <input
                    type="text"
                    value={apiKeyName}
                    onChange={(e) => setApiKeyName(e.target.value)}
                    className="w-full p-2.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 font-mono focus:ring-1 focus:ring-blue-500 focus:outline-none"
                    placeholder="e.g. dev-laptop-macbook-pro"
                  />
                </div>

                {/* Target Environment */}
                <div className="space-y-1.5">
                  <label className="font-semibold text-slate-700 dark:text-slate-300">
                    Target Environment
                  </label>
                  <div className="grid grid-cols-3 gap-2">
                    {[
                      { id: 'sandbox', label: 'Local Sandbox (Mocked)' },
                      { id: 'dev', label: 'Dev Quorum (us-east-1)' },
                      { id: 'staging', label: 'Staging Cluster' },
                    ].map((env) => (
                      <button
                        key={env.id}
                        type="button"
                        onClick={() => setApiEnv(env.id as any)}
                        className={`p-2 rounded-lg border text-left cursor-pointer transition-colors ${
                          apiEnv === env.id
                            ? 'bg-blue-50 dark:bg-blue-950/50 border-blue-500 text-blue-700 dark:text-blue-300 font-semibold'
                            : 'bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-400'
                        }`}
                      >
                        {env.label}
                      </button>
                    ))}
                  </div>
                </div>

                {/* Permissions & Scopes */}
                <div className="space-y-2">
                  <label className="font-semibold text-slate-700 dark:text-slate-300">
                    OAuth Scopes / RBAC Claims
                  </label>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                    {[
                      { id: 'clusters:read', label: 'clusters:read (Topology & Term)' },
                      { id: 'workloads:write', label: 'workloads:write (Quorum Dispatch)' },
                      { id: 'workflows:execute', label: 'workflows:execute (Flow Sagas)' },
                      { id: 'telemetry:read', label: 'telemetry:read (eBPF Sinks)' },
                      { id: 'edge:manage', label: 'edge:manage (TLS & Ingress)' },
                      { id: 'wal:stream', label: 'wal:stream (Raw Commit Log)' },
                    ].map((scope) => {
                      const checked = selectedScopes.includes(scope.id);
                      return (
                        <label
                          key={scope.id}
                          className="flex items-center gap-2 p-2 rounded-lg bg-slate-50 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 cursor-pointer"
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() => {
                              if (checked) {
                                setSelectedScopes(selectedScopes.filter((s) => s !== scope.id));
                              } else {
                                setSelectedScopes([...selectedScopes, scope.id]);
                              }
                            }}
                            className="rounded border-slate-300 text-blue-600 focus:ring-blue-500"
                          />
                          <span className="font-mono text-[11px] text-slate-700 dark:text-slate-300">
                            {scope.label}
                          </span>
                        </label>
                      );
                    })}
                  </div>
                </div>

                <div className="pt-2">
                  <Button
                    size="sm"
                    variant="primary"
                    onClick={handleGenerateKey}
                    leftIcon={<RefreshCw className="w-3.5 h-3.5" />}
                  >
                    Generate Ephemeral Token
                  </Button>
                </div>
              </div>
            </Card>

            {/* Active Key Display Card */}
            <div className="lg:col-span-5 space-y-4">
              <Card className="p-6 space-y-4">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold text-slate-600 dark:text-slate-400 uppercase tracking-wider">
                    Active Session Token
                  </span>
                  <Badge variant="brand" size="sm">
                    {apiEnv.toUpperCase()} ACTIVE
                  </Badge>
                </div>

                <div className="p-3 bg-slate-900 rounded-lg border border-slate-800 font-mono text-xs text-blue-400 break-all select-all flex items-center justify-between gap-2">
                  <span>{activeApiKey}</span>
                  <button
                    type="button"
                    onClick={handleCopyKey}
                    className="p-1.5 rounded hover:bg-slate-800 text-slate-600 dark:text-slate-400 hover:text-white transition-colors cursor-pointer shrink-0"
                    title="Copy API Token"
                    aria-label={copiedKey ? 'API token copied' : 'Copy API token'}
                  >
                    {copiedKey ? (
                      <Check className="w-4 h-4 text-emerald-400" />
                    ) : (
                      <Copy className="w-4 h-4" />
                    )}
                  </button>
                </div>

                <div className="text-xs text-slate-600 dark:text-slate-400 space-y-2">
                  <div className="flex justify-between">
                    <span>Key Identifier:</span>
                    <span className="font-mono text-slate-900 dark:text-white">{apiKeyName}</span>
                  </div>
                  <div className="flex justify-between">
                    <span>Active Scopes:</span>
                    <span className="font-mono text-slate-900 dark:text-white">
                      {selectedScopes.length} granted
                    </span>
                  </div>
                  <div className="flex justify-between">
                    <span>Rate Limit:</span>
                    <span className="font-mono text-slate-900 dark:text-white">5,000 req / min</span>
                  </div>
                </div>
              </Card>

              {/* Usage snippet */}
              <div className="p-4 rounded-xl bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-2 text-xs">
                <div className="font-semibold text-slate-900 dark:text-white flex items-center gap-1.5">
                  <Terminal className="w-3.5 h-3.5 text-blue-600 dark:text-blue-400" />
                  Authenticate cURL Request
                </div>
                <div className="p-2.5 bg-slate-950 text-slate-200 font-mono text-[11px] rounded border border-slate-800 overflow-x-auto">
                  curl -H "Authorization: Bearer {activeApiKey}" \
                  https://api.orbital.internal/v2/clusters
                </div>
              </div>
            </div>
          </div>
        </PageContainer>
      )}

      {/* SECTION 4: CLIENT SDKS & DEVELOPER TOOLS */}
      {activeTab === 'sdks' && (
        <PageContainer className="py-4 space-y-12">
          <SectionHeading
            badge="Ecosystem & Tooling"
            title="Official Client Libraries & Utilities"
            description="Engineered and maintained directly by Orbital Systems engineering teams with full language idiomatic paradigms and zero-copy performance."
            align="left"
          />

          {/* SDKs Grid */}
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
            {developerSdks.map((sdk) => (
              <Card key={sdk.id} className="p-6 flex flex-col justify-between space-y-4">
                <div className="space-y-3">
                  <div className="flex items-center justify-between">
                    <span className="text-sm font-bold text-slate-900 dark:text-white">
                      {sdk.name}
                    </span>
                    <span className="text-xs font-mono px-2 py-0.5 rounded bg-blue-50 dark:bg-blue-950/60 text-blue-600 dark:text-blue-400 font-medium">
                      {sdk.version}
                    </span>
                  </div>

                  <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                    {sdk.description}
                  </p>

                  {/* Install command pill */}
                  <div className="p-2 bg-slate-100 dark:bg-slate-900 rounded font-mono text-[11px] text-slate-800 dark:text-slate-200 border border-slate-200 dark:border-slate-800 flex items-center justify-between">
                    <span className="truncate mr-2">{sdk.installCmd}</span>
                    <button
                      type="button"
                      onClick={() => copyText(sdk.installCmd)}
                      className="text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white cursor-pointer"
                      title="Copy install command"
                    >
                      <Copy className="w-3.5 h-3.5" />
                    </button>
                  </div>

                  <div className="space-y-1 pt-1">
                    {sdk.features.map((feat, i) => (
                      <div key={i} className="flex items-center gap-1.5 text-[11px] text-slate-600 dark:text-slate-400">
                        <Check className="w-3 h-3 text-emerald-700 dark:text-emerald-400" />
                        <span>{feat}</span>
                      </div>
                    ))}
                  </div>
                </div>

                <div className="pt-2 flex items-center justify-between border-t border-slate-100 dark:border-slate-800 text-xs">
                  <Badge variant="neutral" size="sm">
                    {sdk.badge}
                  </Badge>
                  <Link to={sdk.docsUrl} className="text-blue-600 dark:text-blue-400 font-semibold hover:underline flex items-center gap-1">
                    <span>Docs</span>
                    <ArrowRight className="w-3 h-3" />
                  </Link>
                </div>
              </Card>
            ))}
          </div>

          {/* Developer Tools Section */}
          <div className="pt-6 space-y-6">
            <h3 className="text-lg font-bold text-slate-900 dark:text-white">
              Developer Workflow Utilities
            </h3>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
              {developerTools.map((tool) => (
                <div
                  key={tool.id}
                  className="p-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-2.5"
                >
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-semibold text-slate-900 dark:text-white">{tool.name}</span>
                    <span className="font-mono text-slate-600 dark:text-slate-400 text-[10px]">{tool.version}</span>
                  </div>
                  <p className="text-[11px] text-slate-600 dark:text-slate-400 leading-snug">{tool.description}</p>
                  <div className="font-mono text-[10px] text-slate-600 dark:text-slate-400 bg-slate-50 dark:bg-slate-800/80 p-1.5 rounded truncate border border-slate-200 dark:border-slate-700">
                    {tool.installCmd}
                  </div>
                </div>
              ))}
            </div>
          </div>
        </PageContainer>
      )}

      {/* SECTION 5: ARCHITECTURE RECIPES & BLUEPRINTS */}
      {activeTab === 'recipes' && (
        <PageContainer className="py-4 space-y-10">
          <SectionHeading
            badge="Production Blueprints"
            title="Architectural Patterns for Distributed Systems"
            description="End-to-end design recipes for common mission-critical engineering patterns: financial ledgers, distributed sagas, and edge proxying."
            align="left"
          />

          <div className="space-y-8">
            {architectureRecipes.map((recipe) => (
              <Card key={recipe.id} className="p-6 space-y-4">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-100 dark:border-slate-800 pb-3">
                  <div>
                    <div className="flex items-center gap-2">
                      <h3 className="text-base font-bold text-slate-900 dark:text-white">
                        {recipe.title}
                      </h3>
                      <Badge variant="brand" size="sm">
                        {recipe.complexity}
                      </Badge>
                    </div>
                    <p className="text-xs text-slate-600 dark:text-slate-400 mt-1">{recipe.description}</p>
                  </div>
                  <div className="flex items-center gap-2">
                    {recipe.productsUsed.map((prod) => (
                      <span
                        key={prod}
                        className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300"
                      >
                        {prod}
                      </span>
                    ))}
                  </div>
                </div>

                <CodeBlock
                  code={recipe.codeSnippet}
                  language={recipe.language}
                  filename={`${recipe.id}.${recipe.language === 'bash' ? 'sh' : 'ts'}`}
                />
              </Card>
            ))}
          </div>
        </PageContainer>
      )}

      {/* Community & Ecosystem Footer Strip */}
      <PageContainer className="pt-8">
        <div className="p-8 rounded-2xl bg-gradient-to-r from-blue-900/40 via-indigo-900/30 to-slate-900 border border-blue-800/40 text-white flex flex-col md:flex-row items-center justify-between gap-6">
          <div className="space-y-2 text-left">
            <div className="inline-flex items-center gap-2 px-2.5 py-0.5 rounded-full bg-blue-500/20 text-blue-300 text-xs font-semibold">
              <Zap className="w-3 h-3" />
              <span>Orbital Developer Community</span>
            </div>
            <h3 className="text-xl font-bold text-white">
              Join 12,000+ Distributed Systems Engineers
            </h3>
            <p className="text-xs text-slate-300 max-w-xl leading-relaxed">
              Connect directly with Orbital core maintainers on Discord, contribute RFCs on GitHub, and participate in bi-weekly technical office hours.
            </p>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <Link to="/docs">
              <Button size="sm" variant="outline" className="border-white/20 text-white hover:bg-white/10">
                Browse Full Documentation
              </Button>
            </Link>
            <Link to="/api-reference">
              <Button size="sm" variant="primary">
                API Reference
              </Button>
            </Link>
          </div>
        </div>
      </PageContainer>
    </div>
  );
}
