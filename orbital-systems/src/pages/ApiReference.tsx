import { useState } from 'react';
import { Terminal, Send, Key, ChevronRight } from 'lucide-react';
import { Button } from '../components/ui/Button';
import { Card } from '../components/ui/Card';
import { Badge } from '../components/ui/Badge';
import { CodeBlock } from '../components/ui/CodeBlock';
import { PageContainer } from '../components/layout/PageContainer';
import { apiEndpointsData } from '../data/apiReference';
import { ApiEndpoint } from '../types';

export function ApiReference() {
  const [selectedEndpointId, setSelectedEndpointId] = useState<string>(apiEndpointsData[0]?.id || 'get-clusters');
  const [activeCodeLang, setActiveCodeLang] = useState<'curl' | 'typescript' | 'python' | 'go'>('curl');
  const [authToken, setAuthToken] = useState('nx_live_9b8f21908234ea72');
  const [customRequestBody, setCustomRequestBody] = useState<string>('');

  // Simulated request runner state
  const [isExecuting, setIsExecuting] = useState(false);
  const [executionResult, setExecutionResult] = useState<{
    status: number;
    timeMs: number;
    headers: Record<string, string>;
    data: any;
  } | null>(null);

  const selectedEndpoint: ApiEndpoint =
    apiEndpointsData.find((ep) => ep.id === selectedEndpointId) || apiEndpointsData[0];

  const handleRunSimulatedRequest = () => {
    setIsExecuting(true);
    setExecutionResult(null);

    setTimeout(() => {
      setIsExecuting(false);
      let simulatedData: any;
      try {
        simulatedData = JSON.parse(selectedEndpoint.response200Example);
      } catch (e) {
        simulatedData = { response: selectedEndpoint.response200Example };
      }

      // If user modified body on POST, reflect it in the simulated output
      if (selectedEndpoint.method === 'POST' && customRequestBody) {
        try {
          const parsed = JSON.parse(customRequestBody);
          simulatedData = {
            ...simulatedData,
            echoedPayload: parsed,
            simulatedTimestamp: new Date().toISOString(),
          };
        } catch (e) {
          // ignore parse error, use default
        }
      }

      setExecutionResult({
        status: selectedEndpoint.method === 'POST' ? 201 : 200,
        timeMs: Math.floor(Math.random() * 8) + 1, // 1-8ms realistic latency
        headers: {
          'content-type': 'application/json; charset=utf-8',
          'x-orbital-cluster-id': 'cl-prod-iad-01',
          'x-orbital-quorum-term': '42',
          'x-response-time': '1.24ms',
        },
        data: simulatedData,
      });
    }, 450);
  };

  return (
    <PageContainer className="space-y-12">
      {/* Header */}
      <div className="text-left space-y-3 border-b border-slate-200 dark:border-slate-800 pb-6">
        <Badge variant="brand" size="sm">OpenAPI 3.1 Specification</Badge>
        <h1 className="text-3xl sm:text-4xl font-extrabold text-slate-900 dark:text-white">
          Orbital REST & gRPC API Reference
        </h1>
        <p className="text-sm text-slate-600 dark:text-slate-300 max-w-3xl leading-relaxed">
          The Orbital control plane exposes an idempotent, deterministic API for provisioning clusters, registering event triggers, deploying Wasm policies, and scraping Prometheus-compatible metrics.
        </p>
      </div>

      {/* Main 2-Column API Explorer Layout */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start text-left">
        {/* Left Navigation: Endpoint Selector */}
        <div className="lg:col-span-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-4">
          <div className="text-xs font-bold uppercase tracking-wider text-slate-600 dark:text-slate-400 pb-2 border-b border-slate-100 dark:border-slate-800">
            Available Endpoints
          </div>

          <div className="space-y-1.5 text-xs max-h-[65vh] overflow-y-auto pr-1">
            {apiEndpointsData.map((ep) => {
              const isSelected = ep.id === selectedEndpointId;
              return (
                <button
                  key={ep.id}
                  type="button"
                  onClick={() => {
                    setSelectedEndpointId(ep.id);
                    setExecutionResult(null);
                    setCustomRequestBody(ep.requestBodyExample || '');
                  }}
                  className={`w-full text-left p-2.5 rounded-lg transition-colors flex items-center justify-between cursor-pointer ${
                    isSelected
                      ? 'bg-blue-50 dark:bg-blue-950/60 border border-blue-200 dark:border-blue-900'
                      : 'hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-300'
                  }`}
                >
                  <div className="space-y-0.5 truncate">
                    <div className="flex items-center gap-2">
                      <span className={`px-1.5 py-0.5 rounded text-[10px] font-mono font-bold ${
                        ep.method === 'GET'
                          ? 'bg-emerald-100 dark:bg-emerald-950 text-emerald-700 dark:text-emerald-400'
                          : 'bg-blue-100 dark:bg-blue-950 text-blue-700 dark:text-blue-400'
                      }`}>
                        {ep.method}
                      </span>
                      <span className="font-semibold text-slate-900 dark:text-white truncate">
                        {ep.summary}
                      </span>
                    </div>
                    <div className="font-mono text-[10px] text-slate-600 dark:text-slate-400 truncate">
                      {ep.path}
                    </div>
                  </div>
                  <ChevronRight className="w-3.5 h-3.5 text-slate-600 dark:text-slate-400 flex-shrink-0" />
                </button>
              );
            })}
          </div>

          {/* Authentication simulation config */}
          <div className="p-3 rounded-lg bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-700 space-y-1.5 text-xs">
            <span className="text-[10px] font-bold uppercase tracking-wider text-slate-600 dark:text-slate-400 flex items-center gap-1">
              <Key className="w-3 h-3" />
              API Key Simulation
            </span>
            <input
              type="text"
              aria-label="Simulated API key"
              value={authToken}
              onChange={(e) => setAuthToken(e.target.value)}
              className="w-full font-mono text-[11px] p-1.5 rounded bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white"
            />
          </div>
        </div>

        {/* Right Detail: Endpoint Documentation & Interactive Request Runner */}
        <div className="lg:col-span-8 space-y-6">
          {/* Endpoint Header Card */}
          <Card className="p-6 space-y-4">
            <div className="flex items-center gap-3 flex-wrap">
              <span className={`px-2 py-0.5 rounded text-xs font-mono font-bold ${
                selectedEndpoint.method === 'GET'
                  ? 'bg-emerald-100 dark:bg-emerald-950 text-emerald-700 dark:text-emerald-400'
                  : 'bg-blue-100 dark:bg-blue-950 text-blue-700 dark:text-blue-400'
              }`}>
                {selectedEndpoint.method}
              </span>
              <span className="font-mono text-sm font-bold text-slate-900 dark:text-white">
                {selectedEndpoint.path}
              </span>
              <Badge variant="brand" size="sm">{selectedEndpoint.tag}</Badge>
            </div>

            <p className="text-xs sm:text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
              {selectedEndpoint.description}
            </p>

            {/* Parameters Table if any */}
            {selectedEndpoint.parameters && selectedEndpoint.parameters.length > 0 && (
              <div className="space-y-2 pt-2">
                <div className="text-xs font-bold uppercase tracking-wider text-slate-600 dark:text-slate-400">
                  Request Parameters
                </div>
                <div className="overflow-x-auto rounded-lg border border-slate-200 dark:border-slate-800">
                  <table className="w-full text-xs text-left">
                    <thead className="bg-slate-50 dark:bg-slate-800/80 text-slate-600 dark:text-slate-400 font-semibold border-b border-slate-200 dark:border-slate-800">
                      <tr>
                        <th className="p-2.5">Name</th>
                        <th className="p-2.5">In</th>
                        <th className="p-2.5">Type</th>
                        <th className="p-2.5">Required</th>
                        <th className="p-2.5">Description</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100 dark:divide-slate-800 font-mono text-[11px]">
                      {selectedEndpoint.parameters.map((p, i) => (
                        <tr key={i}>
                          <td className="p-2.5 font-bold text-slate-900 dark:text-white">{p.name}</td>
                          <td className="p-2.5 text-slate-600 dark:text-slate-400">{p.in}</td>
                          <td className="p-2.5 text-blue-600 dark:text-blue-400">{p.type}</td>
                          <td className="p-2.5">
                            {p.required ? (
                              <span className="text-rose-600 dark:text-rose-400 font-bold">yes</span>
                            ) : (
                              <span className="text-slate-600 dark:text-slate-400">no</span>
                            )}
                          </td>
                          <td className="p-2.5 font-sans text-slate-600 dark:text-slate-300">{p.description}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </Card>

          {/* Interactive Request Simulation Workbench */}
          <Card className="p-6 space-y-4">
            <div className="flex items-center justify-between border-b border-slate-100 dark:border-slate-800 pb-3">
              <div className="flex items-center gap-2">
                <Terminal className="w-4 h-4 text-blue-600 dark:text-blue-400" />
                <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                  Interactive Request Workbench
                </h3>
              </div>
              <Button
                size="sm"
                onClick={handleRunSimulatedRequest}
                isLoading={isExecuting}
                rightIcon={<Send className="w-3.5 h-3.5" />}
              >
                Send Request
              </Button>
            </div>

            {/* Request Method + URL input */}
            <div className="flex items-center gap-2 font-mono text-xs">
              <span className="px-2.5 py-1.5 rounded bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 font-bold">
                {selectedEndpoint.method}
              </span>
              <div className="flex-1 p-1.5 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900 text-slate-600 dark:text-slate-300 truncate">
                https://api.orbital.systems{selectedEndpoint.path}
              </div>
            </div>

            {/* If POST, show payload editor */}
            {selectedEndpoint.method === 'POST' && (
              <div className="space-y-1.5">
                <label className="text-[11px] font-semibold text-slate-600 dark:text-slate-400">
                  Request Payload (JSON)
                </label>
                <textarea
                  rows={4}
                  value={customRequestBody || selectedEndpoint.requestBodyExample || ''}
                  onChange={(e) => setCustomRequestBody(e.target.value)}
                  className="w-full font-mono text-xs p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-950 text-slate-200 focus:outline-none focus:ring-1 focus:ring-blue-500"
                />
              </div>
            )}

            {/* Execution Result Box */}
            {executionResult && (
              <div className="space-y-2 pt-2 border-t border-slate-100 dark:border-slate-800">
                <div className="flex items-center justify-between text-xs">
                  <div className="flex items-center gap-2">
                    <span className="font-bold text-slate-600 dark:text-slate-400">Status:</span>
                    <Badge variant="success" size="sm">{executionResult.status} OK</Badge>
                  </div>
                  <span className="font-mono text-slate-600 dark:text-slate-400 text-[11px]">
                    Latency: {executionResult.timeMs}ms
                  </span>
                </div>

                <div className="rounded-lg bg-slate-950 p-3 font-mono text-xs text-slate-200 overflow-x-auto max-h-60">
                  <pre>{JSON.stringify(executionResult.data, null, 2)}</pre>
                </div>
              </div>
            )}
          </Card>

          {/* Multi-language code samples */}
          <div className="space-y-3">
            <div className="flex items-center justify-between border-b border-slate-200 dark:border-slate-800 pb-2">
              <span className="text-xs font-bold uppercase tracking-wider text-slate-600 dark:text-slate-400">
                Client Code Examples
              </span>

              <div className="flex items-center gap-1 text-xs">
                {(['curl', 'typescript', 'python', 'go'] as const).map((lang) => (
                  <button
                    key={lang}
                    type="button"
                    onClick={() => setActiveCodeLang(lang)}
                    className={`px-2.5 py-1 rounded text-xs font-mono font-medium transition-colors cursor-pointer ${
                      activeCodeLang === lang
                        ? 'bg-blue-600 text-white'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                    }`}
                  >
                    {lang.toUpperCase()}
                  </button>
                ))}
              </div>
            </div>

            <CodeBlock
              code={
                activeCodeLang === 'curl'
                  ? `curl -X ${selectedEndpoint.method} "https://api.orbital.systems${selectedEndpoint.path}" \\
  -H "Authorization: Bearer ${authToken}" \\
  -H "Content-Type: application/json"${selectedEndpoint.requestBodyExample ? ` \\\n  -d '${selectedEndpoint.requestBodyExample.replace(/\n/g, '')}'` : ''}`
                  : activeCodeLang === 'typescript'
                  ? `import { OrbitalClient } from "@orbital/sdk";

const client = new OrbitalClient({
  apiKey: "${authToken}",
  endpoint: "https://api.orbital.systems",
});

const response = await client.${selectedEndpoint.id.replace(/-/g, '_')}();
console.log("Cluster status:", response);`
                  : activeCodeLang === 'python'
                  ? `from orbital import OrbitalClient

client = OrbitalClient(api_key="${authToken}")
response = client.${selectedEndpoint.id.replace(/-/g, '_')}()
print(f"Quorum status: {response.status}")`
                  : `package main

import (
  "context"
  "fmt"
  "github.com/orbital/client-go"
)

func main() {
  c := orbital.NewClient("${authToken}")
  resp, err := c.${selectedEndpoint.id.replace(/-/g, '_')}(context.Background())
  if err != nil {
    panic(err)
  }
  fmt.Printf("State: %+v\\n", resp)
}`
              }
              language={activeCodeLang === 'curl' ? 'bash' : activeCodeLang}
              filename={`example.${activeCodeLang === 'curl' ? 'sh' : activeCodeLang === 'typescript' ? 'ts' : activeCodeLang === 'python' ? 'py' : 'go'}`}
            />
          </div>
        </div>
      </div>
    </PageContainer>
  );
}
