import Headline from '../components/Headline';
import { useCallback, useEffect, useState } from 'react';
import type { FormEvent } from 'react';

type Api = (path: string, options?: RequestInit) => Promise<any>;
type Metrics = { sent: number; failed: number; retried: number; dead_lettered: number; last_error: string | null; last_success_ts: number | null };
type Output = { id: string; name: string; kind: string; enabled: boolean; config: Record<string, any>; metrics: Metrics };
type Field = { key: string; label: string; secret?: boolean; options?: string[]; hint?: string };

// One entry per output kind: what the form asks for. Secrets are write-only (server returns "••••1234").
const KINDS: Record<string, { label: string; fields: Field[] }> = {
  syslog: { label: 'Syslog (CEF)', fields: [
    { key: 'host', label: 'Host' }, { key: 'port', label: 'Port', hint: 'default 514 (UDP/TCP), 6514 (TLS)' },
    { key: 'proto', label: 'Protocol', options: ['udp', 'tcp', 'tls'] },
    { key: 'ca_file', label: 'Pinned CA file (TLS only)', hint: 'path on the server; leave blank to use system roots' }] },
  'splunk-hec': { label: 'Splunk HEC', fields: [{ key: 'url', label: 'HEC URL' }, { key: 'token', label: 'HEC token', secret: true }] },
  elastic: { label: 'Elastic', fields: [{ key: 'url', label: 'Elasticsearch URL' }, { key: 'api_key', label: 'API key', secret: true }, { key: 'index', label: 'Index', hint: 'default agentsnare-incidents' }] },
  sentinel: { label: 'Microsoft Sentinel', fields: [
    { key: 'tenant_id', label: 'Tenant ID' }, { key: 'client_id', label: 'Client ID' }, { key: 'client_secret', label: 'Client secret', secret: true },
    { key: 'endpoint', label: 'DCE endpoint URL' }, { key: 'dcr_id', label: 'DCR immutable ID' }, { key: 'stream', label: 'Stream name' }] },
  ocsf: { label: 'OCSF (JSON over HTTPS)', fields: [{ key: 'url', label: 'URL' }, { key: 'auth_header', label: 'Authorization header', secret: true }] },
  'https-json': { label: 'Generic HTTPS JSON', fields: [{ key: 'url', label: 'URL' }, { key: 'auth_header', label: 'Authorization header', secret: true }] },
  webhook: { label: 'Webhook (JSON, Teams, Slack)', fields: [
    { key: 'url', label: 'Webhook URL' }, { key: 'format', label: 'Format', options: ['json', 'teams', 'slack'] },
    { key: 'auth_header', label: 'Authorization header (optional)', secret: true }] },
};

const input = 'w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-900';
const button = 'rounded-lg border border-slate-300 px-3 py-2 text-sm font-medium hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:hover:bg-slate-800';
const ago = (t: number | null) => (t ? new Date(t * 1000).toLocaleString() : 'never');

export default function Integrations({ api }: { api: Api }) {
  const [items, setItems] = useState<Output[]>([]);
  const [editing, setEditing] = useState<{ id?: string; name: string; kind: string; enabled: boolean; config: Record<string, any> } | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [tests, setTests] = useState<Record<string, { ok: boolean; text: string }>>({});

  const load = useCallback(async () => {
    try { setItems((await api('/api/settings/outputs')).outputs); setError(''); }
    catch (e) { setError(e instanceof Error ? e.message : 'Could not load outputs.'); }
  }, [api]);
  useEffect(() => { void load(); const t = setInterval(load, 15000); return () => clearInterval(t); }, [load]);

  const save = async (ev: FormEvent) => {
    ev.preventDefault();
    if (!editing) return;
    setBusy(true); setError('');
    try {
      const body = JSON.stringify({ name: editing.name, kind: editing.kind, enabled: editing.enabled, config: editing.config });
      await api(editing.id ? `/api/settings/outputs/${editing.id}` : '/api/settings/outputs', { method: editing.id ? 'PUT' : 'POST', body });
      setEditing(null); await load();
    } catch (e) { setError(e instanceof Error ? e.message : 'Save failed.'); }
    setBusy(false);
  };
  const test = async (id: string) => {
    setTests((t) => ({ ...t, [id]: { ok: false, text: 'Sending a test event…' } }));
    try {
      const r = await api(`/api/settings/outputs/${id}/test`, { method: 'POST' });
      setTests((t) => ({ ...t, [id]: { ok: r.ok, text: r.ok ? `Delivered${r.status ? ` (HTTP ${r.status})` : ''}.` : `Failed: ${r.result}` } }));
    } catch (e) { setTests((t) => ({ ...t, [id]: { ok: false, text: e instanceof Error ? e.message : 'Test failed.' } })); }
    void load();
  };
  const remove = async (o: Output) => {
    if (!window.confirm(`Delete output "${o.name}"? Delivery stats for it are deleted too.`)) return;
    try { await api(`/api/settings/outputs/${o.id}`, { method: 'DELETE' }); await load(); }
    catch (e) { setError(e instanceof Error ? e.message : 'Delete failed.'); }
  };

  const spec = editing ? KINDS[editing.kind] : null;
  return (
<>
<Headline>Choose where alerts go: your SIEM, Slack, Teams or any webhook.</Headline>    <section aria-labelledby="int-h" className="space-y-4">
      <div>
        <h2 id="int-h" className="text-lg font-semibold">
          {items.length ? `${items.filter((i) => i.enabled).length} of ${items.length} destinations active.` : 'No destinations yet: alerts only go to the local log file.'}
        </h2>
        <p className="text-sm text-muted">Send every incident to your SIEM. The Test button sends a real, clearly-marked test event and shows the answer.</p>
      </div>
      {error && <p role="alert" className="rounded-lg bg-red-50 p-3 text-sm text-red-700 dark:bg-red-950 dark:text-red-200">{error}</p>}

      {items.map((o) => (
        <div key={o.id} className="rounded-xl border border-slate-200 p-4 dark:border-slate-800">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div><span className="font-semibold">{o.name}</span> <span className="text-xs text-muted">{KINDS[o.kind]?.label ?? o.kind}{o.enabled ? '' : ' · disabled'}</span></div>
            <div className="flex gap-2">
              <button className={button} onClick={() => test(o.id)}>Test</button>
              <button className={button} onClick={() => setEditing({ id: o.id, name: o.name, kind: o.kind, enabled: o.enabled, config: { ...o.config } })}>Edit</button>
              <button className={button} onClick={() => remove(o)}>Delete</button>
            </div>
          </div>
          <p className="mt-2 text-xs text-muted">
            Delivered {o.metrics.sent} · retried {o.metrics.retried} · failed {o.metrics.failed} (dead-lettered {o.metrics.dead_lettered}) · last success {ago(o.metrics.last_success_ts)}
            {o.metrics.last_error ? <span className="text-red-600"> · last error: {o.metrics.last_error}</span> : null}
          </p>
          {tests[o.id] && <p role="status" className={`mt-2 text-sm ${tests[o.id].ok ? 'text-ok' : 'text-red-600'}`}>{tests[o.id].text}</p>}
        </div>
      ))}

      {!editing && (
        <div className="flex flex-wrap gap-2">
          {Object.entries(KINDS).map(([k, v]) => (
            <button key={k} className={button} onClick={() => setEditing({ name: v.label, kind: k, enabled: true, config: k === 'syslog' ? { proto: 'udp' } : k === 'webhook' ? { format: 'json' } : {} })}>
              + {v.label}
            </button>
          ))}
        </div>
      )}

      {editing && spec && (
        <form onSubmit={save} className="space-y-3 rounded-xl border border-slate-300 p-4 dark:border-slate-700">
          <h3 className="font-semibold">{editing.id ? 'Edit' : 'New'} {spec.label}</h3>
          <label className="block text-sm">Name<input className={input} value={editing.name} onChange={(e) => setEditing({ ...editing, name: e.target.value })} required maxLength={80} /></label>
          {spec.fields.map((f) => (
            <label key={f.key} className="block text-sm">{f.label}
              {f.options ? (
                <select className={input} value={editing.config[f.key] ?? f.options[0]} onChange={(e) => setEditing({ ...editing, config: { ...editing.config, [f.key]: e.target.value } })}>
                  {f.options.map((o) => <option key={o}>{o}</option>)}
                </select>
              ) : (
                <input className={input} type={f.secret ? 'password' : 'text'} autoComplete="off" value={editing.config[f.key] ?? ''}
                  placeholder={f.secret && editing.id ? 'unchanged (stored encrypted)' : f.hint}
                  onChange={(e) => setEditing({ ...editing, config: { ...editing.config, [f.key]: e.target.value } })} />
              )}
            </label>
          ))}
          <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={editing.enabled} onChange={(e) => setEditing({ ...editing, enabled: e.target.checked })} /> Enabled</label>
          <div className="flex gap-2">
            <button type="submit" className={button} disabled={busy}>{busy ? 'Saving…' : 'Save'}</button>
            <button type="button" className={button} onClick={() => setEditing(null)}>Cancel</button>
          </div>
        </form>
      )}
    </section>
</>
  );
}
