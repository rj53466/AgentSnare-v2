import Headline from '../components/Headline';
import { useCallback, useEffect, useState } from 'react';
import type { FormEvent } from 'react';

type Site = {
  id: string;
  url: string;
  verified_at: number | null;
  alerts_enabled: boolean;
  last_activity: number | null;
  alerts: number;
};

type Setup = { id: string; url: string; check_url: string; nginx_config: string };
type Api = (path: string, options?: RequestInit) => Promise<any>;

const button = 'rounded-lg border border-slate-300 px-3 py-2 text-sm font-medium hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:hover:bg-slate-800';

export default function ProtectedSites({ api }: { api: Api }) {
  const [sites, setSites] = useState<Site[]>([]);
  const [url, setUrl] = useState('');
  const [setup, setSetup] = useState<Setup | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [copied, setCopied] = useState(false);

  const refresh = useCallback(async () => {
    try {
      setSites(await api('/api/protected-sites'));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not load protected sites.');
    }
  }, [api]);

  useEffect(() => {
    void refresh();
    const onFocus = () => void refresh();
    window.addEventListener('focus', onFocus);
    return () => window.removeEventListener('focus', onFocus);
  }, [refresh]);

  const change = async (path: string, options: RequestInit, showSetup = false) => {
    setBusy(true);
    setError('');
    try {
      const result = await api(path, options);
      if (showSetup) {
        setSetup(result);
        setCopied(false);
        setUrl('');
      }
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not save the protected site.');
    } finally {
      setBusy(false);
    }
  };

  const addSite = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    void change('/api/protected-sites', { method: 'POST', body: JSON.stringify({ url }) }, true);
  };

  const connected = setup && sites.some((site) => site.id === setup.id && site.verified_at);

  return (
<>
<Headline>Put the traps in front of a real website and get an alert when an AI agent probes it.</Headline>    <section className="space-y-5 text-slate-900 dark:text-slate-100" aria-labelledby="protected-sites-heading">
      <div>
        <h2 id="protected-sites-heading" className="text-xl font-semibold">Protected Sites</h2>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Register a site you manage, then connect its web gateway to receive decoy activity and confirmed-incident alerts.
        </p>
      </div>
      <form onSubmit={addSite} className="flex flex-wrap items-end gap-3">
        <label className="min-w-56 flex-1 text-sm font-medium">
          Website hostname or IP and port
          <input name="site-url" required value={url} onChange={(event) => setUrl(event.target.value)} maxLength={300}
            placeholder="example.com or https://192.0.2.10:8443"
            className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 dark:border-slate-700 dark:bg-slate-900" />
        </label>
        <button disabled={busy} className="rounded-lg bg-teal-700 px-4 py-2 text-sm font-medium text-white hover:bg-teal-800 disabled:opacity-50">
          Add site
        </button>
      </form>
      {error && <p role="alert" className="text-sm text-red-700 dark:text-red-300">{error}</p>}

      {setup && (
        <div className="space-y-3 rounded-xl border border-slate-200 p-4 dark:border-slate-700">
          <h3 className="font-semibold">Connect {setup.url}</h3>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            Add these locations inside the site's existing NGINX server block, then validate and reload NGINX. Keep the connection key private.
          </p>
          <pre className="max-h-48 overflow-auto rounded-lg bg-slate-950 p-3 text-xs text-slate-100">{setup.nginx_config}</pre>
          <div className="flex flex-wrap items-center gap-2">
            <button className={button} onClick={async () => {
              try { await navigator.clipboard.writeText(setup.nginx_config); setCopied(true); }
              catch { setError('Copy failed. Select the configuration text and copy it manually.'); }
            }}>{copied ? 'Copied' : 'Copy NGINX configuration'}</button>
            <a className={button} href={setup.check_url} target="_blank" rel="noopener noreferrer">Verify gateway</a>
            <button className={button} onClick={refresh}>Refresh status</button>
            <button className={button} onClick={() => setSetup(null)}>Close setup</button>
            {connected && <span role="status" className="text-sm font-medium text-teal-700 dark:text-teal-300">Gateway connected</span>}
          </div>
        </div>
      )}

      <div className="overflow-x-auto rounded-xl border border-slate-200 dark:border-slate-700">
        <table className="w-full text-left text-sm">
          <thead className="bg-slate-50 text-slate-600 dark:bg-slate-900 dark:text-slate-300">
            <tr>{['Site', 'Gateway', 'Confirmed alerts', 'Last decoy activity', 'Alert rule'].map((label) => (
              <th scope="col" key={label} className="whitespace-nowrap px-4 py-3 font-medium">{label}</th>
            ))}</tr>
          </thead>
          <tbody className="divide-y divide-slate-200 dark:divide-slate-700">
            {sites.map((site) => (
              <tr key={site.id}>
                <td className="whitespace-nowrap px-4 py-3 font-medium">{site.url}</td>
                <td className="whitespace-nowrap px-4 py-3">
                  {site.verified_at ? <span className="text-teal-700 dark:text-teal-300">Verified</span> : (
                    <button className={button} disabled={busy} onClick={() => void change(`/api/protected-sites/${site.id}/setup`, { method: 'POST' }, true)}>
                      {setup?.id === site.id ? 'Refresh setup key' : 'Connect gateway'}
                    </button>
                  )}
                </td>
                <td className="px-4 py-3 tabular-nums">{site.alerts}</td>
                <td className="whitespace-nowrap px-4 py-3">{site.last_activity ? new Date(site.last_activity * 1000).toLocaleString() : 'No decoy traffic yet'}</td>
                <td className="whitespace-nowrap px-4 py-3">
                  <label className="flex items-center gap-2">
                    <input type="checkbox" checked={Boolean(site.alerts_enabled)} disabled={busy}
                      aria-label={`Confirmed-incident alerts for ${site.url}`}
                      onChange={(event) => void change(`/api/protected-sites/${site.id}/rule`, {
                        method: 'PUT', body: JSON.stringify({ alerts_enabled: event.target.checked }),
                      })} />
                    Confirmed T3 incident
                  </label>
                </td>
              </tr>
            ))}
            {!sites.length && <tr><td colSpan={5} className="px-4 py-5 text-muted">No sites added yet.</td></tr>}
          </tbody>
        </table>
      </div>
    </section>
</>
  );
}
