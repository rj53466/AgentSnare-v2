// Single fetch wrapper: JSON, CSRF header, 401 handling, readable errors.
export async function request(path: string, opts: RequestInit, csrf: string, onUnauthorized: () => void): Promise<any> {
  const response = await fetch(path, {
    ...opts,
    headers: {
      'Content-Type': 'application/json',
      ...(csrf ? { 'X-CSRF-Token': csrf } : {}),
      ...(opts.headers || {}),
    },
  });
  if (response.status === 401) {
    onUnauthorized();
    throw new Error('Unauthorized');
  }
  if (!response.ok) {
    let detail = `Request failed (${response.status})`;
    try {
      const body = await response.json();
      if (body?.detail) detail = typeof body.detail === 'string' ? body.detail : JSON.stringify(body.detail);
    } catch { /* not JSON */ }
    const err: any = new Error(detail);
    err.detail = detail;
    throw err;
  }
  return await response.json();
}

export type Api = (path: string, options?: RequestInit) => Promise<any>;
