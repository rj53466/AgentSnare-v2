// Containment boundary: flagged sources and bait logins must only ever reach the honeypot.
// Spawns the real server against a stub honeypot. Run: npm test
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const serverFile = path.join(path.dirname(fileURLToPath(import.meta.url)), 'index.mjs');
const PORT = 4901;
const HP_PORT = 4902;
const demoPassword = randomBytes(24).toString('hex');
const hp = []; // requests seen by the stub honeypot
// what the stub's /ops/policy serves; tests mutate it (stands in for the dashboard writing the DB)
let pol = { block: [], whitelist: [], released: {}, t3: [], edge: [] };
let hpDown = false;
let stub, proc, tmp;

before(async () => {
  stub = createServer((req, res) => {
    if (req.url === '/ops/policy') {
      if (hpDown) return req.socket.destroy();
      if (req.headers['x-ingest-token'] !== 'tok') { res.writeHead(404); return res.end(); }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify(pol));
    }
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      hp.push({ method: req.method, path: req.url, body, headers: req.headers, cookie: req.headers.cookie });
      const headers = { 'Content-Type': 'text/plain', 'X-From': 'honeypot' };
      if (req.url === '/ops/healthz') headers['Set-Cookie'] = ['sid=sample; Path=/ops', 'unrelated=sample; Path=/'];
      res.writeHead(200, headers);
      res.end('honeypot');
    });
  }).listen(HP_PORT);
  tmp = mkdtempSync(path.join(tmpdir(), 'orbital-test-'));
  proc = spawn(process.execPath, [serverFile], {
    env: { ...process.env, PORT: String(PORT), ORBITAL_DB: path.join(tmp, 't.db'), ORBITAL_TLS: 'off', ORBITAL_TLS_PROXY: '1',
           ORBITAL_DEMO_EMAIL: 'm.chen@orbital.systems', ORBITAL_DEMO_PASSWORD: demoPassword,
           HONEYPOT_URL: `http://127.0.0.1:${HP_PORT}`, HONEYPOT_PREFIX: '/ops', HONEYPOT_INGEST_TOKEN: 'tok',
           ORBITAL_POLICY_POLL_MS: '100' },
    stdio: 'pipe',
  });
  for (let i = 0; i < 100; i++) {
    try { await fetch(`http://127.0.0.1:${PORT}/`); return; } catch { await new Promise((r) => setTimeout(r, 100)); }
  }
  throw new Error('server did not start');
});

after(() => {
  proc?.kill();
  stub?.close();
  try { rmSync(tmp, { recursive: true, force: true }); } catch {}
});

// Each test uses its own spoofed client IP (XFF is trusted only from loopback peers).
function req(ip, p, { method = 'GET', body, cookie, ua = 'Mozilla/5.0', ja3 } = {}) {
  const headers = { 'X-Forwarded-For': ip, 'User-Agent': ua };
  if (body) headers['Content-Type'] = 'application/json';
  if (cookie) headers.Cookie = cookie;
  if (ja3) {
    headers['X-JA3'] = ja3;
    headers['X-JA3-Grease'] = '1';
  }
  return fetch(`http://127.0.0.1:${PORT}${p}`, { method, headers, body: body && JSON.stringify(body) });
}
const fromHoneypot = (r) => r.headers.get('x-from') === 'honeypot';
const proxied = (p) => hp.some((h) => h.path === p);
const ingested = (kind) => hp.some((h) => h.path === '/ops/ingest' && JSON.parse(h.body).kind === kind);
const cookieOf = (r, name) => (r.headers.getSetCookie().find((c) => c.startsWith(name + '=')) || '').split(';')[0];
const settle = () => new Promise((r) => setTimeout(r, 150)); // ingest is fire-and-forget

test('normal user reaches the real site and API', async () => {
  const home = await req('10.0.0.1', '/');
  assert.equal(home.status, 200);
  assert.ok(!fromHoneypot(home));
  const s = await req('10.0.0.1', '/api/session');
  assert.equal(s.status, 401);
  assert.ok(!fromHoneypot(s));
});

test('scanner-like UA alone is not contained', async () => {
  const r = await req('10.0.0.2', '/api/session', { ua: 'curl/8.4.0' });
  assert.equal(r.status, 401);
  assert.ok(!fromHoneypot(r));
  const r2 = await req('10.0.0.2', '/', { ua: 'python-requests/2.31' });
  assert.ok(!fromHoneypot(r2));
});

test('flagged source is routed to honeypot for pages and API', async () => {
  const trap = await req('10.0.0.3', '/.env');
  assert.ok(fromHoneypot(trap));
  const home = await req('10.0.0.3', '/');
  assert.ok(fromHoneypot(home), 'real page reached after flag');
  assert.ok(proxied('/ops/'));
  // real credentials of a real user: the real login handler must not run
  const login = await req('10.0.0.3', '/api/login', { method: 'POST', body: { email: 'm.chen@orbital.systems', password: demoPassword } });
  assert.ok(fromHoneypot(login), 'real API reached after flag');
  assert.equal(cookieOf(login, 'orbital_session'), '');
  assert.ok(proxied('/ops/api/login'));
  await settle();
  assert.ok(ingested('contained'), 'contained API attempt not recorded');
});

test('bait credentials: fake success, no real session, stays in honeypot', async () => {
  const r = await req('10.0.0.4', '/api/login', { method: 'POST', body: { email: 'admin@orbital.systems', password: 'Orbital2024!' } });
  assert.equal(r.status, 200);
  const data = await r.json();
  assert.equal(data.ok, true);
  assert.equal(data.role, 'Administrator');
  assert.equal(cookieOf(r, 'orbital_session'), '', 'bait minted a real session');
  const edge = cookieOf(r, 'orbital_edge');
  assert.match(edge, /^orbital_edge=[a-f0-9]{48}$/);
  await settle();
  assert.ok(ingested('bait-login'));

  for (const p of ['/api/session', '/admin', '/assets/Admin-abc123.js', '/']) {
    const next = await req('10.0.0.4', p, { cookie: edge });
    assert.ok(fromHoneypot(next), `${p} escaped containment`);
  }
});

test('bait with wrong password is also contained', async () => {
  const r = await req('10.0.0.5', '/api/login', { method: 'POST', body: { email: 'admin@orbital.systems', password: 'guess-guess' } });
  assert.equal(r.status, 401);
  assert.ok(fromHoneypot(await req('10.0.0.5', '/api/session')));
});

test('valid deception cookie contains a new IP; forged cookie does nothing', async () => {
  const r = await req('10.0.0.6', '/api/login', { method: 'POST', body: { email: 'admin@orbital.systems', password: 'Orbital2024!' } });
  const edge = cookieOf(r, 'orbital_edge');
  const moved = await req('10.0.0.7', '/api/session', { cookie: edge });
  assert.ok(fromHoneypot(moved), 'valid edge token from new IP not contained');

  for (const forged of ['orbital_edge=1', 'orbital_edge=' + 'a'.repeat(48)]) {
    const f = await req('10.0.0.8', '/api/session', { cookie: forged });
    assert.ok(!fromHoneypot(f), 'forged cookie treated as deception token');
    assert.equal(f.status, 401, 'forged cookie granted a session');
  }
});

test('legitimate user login gets a real session and is unaffected', async () => {
  const r = await req('10.0.0.9', '/api/login', { method: 'POST', body: { email: 'm.chen@orbital.systems', password: demoPassword } });
  assert.equal(r.status, 200);
  const sess = cookieOf(r, 'orbital_session');
  assert.match(r.headers.getSetCookie()[0], /; Secure$/);
  assert.ok(sess);
  const s = await req('10.0.0.9', '/api/session', { cookie: sess });
  assert.equal(s.status, 200);
  assert.equal((await s.json()).email, 'm.chen@orbital.systems');
});

test('proxy limits cookie forwarding to the decoy session', async () => {
  const r = await req('10.0.0.19', '/ops/healthz', {
    cookie: 'sid=sample; orbital_session=sample; orbital_edge=sample',
  });
  assert.equal(r.status, 200);
  assert.equal(hp.find((request) => request.path === '/ops/healthz').cookie, 'sid=sample');
  assert.deepEqual(r.headers.getSetCookie(), ['sid=sample; Path=/ops']);
});

test('flagging drains only the matching TLS history, once, with bounded metadata', async () => {
  const source = '10.0.0.20';
  const ja3 = 'a'.repeat(32);
  await req('10.0.0.21', '/status', { ja3 });
  await req(source, '/status', { ja3: 'b'.repeat(32) });
  await req(source, '/products/initial', { ja3 });
  for (let i = 0; i < 24; i++) await req(source, `/products/${i}?sample=discard`, { ja3 });
  await req(source, '/ops/healthz', { ja3, ua: 'Rotated UA' });
  await req(source, '/api/session', { ja3, ua: 'Other UA' });
  await settle();

  const records = hp.filter((event) => event.path === '/ops/ingest' && event.headers['x-forwarded-for'] === source);
  const flag = records.find((event) => JSON.parse(event.body).kind === 'flagged');
  assert.equal(flag.headers['x-ja3'], ja3);
  assert.equal(flag.headers['x-ja3-grease'], '1');
  assert.equal(flag.headers['user-agent'], 'Rotated UA');
  assert.deepEqual(JSON.parse(flag.body).history.map((entry) => entry.path),
    Array.from({ length: 24 }, (_, i) => `/products/${i}`));
  assert.equal(records.filter((event) => JSON.parse(event.body).history.length).length, 1);
  const proxiedRequest = hp.find((event) => event.path === '/ops/healthz' && event.headers['x-forwarded-for'] === source);
  assert.match(proxiedRequest.headers['x-orbital-session'], /^[a-f0-9]{64}$/);
  assert.equal(proxiedRequest.headers['x-ingest-token'], undefined);
});

const synced = () => new Promise((r) => setTimeout(r, 350)); // > 3 policy polls
const now = () => Date.now() / 1000;
const real = async (ip, p = '/') => !fromHoneypot(await req(ip, p));

test('T3 IP from policy is contained; release returns it; T3 again re-contains', async () => {
  const ip = '10.1.0.1';
  assert.ok(await real(ip));
  pol.t3 = [{ ip, last: now(), expires: now() + 3600 }];
  await synced();
  assert.ok(!(await real(ip)), 'T3 IP not contained');
  assert.ok(!(await real(ip, '/api/session')), 'T3 IP reached real API');
  // release: honeypot drops the T3 entry and reports the watermark
  pol.t3 = []; pol.released = { [ip]: now() };
  await synced();
  assert.ok(await real(ip), 'released IP still contained');
  pol.t3 = [{ ip, last: now() + 1, expires: now() + 3600 }];
  await synced();
  assert.ok(!(await real(ip)), 'T3 after release not re-contained');
  pol.t3 = []; pol.released = {};
});

test('whitelist beats T3 and trap-path flags', async () => {
  const ip = '10.1.0.2';
  pol.whitelist = [ip]; pol.t3 = [{ ip, last: now(), expires: now() + 3600 }];
  await synced();
  assert.ok(await real(ip), 'whitelisted T3 IP contained');
  assert.ok(fromHoneypot(await req(ip, '/.env')), 'trap path itself should still serve decoy');
  assert.ok(await real(ip), 'whitelisted IP contained after trap hit');
  pol.whitelist = []; pol.t3 = [];
  await synced();
  assert.ok(await real(ip), 'trap hit while whitelisted left a latent flag');
});

test('manual block contains; release clears local flag and edge token', async () => {
  const ip = '10.1.0.3';
  pol.block = [ip];
  await synced();
  assert.ok(!(await real(ip)));
  pol.block = [];
  await synced();
  assert.ok(await real(ip), 'unblocked IP still contained');

  // locally flagged by the bait login (flag + edge token), then released from the dashboard
  const r = await req(ip, '/api/login', { method: 'POST', body: { email: 'admin@orbital.systems', password: 'Orbital2024!' } });
  const edge = cookieOf(r, 'orbital_edge');
  assert.ok(!(await real(ip)));
  await settle();
  assert.ok(hp.some((h) => h.path === '/ops/ingest' && JSON.parse(h.body).kind === 'flagged' && JSON.parse(h.body).ip === ip),
    'edge flag not reported to honeypot');
  pol.released = { [ip]: now() };
  await synced();
  assert.ok(await real(ip), 'release did not clear local flag');
  const viaCookie = await req('10.1.0.4', '/api/session', { cookie: edge });
  assert.ok(!fromHoneypot(viaCookie), 'release did not revoke edge token');
  pol.released = {};
});

test('honeypot unreachable keeps last known policy', async () => {
  const ip = '10.1.0.5';
  pol.block = [ip];
  await synced();
  hpDown = true;
  pol.block = [];
  await synced();
  assert.ok(!(await real(ip)), 'block lost while honeypot down');
  hpDown = false;
  await synced();
  assert.ok(await real(ip));
});

test('IPv4-mapped client IP matches a plain IPv4 rule', async () => {
  pol.block = ['10.1.0.6'];
  await synced();
  assert.ok(!(await real('::ffff:10.1.0.6')), 'mapped form escaped the block');
  pol.block = [];
});

test('one anonymous admin-bundle fetch does not quarantine', async () => {
  const a = await req('10.0.0.10', '/assets/Admin-abc123.js');
  assert.equal(a.status, 401);
  assert.ok(!fromHoneypot(await req('10.0.0.10', '/')));
});
