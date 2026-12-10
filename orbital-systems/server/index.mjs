// Small honeypot backend: seeded fake employee DB behind /login + /admin.
// Run with `node server/index.mjs` (or `npm run api`).
import { DatabaseSync } from 'node:sqlite';
import bcrypt from 'bcryptjs';
import { createServer, request as httpRequest } from 'node:http';
import { createServer as createHttpsServer, request as httpsRequest } from 'node:https';
import { createHmac, randomBytes } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.join(__dirname, '..');
const distDir = path.join(rootDir, 'dist');
const PORT = process.env.PORT ? Number(process.env.PORT) : 4001;
// Behind the JA3 proxy (run.ps1) Orbital must be loopback-only, or clients can reach 4002 directly
// and skip TLS fingerprinting. Unset = all interfaces (standalone: Orbital itself is the public site).
const HOST = process.env.ORBITAL_HOST || undefined;
const TLS_PROXY = process.env.ORBITAL_TLS_PROXY === '1';
const BAIT_ADMIN = 'admin@orbital.systems';
const BAIT_PASSWORD_HASH = bcrypt.hashSync('Orbital2024!', 10);
const demoPassword = process.env.ORBITAL_DEMO_PASSWORD;
const demoEmail = process.env.ORBITAL_DEMO_EMAIL?.trim().toLowerCase();
if ((demoEmail || demoPassword) && (!demoEmail || demoEmail === BAIT_ADMIN || !demoPassword ||
    Buffer.byteLength(demoPassword) < 16 || Buffer.byteLength(demoPassword) > 72)) {
  throw new Error('Set ORBITAL_DEMO_EMAIL and ORBITAL_DEMO_PASSWORD (16–72 UTF-8 bytes) for a demo employee');
}
const demoPasswordHash = demoPassword && bcrypt.hashSync(demoPassword, 10);

const db = new DatabaseSync(process.env.ORBITAL_DB || path.join(__dirname, 'orbital.db'));
db.exec('PRAGMA journal_mode = WAL');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL,
    department TEXT NOT NULL,
    last_login TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS login_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL,
    password_attempt TEXT NOT NULL,
    success INTEGER NOT NULL,
    ip TEXT,
    user_agent TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS contact_submissions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    work_email TEXT NOT NULL,
    company TEXT,
    cluster_scale TEXT,
    topic TEXT,
    message TEXT,
    ip TEXT,
    user_agent TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS security_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL,
    component TEXT,
    severity TEXT,
    details TEXT,
    ip TEXT,
    user_agent TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
`);

const seedUsers = [
  { email: BAIT_ADMIN, role: 'Administrator', department: 'Platform Engineering' },
  { email: 'j.rivera@orbital.systems', role: 'Site Reliability Engineer', department: 'SRE' },
  { email: 'm.chen@orbital.systems', role: 'Platform Engineer', department: 'Platform Engineering' },
  { email: 'support.lead@orbital.systems', role: 'Support Lead', department: 'Customer Success' },
  { email: 'k.osei@orbital.systems', role: 'Security Engineer', department: 'Security' },
];

const userCount = db.prepare('SELECT COUNT(*) AS n FROM users').get().n;
if (userCount === 0) {
  const insert = db.prepare(
    'INSERT INTO users (email, password_hash, role, department) VALUES (?, ?, ?, ?)'
  );
  for (const u of seedUsers) {
    insert.run(u.email, u.email === BAIT_ADMIN ? BAIT_PASSWORD_HASH : '', u.role, u.department);
  }
  console.log(`[orbital-api] seeded ${seedUsers.length} users into ${path.join(__dirname, 'orbital.db')}`);
}

const getUserByEmail = db.prepare('SELECT * FROM users WHERE email = ?');
const recordAttempt = db.prepare(
  'INSERT INTO login_attempts (email, password_attempt, success, ip, user_agent) VALUES (?, ?, ?, ?, ?)'
);
const touchLastLogin = db.prepare("UPDATE users SET last_login = datetime('now') WHERE email = ?");
const insertContact = db.prepare(
  'INSERT INTO contact_submissions (name, work_email, company, cluster_scale, topic, message, ip, user_agent) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
);
const insertSecurityReport = db.prepare(
  'INSERT INTO security_reports (name, email, component, severity, details, ip, user_agent) VALUES (?, ?, ?, ?, ?, ?, ?)'
);

// ponytail: in-memory sessions, resets on restart — move to a sessions
// table if the process needs to survive restarts without re-login.
const sessions = new Map();
const SESSION_TTL_MS = 8 * 60 * 60 * 1000;

function parseCookies(header) {
  const out = Object.create(null);
  (header || '').split(';').forEach((pair) => {
    const idx = pair.indexOf('=');
    if (idx === -1) return;
    out[pair.slice(0, idx).trim()] = pair.slice(idx + 1).trim();
  });
  return out;
}

function sessionFromRequest(req) {
  const token = parseCookies(req.headers.cookie).orbital_session;
  if (!token) return null;
  const session = sessions.get(token);
  if (!session || session.expiresAt < Date.now()) {
    sessions.delete(token);
    return null;
  }
  return session;
}

function sessionCookie(req, name, value, maxAge) {
  const secure = req.socket.encrypted || TLS_PROXY ? '; Secure' : '';
  return `${name}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secure}`;
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let bytes = 0;
    req.on('data', (chunk) => {
      bytes += chunk.length;
      if (bytes > MAX_BODY) { reject(new Error('Body too large')); return; }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        if (bytes > MAX_BODY) return;
        const body = bytes ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {};
        if (!body || typeof body !== 'object' || Array.isArray(body)) throw new Error('Expected a JSON object');
        resolve(body);
      } catch {
        reject(new Error('Invalid JSON body'));
      }
    });
    req.on('error', reject);
    req.on('aborted', () => reject(new Error('Request aborted')));
  });
}

function sendJson(res, status, data, extraHeaders = {}) {
  res.writeHead(status, { 'Content-Type': 'application/json', ...extraHeaders });
  res.end(JSON.stringify(data));
}

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript',
  '.css': 'text/css',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.json': 'application/json',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
};


// ---------------------------------------------------------------------------
// Edge layer: hardening + automatic hand-off of suspicious visitors to AgentSnare.
// The honeypot runs separately (HONEYPOT_URL, started with AGENTSNARE_PREFIX=/ops).
// ---------------------------------------------------------------------------
const HONEYPOT_URL = new URL(process.env.HONEYPOT_URL || 'http://127.0.0.1:8000');
// Upstream may be https when the honeypot runs TLS-only; loopback self-signed cert is expected.
const upstreamRequest = HONEYPOT_URL.protocol === 'https:' ? httpsRequest : httpRequest;
const UPSTREAM_TLS = HONEYPOT_URL.protocol === 'https:' && HONEYPOT_URL.hostname === '127.0.0.1'
  ? { rejectUnauthorized: false } : {};
const HP_PREFIX = process.env.HONEYPOT_PREFIX || '/ops';
const INGEST_TOKEN = process.env.HONEYPOT_INGEST_TOKEN || '';
const SESSION_PROOF = INGEST_TOKEN && createHmac('sha256', INGEST_TOKEN).update('orbital-session-v1').digest('hex');
const FLAG_TTL_MS = 60 * 60 * 1000;
const MAX_BODY = 64 * 1024;
const PREFLAG_TTL_MS = 5 * 60 * 1000;
const PREFLAG_MAX_IPS = 4096;
const PREFLAG_MAX_REQUESTS = 24;
const preflag = new Map();

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'X-Permitted-Cross-Domain-Policies': 'none',
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; " +
    "font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
};
// TLS mode: off (http only) | both (http + https) | only (https only). HSTS is only
// honest once TLS actually serves, so gate it on that (or the explicit prod flag).
const TLS_MODE = (process.env.ORBITAL_TLS || 'off').toLowerCase();
const TLS_ON = TLS_MODE === 'both' || TLS_MODE === 'only';
if (process.env.ORBITAL_PROD === '1' || TLS_ON) {
  SECURITY_HEADERS['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains';
}

// Real frontend routes. Anything else that is not a built file is a genuine 404.
const KNOWN_ROUTES = new Set([
  '/', '/products', '/solutions', '/platform', '/pricing', '/developers', '/dev', '/api-reference',
  '/security', '/changelog', '/status', '/about', '/careers', '/contact', '/login', '/admin', '/docs',
]);
const isKnownRoute = (p) => KNOWN_ROUTES.has(p) || p.startsWith('/products/') || p.startsWith('/docs/');

// Paths only scanners/agents ask for. One hit = flagged.
const TRAP_RE = /^\/(\.env|\.git|\.aws|\.ssh|\.DS_Store|backup|backups|config|internal|audit|wp-admin|wp-login\.php|xmlrpc\.php|phpmyadmin|server-status|actuator|cgi-bin)(\/|$)/i;

// ip -> { until, why }. ponytail: in-memory + IP-keyed; shared NAT can over-flag, use a signed cookie/redis if it matters.
const flagged = new Map();
const strikes = new Map(); // ip -> { n, reset }
const rate = new Map(); // ip:bucket -> { n, reset }

function isLoopback(peer) {
  return peer === '127.0.0.1' || peer === '::1' || peer === '::ffff:127.0.0.1';
}

function fromTlsProxy(req) {
  return TLS_PROXY && isLoopback(req.socket.remoteAddress);
}

function tlsFingerprint(req) {
  const ja3 = req.headers['x-ja3'];
  return fromTlsProxy(req) && typeof ja3 === 'string' && /^[a-f0-9]{32}$/.test(ja3) ? ja3 : '';
}

function clientIp(req) {
  const peer = req.socket?.remoteAddress || '';
  const xff = isLoopback(peer) ? String(req.headers['x-forwarded-for'] || '').split(',')[0].trim() : '';
  // IPv4-mapped IPv6 -> plain IPv4, so policy rules (normalized the same way by the dashboard) match
  return (xff || peer).replace(/^::ffff:(?=\d+\.\d+\.\d+\.\d+$)/i, '');
}

function rememberRequest(req, ip, pathname, at) {
  if (!INGEST_TOKEN || isContained(req, ip)) return;
  const recent = (preflag.get(ip) || []).filter((entry) => entry.at >= at - PREFLAG_TTL_MS);
  recent.push({ at, method: req.method, path: pathname.slice(0, 250), ja3: tlsFingerprint(req) });
  preflag.delete(ip);
  preflag.set(ip, recent.slice(-PREFLAG_MAX_REQUESTS));
  if (preflag.size > PREFLAG_MAX_IPS) preflag.delete(preflag.keys().next().value);
}

function takePreflag(req, ip) {
  const recent = preflag.get(ip);
  if (!recent) return [];
  const cutoff = Date.now() - PREFLAG_TTL_MS;
  const ja3 = tlsFingerprint(req);
  const live = recent.filter((entry) => entry.at >= cutoff);
  const remaining = live.filter((entry) => entry.ja3 !== ja3);
  if (remaining.length) preflag.set(ip, remaining);
  else preflag.delete(ip);
  return live.filter((entry) => entry.ja3 === ja3).map(({ at, method, path }) => ({ at, method, path }));
}

function flag(req, ip, why) {
  if (policy.whitelist.has(ip)) return; // authorized testers are never auto-contained
  if (!isFlagged(ip)) {
    console.log(`[orbital-edge] flagged ${ip}: ${why}`);
    ingest(req, ip, 'flagged', why, takePreflag(req, ip));
  }
  flagged.set(ip, { until: Date.now() + FLAG_TTL_MS, why, at: Date.now() });
}
function isFlagged(ip) {
  const f = flagged.get(ip);
  if (!f) return false;
  if (f.until < Date.now()) { flagged.delete(ip); return false; }
  return true;
}
// orbital_edge cookie = random token that must exist in this server-side map; a forged or
// stale value is ignored. ponytail: in-memory like `flagged`, resets on restart.
const edgeTokens = new Map(); // token -> { until, ip, at }
function mintEdge(req, res, ip) {
  const token = randomBytes(24).toString('hex');
  if (edgeTokens.size > 10_000) edgeTokens.clear();
  edgeTokens.set(token, { until: Date.now() + FLAG_TTL_MS, ip, at: Date.now() });
  res.setHeader('Set-Cookie', sessionCookie(req, 'orbital_edge', token, FLAG_TTL_MS / 1000));
}
function hasEdge(req) {
  const token = parseCookies(req.headers.cookie).orbital_edge;
  const e = token && edgeTokens.get(token);
  if (!e) return false;
  if (e.until < Date.now()) { edgeTokens.delete(token); return false; }
  return true;
}

// IP policy from the dashboard (block / whitelist / release) + auto-containment (T3, edge flags),
// pulled from the honeypot DB. Honeypot unreachable -> keep the last known policy.
const policy = { block: new Set(), whitelist: new Set(), auto: new Set(), released: {} };
function applyPolicy(p) {
  policy.block = new Set(p.block || []);
  policy.whitelist = new Set(p.whitelist || []);
  policy.auto = new Set([...(p.t3 || []), ...(p.edge || [])].map((d) => d.ip));
  policy.released = p.released || {};
  // Release ends containment that started before it: drop local flags + edge tokens for that IP.
  for (const [ip, ts] of Object.entries(policy.released)) {
    const releasedAt = ts * 1000;
    const f = flagged.get(ip);
    if (f && f.at <= releasedAt) flagged.delete(ip);
    for (const [tok, e] of edgeTokens) if (e.ip === ip && e.at <= releasedAt) edgeTokens.delete(tok);
  }
}
function pollPolicy() {
  if (!INGEST_TOKEN) return;
  const r = upstreamRequest({
    hostname: HONEYPOT_URL.hostname, port: HONEYPOT_URL.port, method: 'GET', path: `${HP_PREFIX}/policy`, timeout: 2000,
    headers: { 'X-Ingest-Token': INGEST_TOKEN }, ...UPSTREAM_TLS,
  }, (res) => {
    let body = '';
    res.on('data', (c) => { body += c; });
    res.on('end', () => {
      if (res.statusCode !== 200) return;
      try { applyPolicy(JSON.parse(body)); } catch {}
    });
  });
  r.on('error', () => {});
  r.on('timeout', () => r.destroy());
  r.end();
}
const POLICY_POLL_MS = Number(process.env.ORBITAL_POLICY_POLL_MS) || 5000;
setInterval(pollPolicy, POLICY_POLL_MS).unref();
setTimeout(pollPolicy, 0);

// Whitelist beats every automatic signal; a manual block, T3/edge detection, a local flag or a
// server-issued edge token keeps the source inside the honeypot.
function isContained(req, ip) {
  if (policy.whitelist.has(ip)) return false;
  if (policy.block.has(ip) || policy.auto.has(ip) || isFlagged(ip) || hasEdge(req)) return true;
  
  // JA3 Fingerprint Containment
  const ja3 = tlsFingerprint(req);
  if (ja3 && (policy.block.has(ja3) || policy.auto.has(ja3))) return true;
  
  // Subnet /24 Containment
  if (ip.includes('.')) {
    const subnet = ip.split('.').slice(0, 3).join('.') + '.0/24';
    if (policy.block.has(subnet) || policy.auto.has(subnet)) return true;
  }
  
  return false;
}

function strike(req, ip, why, limit = 3) {
  const now = Date.now();
  let s = strikes.get(ip);
  if (!s || s.reset < now) s = { n: 0, reset: now + 60_000 };
  s.n += 1;
  strikes.set(ip, s);
  if (strikes.size > 10_000) strikes.clear();
  if (s.n >= limit) flag(req, ip, why);
}
function limited(ip, bucket, max) {
  const now = Date.now();
  const k = `${ip}:${bucket}`;
  let r = rate.get(k);
  if (!r || r.reset < now) r = { n: 0, reset: now + 60_000 };
  r.n += 1;
  rate.set(k, r);
  if (rate.size > 20_000) rate.clear();
  return r.n > max;
}

// Fire-and-forget event to the honeypot so one attacker = one timeline on the dashboard.
function ingest(req, ip, kind, detail, history = []) {
  if (!INGEST_TOKEN) return;
  const ua = String(req.headers['user-agent'] || '').slice(0, 300);
  const payload = JSON.stringify({ ip, ua, kind, detail: String(detail || '').slice(0, 300), history });
  const headers = { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload),
    'X-Ingest-Token': INGEST_TOKEN, 'X-Forwarded-For': ip, 'User-Agent': ua };
  const ja3 = tlsFingerprint(req);
  if (ja3) {
    headers['X-JA3'] = ja3;
    headers['X-JA3-Grease'] = req.headers['x-ja3-grease'] === '1' ? '1' : '0';
  }
  const sid = parseCookies(req.headers.cookie).sid;
  if (sid) headers.Cookie = `sid=${sid}`;
  const r = upstreamRequest({
    hostname: HONEYPOT_URL.hostname, port: HONEYPOT_URL.port, method: 'POST', path: `${HP_PREFIX}/ingest`, timeout: 2000,
    headers, ...UPSTREAM_TLS,
  }, (response) => response.resume());
  r.on('error', () => {});
  r.on('timeout', () => r.destroy());
  r.end(payload);
}

// Reverse-proxy one request to the honeypot. Path is rewritten under HP_PREFIX unless already there.
function toHoneypot(req, res, ip, urlObj) {
  const inPrefix = urlObj.pathname === HP_PREFIX || urlObj.pathname.startsWith(HP_PREFIX + '/');
  const target = (inPrefix ? '' : HP_PREFIX) + urlObj.pathname + urlObj.search;
  const cookies = parseCookies(req.headers.cookie);
  const headers = {
    ...endToEndHeaders(req.headers), 'x-forwarded-for': ip, host: HONEYPOT_URL.host,
  };
  delete headers.cookie;
  delete headers.authorization;
  delete headers['x-ingest-token'];
  delete headers['x-protected-site-key'];
  delete headers['x-orbital-session'];
  delete headers['x-ssl-ja3'];
  if (!tlsFingerprint(req)) {
    delete headers['x-ja3'];
    delete headers['x-ja3-grease'];
  }
  if (SESSION_PROOF) headers['x-orbital-session'] = SESSION_PROOF;
  if (cookies.sid) headers.cookie = `sid=${cookies.sid}`;
  const up = upstreamRequest(
    { hostname: HONEYPOT_URL.hostname, port: HONEYPOT_URL.port, method: req.method, path: target, headers, timeout: 10_000, ...UPSTREAM_TLS },
    (ur) => {
      const out = endToEndHeaders(ur.headers);
      delete out.server;
      delete out['x-powered-by'];
      const cookies = (out['set-cookie'] || []).filter((cookie) => cookie.startsWith('sid='));
      if (cookies.length) out['set-cookie'] = cookies;
      else delete out['set-cookie'];
      // A3: never leak the loopback backend origin in a redirect. Strip host+prefix so
      // Location reads as a plain same-site path (or drop it if it was only the backend root).
      if (out.location) {
        out.location = String(out.location)
          .replace(/^https?:\/\/127\.0\.0\.1(:\d+)?/i, '')
          .replace(new RegExp('^' + HP_PREFIX), '') || '/';
      }
      res.writeHead(ur.statusCode || 502, out);
      ur.on('error', () => res.destroy());
      ur.pipe(res);
    },
  );
  up.on('timeout', () => up.destroy());
  up.on('error', () => {
    if (!res.headersSent) { res.writeHead(503, { 'Content-Type': 'text/plain' }); res.end('Service temporarily unavailable'); }
    else res.destroy();
  });
  res.on('close', () => { if (!res.writableFinished) up.destroy(); });
  req.pipe(up);
}

function endToEndHeaders(headers) {
  const result = { ...headers };
  const nominated = (headers.connection || '').toLowerCase().split(',').map((name) => name.trim());
  for (const name of ['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
    'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade', ...nominated]) {
    delete result[name];
  }
  return result;
}

async function serveStatic(req, res, urlPath) {
  const candidate = path.join(distDir, urlPath === '/' ? 'index.html' : urlPath);
  const inside = candidate === distDir || candidate.startsWith(distDir + path.sep);
  let filePath = candidate;
  let status = 200;
  if (!inside || !existsSync(candidate) || path.extname(candidate) === '') {
    // not a built file: real routes get the SPA shell, everything else a genuine 404 (SPA renders its NotFound page)
    filePath = path.join(distDir, 'index.html');
    status = isKnownRoute(urlPath) ? 200 : 404;
  }
  try {
    const data = await readFile(filePath);
    res.writeHead(status, { 'Content-Type': MIME_TYPES[path.extname(filePath)] || 'application/octet-stream' });
    res.end(data);
  } catch {
    res.writeHead(404);
    res.end('Not found');
  }
}

async function onRequest(req, res) {
  try {
    await handle(req, res);
  } catch {
    if (!res.headersSent) { res.writeHead(500, { 'Content-Type': 'text/plain' }); res.end('Internal error'); }
  }
}

async function handle(req, res) {
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) res.setHeader(k, v);
  const ip = clientIp(req);
  const at = Date.now();
  let url;
  let urlPath;
  try {
    url = new URL(req.url, 'http://orbital.local');
    urlPath = decodeURIComponent(url.pathname);
  } catch {
    res.writeHead(400);
    return res.end('Bad request');
  }

  // 1. honeypot's own namespace is always served by the honeypot
  if (urlPath === HP_PREFIX || urlPath.startsWith(HP_PREFIX + '/')) {
    flag(req, ip, 'entered honeypot namespace');
    return toHoneypot(req, res, ip, url);
  }

  // 2. trap paths (e.g. /.env, /.git, /backup, /config, /internal) -> proxy directly to honeypot
  if (TRAP_RE.test(urlPath)) {
    flag(req, ip, 'trap path ' + urlPath.slice(0, 60));
    ingest(req, ip, 'trap-path', urlPath, takePreflag(req, ip));
    return toHoneypot(req, res, ip, url);
  }

  // 3. containment: a flagged source never reaches the real app, API, auth or DB again.
  // Scanner-like UAs alone are NOT a flag (curl/python-requests/SDK users are often legit);
  // the honeypot scores them from behavior instead.
  if (isContained(req, ip)) {
    // the honeypot has no route for real /api/* paths, so record those attempts here
    const history = takePreflag(req, ip);
    if (history.length || url.pathname.startsWith('/api/')) {
      ingest(req, ip, 'contained', `${req.method} ${url.pathname}`, history);
    }
    return toHoneypot(req, res, ip, url);
  }
  res.once('finish', () => rememberRequest(req, ip, url.pathname, at));

  if (urlPath === '/robots.txt') {
    // A2: generic robots. Enumerating trap paths here was a honeypot tell; lures are
    // discovered via invisible page comments instead, so they read as a mistake not bait.
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    return res.end('User-agent: *\nDisallow: /api/\nDisallow: /static/\nAllow: /\n');
  }

  if (url.pathname.startsWith('/api/') && limited(ip, 'api', 60)) {
    return sendJson(res, 429, { ok: false, error: 'Too many requests.' }, { 'Retry-After': '60' });
  }

  if (url.pathname === '/api/login' && req.method === 'POST') {
    if (limited(ip, 'login', 10)) {
      flag(req, ip, 'login flood');
      return sendJson(res, 429, { ok: false, error: 'Too many attempts. Try again later.' }, { 'Retry-After': '60' });
    }
    let body;
    try {
      body = await readJsonBody(req);
    } catch {
      return sendJson(res, 400, { ok: false, error: 'Malformed request.' });
    }
    const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
    const password = typeof body.password === 'string' ? body.password : '';
    const user = getUserByEmail.get(email);
    const bait = email === BAIT_ADMIN;
    // Synthetic employee login is opt-in. Old database hashes never grant a session.
    const hash = bait ? BAIT_PASSWORD_HASH : (email === demoEmail ? demoPasswordHash : undefined);
    const success = !!(user && hash && password && Buffer.byteLength(password) <= 72 && await bcrypt.compare(password, hash));

    recordAttempt.run(
      email,
      '[redacted]', // record outcome and source, never submitter passwords
      success ? 1 : 0,
      ip,
      req.headers['user-agent'] || ''
    );

    if (bait) {
      // Never a real session: fake success + deception token; every later request goes to the honeypot.
      flag(req, ip, 'bait admin credential used');
      mintEdge(req, res, ip);
      ingest(req, ip, 'bait-login', `${email} ${success ? 'correct-password' : 'wrong-password'}`);
      return success
        ? sendJson(res, 200, { ok: true, email: BAIT_ADMIN, role: 'Administrator' })
        : sendJson(res, 401, { ok: false, error: 'Invalid email or password.' });
    }

    ingest(req, ip, success ? 'login-ok' : 'login-fail', email);
    if (!success) {
      strike(req, ip, 'repeated failed logins', 4);
      if (isFlagged(ip)) mintEdge(req, res, ip);
    }

    if (!success) {
      return sendJson(res, 401, { ok: false, error: 'Invalid email or password.' });
    }

    touchLastLogin.run(email);
    const token = randomBytes(24).toString('hex');
    sessions.set(token, { email: user.email, role: user.role, expiresAt: Date.now() + SESSION_TTL_MS });
    return sendJson(res, 200, { ok: true, email: user.email, role: user.role }, {
      'Set-Cookie': sessionCookie(req, 'orbital_session', token, SESSION_TTL_MS / 1000),
    });
  }

  if (url.pathname === '/api/logout' && req.method === 'POST') {
    const token = parseCookies(req.headers.cookie).orbital_session;
    if (token) sessions.delete(token);
    return sendJson(res, 200, { ok: true }, {
      'Set-Cookie': sessionCookie(req, 'orbital_session', '', 0),
    });
  }

  if (url.pathname === '/api/session' && req.method === 'GET') {
    const session = sessionFromRequest(req);
    if (!session) return sendJson(res, 401, { ok: false });
    return sendJson(res, 200, { ok: true, email: session.email, role: session.role });
  }

  if (url.pathname === '/api/contact' && req.method === 'POST') {
    let body;
    try {
      body = await readJsonBody(req);
    } catch {
      return sendJson(res, 400, { ok: false, error: 'Malformed request.' });
    }
    const name = String(body.name || '').trim();
    const workEmail = String(body.workEmail || '').trim();
    if (!name || !workEmail) {
      return sendJson(res, 400, { ok: false, error: 'Name and work email are required.' });
    }
    insertContact.run(
      name,
      workEmail,
      String(body.company || ''),
      String(body.clusterScale || ''),
      String(body.topic || ''),
      String(body.message || ''),
      ip,
      req.headers['user-agent'] || ''
    );
    ingest(req, ip, 'contact', workEmail);
    return sendJson(res, 200, { ok: true });
  }

  if (url.pathname === '/api/security-report' && req.method === 'POST') {
    let body;
    try {
      body = await readJsonBody(req);
    } catch {
      return sendJson(res, 400, { ok: false, error: 'Malformed request.' });
    }
    const name = String(body.name || '').trim();
    const email = String(body.email || '').trim();
    if (!name || !email) {
      return sendJson(res, 400, { ok: false, error: 'Name and contact email are required.' });
    }
    insertSecurityReport.run(
      name,
      email,
      String(body.component || ''),
      String(body.severity || ''),
      String(body.details || ''),
      ip,
      req.headers['user-agent'] || ''
    );
    ingest(req, ip, 'security-report', email);
    return sendJson(res, 200, { ok: true });
  }

  if (url.pathname.startsWith('/api/')) {
    strike(req, ip, 'probing unknown API paths');
    return sendJson(res, 404, { ok: false, error: 'Not found.' });
  }

  // Admin bundle carries the staff directory (emails/roles). The route is only client-gated,
  // so the chunk itself was downloadable unauthenticated — that is how the recon agent scraped
  // the whole employee list. Require a valid session to serve it; an anonymous fetch is 401 +
  // logged as recon. Flag (= containment) only on repeats: one anonymous /admin visit, e.g. a
  // bookmark after a server restart dropped the session, must not quarantine a real user.
  if (/^\/assets\/Admin-[\w-]+\.js$/i.test(urlPath) && !sessionFromRequest(req)) {
    strike(req, ip, 'unauthenticated admin bundle fetch');
    ingest(req, ip, 'trap-path', urlPath);
    return sendJson(res, 401, { ok: false, error: 'Authentication required.' });
  }

  if (existsSync(distDir)) {
    return serveStatic(req, res, urlPath);
  }

  res.writeHead(404);
  res.end('Not found');
}

function loadTlsOptions() {
  const cert = process.env.ORBITAL_TLS_CERT;
  const key = process.env.ORBITAL_TLS_KEY;
  if (!cert || !key || !existsSync(cert) || !existsSync(key)) {
    console.error(`[orbital-api] ORBITAL_TLS=${TLS_MODE} but cert/key missing (ORBITAL_TLS_CERT/ORBITAL_TLS_KEY). Falling back to HTTP.`);
    return null;
  }
  return { cert: readFileSync(cert), key: readFileSync(key) };
}

const HTTPS_PORT = process.env.ORBITAL_HTTPS_PORT ? Number(process.env.ORBITAL_HTTPS_PORT) : 4443;
const tls = TLS_ON ? loadTlsOptions() : null;

if (tls && TLS_MODE === 'only') {
  // HTTPS on the primary port; plain HTTP is not served (passive sniffing closed).
  createHttpsServer(tls, onRequest).listen(PORT, HOST, () => {
    console.log(`[orbital-api] listening on https://localhost:${PORT} (TLS only)`);
  });
} else if (tls && TLS_MODE === 'both') {
  createServer(onRequest).listen(PORT, HOST, () => {
    console.log(`[orbital-api] listening on http://localhost:${PORT}`);
  });
  createHttpsServer(tls, onRequest).listen(HTTPS_PORT, HOST, () => {
    console.log(`[orbital-api] listening on https://localhost:${HTTPS_PORT}`);
  });
} else {
  // off, or TLS requested but cert missing -> HTTP only
  createServer(onRequest).listen(PORT, HOST, () => {
    console.log(`[orbital-api] listening on http://localhost:${PORT}`);
  });
}
