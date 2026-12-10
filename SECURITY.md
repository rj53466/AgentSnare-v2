# Security

AgentSnare is a deception system: it deliberately shows attractive, fake content to hostile clients. This document explains how it keeps the real parts of the system (the control plane, the operator's credentials and the protected app) safe while it does that.

## Reporting a vulnerability

Please open a private GitHub security advisory on this repository. Do not open a public issue. Include reproduction steps. This is a hackathon prototype, so there is no bug bounty.

## Threat model

| Actor | Can reach | Goal | Main controls |
|---|---|---|---|
| Autonomous AI agent or scanner (the intended "attacker") | Orbital `:4001` only | Recon, credential theft, reaching the real app | Trap routing to honeypot, containment policy, tarpit, decoy-only data, rate and body limits |
| Attacker who realizes it is a honeypot | Orbital `:4001` | Poison the SIEM, pivot to the control plane, exhaust resources | CEF field escaping, loopback-bound control plane, ingest token, DB/log/maze size caps |
| LAN user (dashboard exposed with `AGENTSNARE_DASH_HOST=0.0.0.0`) | Dashboard `:8501` | Take over the SOC console | Password + TOTP MFA, per-IP lockout, loopback-only enrollment, single-use codes |
| Anyone who can read the public repository | Source and history | Find committed secrets | No secrets in the tree or history, per-run random secrets, no default credentials |

Assets, in order of importance: the operator's dashboard credentials; the ingest token (containment authority); the integrity of the SIEM log; the real Orbital users and sessions.

Out of scope: host OS compromise, a malicious local administrator, internet-scale DDoS.

## Controls

### Two-zone architecture
- **Public zone:** Orbital (`orbital-systems/server/index.mjs`) is the only service meant to be exposed (port 4001). It proxies trap paths, bait logins and contained IPs to the honeypot, adding `X-Forwarded-For`.
- **Control zone:** the honeypot (`:8000`) and dashboard (`:8501`) bind to `127.0.0.1` by default (`AGENTSNARE_HP_HOST`, `AGENTSNARE_DASH_HOST`). From an attacker VM, `curl HOST:8000` and `curl HOST:8501` must fail. That check is step 4 of [DEMO.md](DEMO.md).

### Honeypot and control-plane separation
- Control endpoints (policy, ingest) return **404** unless the request carries the correct `X-Ingest-Token`. That token is random per run and shared only between local processes.
- `X-Forwarded-For` is honored only when the direct peer is loopback. A remote client cannot spoof its source IP.
- The dashboard's own health probes carry the ingest token and are not logged as attacker events.
- Once flagged, a source never reaches the real Orbital API or its database again. Bait logins return a fake success and a deception token, never a real session.

### Authentication (dashboard)
- bcrypt password hash (with dummy-hash timing equalization for unknown usernames) plus **TOTP MFA** (`dashboard-react/auth_mfa.py`).
- The TOTP secret is encrypted at rest with a local key file (`dashboard-react/.mfa_key`). The file is created with restrictive permissions and is git-ignored.
- Each TOTP code works once. Failed logins trigger a per-IP lockout.
- Enrollment is allowed **only from loopback**, so a LAN visitor cannot enroll after the auth file is reset.

### Authorization
- Every `/api/*` dashboard route requires a valid authenticated MFA session token (Bearer token issued upon TOTP verification).
- IP-policy writes (block, whitelist, release) are authenticated, validated as IPs, and audit-logged.

### Session protection
- Dashboard MFA sessions are server-side and expire. Orbital sessions are random 192-bit tokens in `HttpOnly; SameSite=Lax` cookies.
- The Orbital edge-containment cookie must exist in a server-side map, so a forged cookie is ignored (tested).
- `AGENTSNARE_PROD=1` marks the honeypot session cookie `Secure`. TLS mode (`AGENTSNARE_TLS=only`) serves all three ports over HTTPS.
- The dashboard sends a restrictive Content-Security-Policy and path-traversal-safe static serving.

### Secret handling
- **No default credentials anywhere.** `run.ps1` generates `AGENTSNARE_SECRET` and the ingest token with a CSPRNG on each launch unless the operator set them. Dashboard access requires operator credentials + TOTP MFA.
- Runtime secrets and state (`admin_auth.json`, `.mfa_key`, `certs/*.pem`, `app.db*`, `*.log`) are git-ignored. [.env.example](.env.example) contains placeholders only.
- TLS keys are not shipped. Operators generate their own (see README §6).
- **History:** an early local commit contained a TLS private key, the MFA auth file, a runtime DB and a SIEM log. That history was rewritten before anything was published, and all of that material was rotated (new keypair, MFA re-enrollment). The published history does not contain it.
- All credentials, API keys and employee records on the Orbital site and in honeypot decoys (for example the `AKIA…` keys and `@orbital.systems` accounts) are **synthetic bait** and open nothing real.

### Input validation and resource limits
- Request rate limiting, request-body size cap, SQLite DB size cap, SIEM log size cap (`AGENTSNARE_MAX_SIEM_BYTES`), and a maze byte and depth cap.
- CEF extension values escape `\` and `=`, and line breaks are flattened, so attacker-controlled strings cannot forge SIEM fields.
- Orbital validates required form fields (400 on missing) and stores bait passwords only for bait accounts. Real-account attempts are stored as `[redacted]`.
- Dashboard static serving resolves the path and rejects traversal (`..%2f`, `%5c`, absolute paths).

### Audit logging
- IP-policy changes record action, target, actor and timestamp. Expired rules are purged.
- The first T3 for each session produces one CEF line plus one JSON line (and at most one impact update) in `siem_events.log`, with an optional webhook (`SIEM_WEBHOOK`).
- Orbital logs every login attempt (IP, user agent, success).

### Offensive features are off by default
Reverse prompt-injection payloads aimed at the attacking agent are **disabled** unless an operator turns on the `l4_injection` dashboard flag or sets `ALLOW_OFFENSIVE=1`.

### Dependency controls
- Python dependencies are pinned exactly in `requirements.txt`. Node dependencies are locked by `package-lock.json` (install with `npm ci`).
- `pip-audit -r requirements.txt` and `npm audit --omit=dev` reported no known vulnerabilities at release time (2026-09-29).

## Known residual risks
- Detection is heuristic, so both false positives and false negatives are possible (see README §12).
- SQLite and single-process deployment only. This is not production-hardened for direct internet exposure.
- Orbital edge flags are held in memory and lost when Orbital restarts. The IP policy persists.
