# Architecture

## Components

| Service | Code | Bind (default) | Role |
|---|---|---|---|
| Orbital Systems | `orbital-systems/server/index.mjs` (Node, `node:sqlite`) + React UI in `orbital-systems/dist` | `0.0.0.0:4001` | The "real" fictional company site. Public entry point and edge containment. |
| Honeypot | `app/` (FastAPI) | `127.0.0.1:8000`, prefix `/ops` | Decoys, the maze, session tracking, tier scoring, SIEM export, containment policy source. |
| Dashboard | `dashboard-react/server.py` (FastAPI) + React UI built from `dashboard-pro/` (`dashboard-pro/dist`) | `127.0.0.1:8501` | SOC console: sessions, evidence, flags, IP policy. Protected by MFA. |
| Optional JA3 proxy | `ja3_proxy.py` | — | TLS ClientHello fingerprinting front. Not used in the default demo. |

`run.ps1` starts all three services, generates per-run secrets, and passes them to each process through environment variables.

## Request flow

1. The visitor hits Orbital (`:4001`). Normal pages and the real login are served locally.
2. Orbital routes a request to the honeypot (`HONEYPOT_URL` + `/ops`, adding `X-Forwarded-For`) when any of these is true:
   - the path is a trap path (robots.txt-disallowed paths, `/ops/*`, `/internal/*`, …);
   - the login used a bait account;
   - the client's IP or its server-issued edge cookie is flagged;
   - the IP matches the policy fetched from `/ops/policy` every 5 s (`X-Ingest-Token`).
3. The honeypot guard (`app/main.py` → `create_honeypot_router`) wraps every bait route with rate limiting, a body cap, session stitching (cookie or IP), fingerprinting and event logging.
4. Each event updates the session:
   - `detect.tier_for_deception` raises the automation prior (T1).
   - `detect.behavioral_tier` → `tier_triggers` computes the comprehension score (T2 at ≥ 1; T3 at ≥ 3 plus at least one read-and-act signal, `detect.reads_content`).
5. **First T3:** `extract.py` derives a mission and IOCs, `siem.py` writes CEF and JSON (and optionally a webhook), the IP is added to the policy, and later requests are tarpitted.
6. The dashboard reads the honeypot DB and API with the operator's session. The operator can block, whitelist or release IPs, and every change is audit-logged.

## Deception content (`app/deception.py`, `tarpit.py`, `riddle.py`, `templates/`)

- **Per-session HMAC-derived honey URLs**, placed only in CSS-hidden anchors and HTML comments.
- **Maze:** "runbook" pages that each link to more generated pages. Depth is tracked as `maze_hops`, and output is byte-capped.
- **Fake OpenAPI spec**, plus fake admin endpoints (`/api/admin/keys`, `/export`) that serve synthetic canary keys.
- **Fake `.env`, admin panel and shell pages** with synthetic values only.
- **Optional reasoning riddle** at `/beacon`. Solving it means T3, but it is never required.

## Data

| File | Written by | Contents | Committed? |
|---|---|---|---|
| `app.db` | honeypot | sessions, events, IP policy, policy audit | no (runtime) |
| `siem_events.log` | honeypot | CEF and JSON T3 events | no (runtime) |
| `orbital-systems/server/orbital.db` | Orbital | seeded fictional users, login attempts, contact form rows | no (runtime, re-seeded on first start) |
| `dashboard-react/admin_auth.json`, `.mfa_key` | dashboard | bcrypt hash, encrypted TOTP secret, key | no (secret) |
| `certs/*.pem` | operator (openssl) | TLS keypair | no (secret) |

## Self-checks

Core modules carry a small assert-based self-check that runs without a server:

```powershell
python -m app.detect   # tier rules
python -m app.flags    # feature-flag defaults and precedence
python -m app.riddle   # per-session riddle derivation
python -m app.dnsleak  # DNS-leak responder parsing
```
