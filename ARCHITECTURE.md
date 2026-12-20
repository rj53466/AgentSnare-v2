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

## Split deployment (Phase 2): sensors, queue, engine

`run.ps1` and `app.main:app` still run everything in one process (the Windows demo). For scale the same code runs split:

```
client -> edge (ja3_proxy: TLS, JA3, PROXY v2) -> sensor xN (app/sensor.py) --events--> Redis Streams
                                                      ^ policy/flags (ETag, 3 s)             |
                                                      +---- engine (app/engine_service.py) <--+  -> Postgres/SQLite, SIEM
dashboard (8501, loopback) reads the same DB
```

| Piece | Code | Rule |
|---|---|---|
| Event schema v1 | `app/events.py` | One JSON event per request: the only thing a sensor sends. |
| Engine | `app/engine.py` | All scoring, incidents, replay detection and SIEM export. `Engine.observe(event)`. Identical inline (monolith) and queue-fed. |
| Backends | `app/backend.py` | `LocalBackend` = engine + SQLite in-process. `QueueBackend` = stateless sensor: no DB, publishes events, pulls policy. |
| Queue | `app/eventq.py` | Redis Streams, one stream per partition (`crc32(src_ip) % N`), one consumer per partition. |
| Store | `app/store.py`, `app/pgconn.py` | SQLite file or `postgresql://` DSN behind the same functions. `secret_owners` table shares replay detection across engine workers. |

Known limits (documented, not hidden):
- **Verdict lag.** A sensor learns "this IP is T3" from the policy pull (default every 3 s), so the tarpit and the "confirmed" maze text start a few seconds after the engine decides. In the monolith it is the same request.
- **Cross-partition replay race.** If a stolen secret is replayed before the engine has processed its owner's first event (different partition), that replay is not credited. Needs queue lag greater than the attacker's own latency to matter.
- **Not in the sensor:** the protected-site gateway and the DNS-leak responder (both need the DB). Run them with the monolith or beside the engine.
- At-least-once delivery: a crash between scoring and ack can repeat up to one batch.
