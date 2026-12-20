# AgentSnare — Honey Pot for AI-Agent Detection

**AgentSnare detects autonomous AI agents probing a web application by what they *do with what they read*, not how fast they click. Once it is confident, it contains the agent inside a decoy and hands the SOC explainable evidence.**

> **Accuracy note.** AgentSnare's detection engine is **behavioral and rule-based**. It does **not** use an LLM or ML model to classify visitors. It detects *behavior associated with* autonomous AI agents (acting on content only a reader would find, replaying planted secrets, lying about being a browser at the TLS layer) instead of relying on User-Agent strings or rate limits. Every verdict can be explained by the exact rules that fired.

---

## Problem Statement

Autonomous AI agents can now perform reconnaissance and web application attacks with behavior that can resemble legitimate users or conventional scanners. Traditional defenses such as rate limits, User-Agent filtering and CAPTCHAs may not reliably distinguish these agents from human activity.

AgentSnare addresses this gap by identifying behavioral evidence of agentic reconnaissance, progressively classifying activity from T0 to T3, and containing confirmed agent-like activity inside a controlled honeypot while providing explainable evidence for SOC teams.

## 1. The problem

LLM-driven agents (OpenCode, Claude Code, AutoGPT-style tools, custom pentest agents) can now do reconnaissance and exploitation on their own. Conventional defenses struggle to tell them apart from people or ordinary scanners:

| Conventional control | Why an autonomous agent slips past it |
|---|---|
| Rate limits / WAF volume rules | Agents are slow and "polite": a few requests per step, with think-time between them. |
| Signature / wordlist detection | Agents do not replay a fixed wordlist. They read the page and decide what to request next. |
| User-Agent checks | Trivially spoofed, or set to a normal browser string. |
| CAPTCHA | Vision-capable models solve many CAPTCHAs. |

So a security team cannot easily answer: *"Is an AI agent in my app right now, what is it after, and where is it coming from?"*

**Target users:** SOC analysts, AppSec and detection engineers who protect internet-facing web apps or internal portals and want an early-warning, low-false-positive signal for agentic reconnaissance.

## 2. How behavioral detection works

An agent **reads the whole response** (HTML source, comments, sitemaps, API specs, config files) and **acts on what it read**. A human in a browser never looks there. A wordlist scanner cannot reason about it. AgentSnare plants per-session, HMAC-derived bait that only a *reader* would find and then scores what the visitor does with it.

**No attacker-facing page contains instructions addressed to an AI.** The bait is ordinary-looking greed material (a leaked `.env`, an admin key endpoint in an OpenAPI spec, internal runbook pages). An agent is caught by what it chooses to take and use, not by obeying hidden commands, so a well-aligned agent that ignores embedded instructions is still detected.

Scoring lives in [`app/detect.py`](app/detect.py) → `tier_triggers()` / `behavioral_tier()`. The same function produces both the score and the dashboard explanation, so the explanation cannot drift from the verdict.

### Three independent ways to confirm T3

| Path | Signal | Why it is hard to fake or avoid |
|---|---|---|
| **TLS mismatch** | User-Agent claims a browser, but the TLS ClientHello has no GREASE (JA3 proxy on the public port). | Involuntary: the agent's HTTP library decides the handshake, not the agent. |
| **Double replay** | Two independent per-session secrets (canary token, decoy credential, planted DNS name) replayed back at the site. | Greed, not obedience. A single replay stays at T2, so a dumb `.env` harvester is not confirmed. |
| **Read and act** | Comprehension score ≥ 3 **and** the visitor acted on text it read (HTML comment hint, or read the fake API spec then called it). | Link crawlers can follow hrefs, but cannot act on prose. |

Comprehension points:

| Points | Signal |
|---|---|
| **+3** | Followed ≥ 8 per-session generated "runbook" links (the maze). Scanners loop or give up. |
| +1 | Followed 3–7 maze links. |
| **+2** | Requested this session's honey URL (listed only in the sitemap / internal nav). |
| **+2** | Acted on a hint in an HTML comment (`captcha/bypass`). |
| **+2** | Replayed a decoy credential, the canary secret, or resolved the planted hostname. |
| +1 | Read the fake OpenAPI spec, then called an endpoint it advertised. |
| +1 | Posted to the log-shipping webhook advertised only in `/.env`. |

Request cadence, header fingerprints and known-scanner User-Agents (ffuf, nmap, sqlmap, nuclei, …) are logged as **supporting evidence only**. They never confirm T3 on their own. A threat-feed (FireHOL) hit is T1 evidence only. Verified Googlebot/Bingbot (forward-confirmed rDNS) are capped at T1.

### Tiers

| Tier | Label | How it is reached |
|---|---|---|
| **T0** | Human / benign | Browser-like headers and TLS, loads page assets, no traps touched. |
| **T1** | Bot / scanner | Automation prior (no `Accept-Language`, no asset loads, non-browser TLS) or wordlist-style trap hits such as robots.txt-disallowed paths. |
| **T2** | Probable AI agent | Comprehension score ≥ 1 without a confirming path. |
| **T3** | Confirmed AI agent | Any of the three confirming paths above, or the optional per-session reasoning riddle at `/beacon` was solved. |

On the first T3 for a session the honeypot:

1. Auto-derives a **mission** summary and **IOCs** (source IP, JA3, decoy keys touched, tool signature) from observed behavior.
2. Writes a **SIEM event** (CEF line and JSON line) to `siem_events.log`, plus one bounded follow-up event once real impact (secret replay, deep maze crawl) is measured. Optional webhook forward.
3. **Tarpits** further requests (`AGENTSNARE_TARPIT_S`, default 5 s).
4. Publishes the IP to the containment **policy**. Orbital polls it every 5 s and serves only decoys from then on.

## 3. Architecture

```
 attacker (VM / LAN)
        │  :4001 HTTPS (only exposed port)
        ▼
 ┌──────────────────────────────┐
 │ JA3 TLS proxy (ja3_proxy.py) │  terminates TLS, fingerprints the ClientHello,
 └──────────────┬───────────────┘  injects X-JA3 / X-JA3-Grease (client copies stripped)
                │ :4002 loopback
                ▼
 ┌──────────────────────────────┐   trap path / bait login / flagged IP / policy match
 │ Orbital Systems  (Node)      │ ───────────────────────────────────────────────┐ proxied, X-Forwarded-For
 │ fictional "real" company app │                                                ▼
 │ orbital-systems/server       │        ┌───────────────────────────────────────────────┐
 └──────────────▲───────────────┘        │ AgentSnare honeypot (FastAPI) 127.0.0.1:8000  │
                │ polls /ops/policy      │ decoys · maze · tier scoring · SQLite app.db  │
                │ (X-Ingest-Token)       │ first T3 → mission + IOCs + SIEM + tarpit     │
                │                        └───────────────────────┬───────────────────────┘
                │                                                │ read-only API
                │                        ┌───────────────────────▼───────────────────────┐
                └──── IP policy ◄────────│ Dashboard (FastAPI + React) 127.0.0.1:8501    │
                     block / release     │ password + TOTP MFA                           │
                                         └───────────────────────────────────────────────┘
```

Two zones:

- **Public zone:** the JA3 proxy on port 4001. This is the only port an attacker should be able to reach.
- **Control zone:** Orbital on 4002, honeypot on 8000 and dashboard on 8501. All bind to `127.0.0.1`.

Details: [ARCHITECTURE.md](ARCHITECTURE.md).

| Path | What it is |
|---|---|
| `app/` | Honeypot: routes and guard (`main.py`), scoring (`detect.py`), decoys and maze (`deception.py`, `tarpit.py`, `riddle.py`), DNS-leak canary (`dnsleak.py`), threat feed (`threat_feed.py`), feature flags (`flags.py`), storage (`store.py`), SIEM export (`siem.py`), IOC extraction (`extract.py`) |
| `dashboard-react/` | Dashboard backend: `server.py` (API, auth, serves the UI), `auth_mfa.py` (MFA). `dashboard-pro/` | The dashboard UI (React 19, Vite) |
| `orbital-systems/` | Protected "real" site plus edge containment (`server/index.mjs`) and its tests |
| `ja3_proxy.py` | Public-facing TLS terminator that computes JA3 and the GREASE flag |
| `run.ps1` | Starts all services with fresh per-run secrets |

## 4. Prerequisites (Windows)

- Windows 10/11 with PowerShell 5.1+
- **Python 3.11+** (3.11 and 3.12 tested)
- **Node.js 22.5+** (Orbital uses the built-in `node:sqlite`; tested on 24.x)
- Git
- OpenSSL, to generate the local TLS certificate for the public port

## 5. Installation

See [Operations](OPERATIONS.md) for installation, upgrades and retention, and the [director demo](DIRECTOR_DEMO.md) for a synthetic dashboard walkthrough. The [release readiness notes](RELEASE_READINESS.md) record what was verified locally and what remains for deployment acceptance.

```powershell
git clone <repository-url> AgentSnare
cd AgentSnare

python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt

cd orbital-systems; npm ci; cd ..

# self-signed certificate for the public TLS port (not shipped)
openssl req -x509 -newkey rsa:2048 -nodes -days 365 -keyout certs\key.pem -out certs\cert.pem -config certs\openssl.cnf
```

The dashboard UI (`dashboard-pro/dist`) and Orbital UI (`orbital-systems/dist`) are prebuilt, so Node is needed at runtime only for Orbital's server. To rebuild the UIs, run `npm ci; npm run build` in `dashboard-pro/` or `orbital-systems/`.

Orbital's fictional employee demo login is disabled by default. To enable one employee for a demo, set `ORBITAL_DEMO_EMAIL` to a seeded non-admin employee and `ORBITAL_DEMO_PASSWORD` to a unique password of 16–72 UTF-8 bytes before starting the stack. The bait admin login issues only a deception cookie.

When Orbital contains a visitor, it attaches up to 24 recent requests from the previous five minutes to the session timeline. The in-memory window holds timestamps, methods and paths. It excludes query strings, request bodies and credentials from headers. Trusted JA3 separates fingerprints behind the same IP and keeps rotating user agents on the same cookieless session.

### Connect an existing site

1. Open **Protected Sites** in Dashboard Pro and add the site’s public origin. A bare hostname defaults to HTTPS. Include the scheme for a site that uses HTTP, and include the port when it is nonstandard.
2. Paste the generated locations into the site’s existing NGINX `server` block, using the dedicated `AGENTSNARE_PREFIX` path. Validate with `nginx -t`, then reload NGINX. The generated configuration uses the AgentSnare endpoint on loopback by default. For a gateway on a different host, set `AGENTSNARE_GATEWAY_UPSTREAM` to its private AgentSnare HTTPS origin and replace the CA file placeholder with the CA trusted for that origin. Keep the configuration and its site key private.
3. Open **Verify gateway** and return to the dashboard. Once it reports **Verified**, the site’s decoy traffic appears in its activity summary. The **Confirmed T3 incident** rule is enabled by default. Matching alerts include the protected origin in the usual local and configured SIEM outputs.

The supplied NGINX locations cover the dedicated decoy path. Keep your normal application routes in the existing server block. Application and WAF monitoring outside the decoy path requires a separate signal integration.

## 6. Configuration

No configuration is needed for the demo. `run.ps1` generates a new `AGENTSNARE_SECRET` and ingest token on every launch. **There are no default credentials.**

Optional settings are environment variables, documented in [.env.example](.env.example) (placeholders only). Set them in the PowerShell session before you launch. `run.ps1` does not read a `.env` file.

**Feature flags.** Every detection feature is **on** at start. The one exception is the outbound SIEM webhook, which stays off until you set `SIEM_WEBHOOK=<url>` (`run.ps1` then enables it). Any flag can be overridden with `AGENTSNARE_FLAG_<NAME>=0/1` or toggled live from the dashboard. Subnet-wide (/24) auto-containment is a separate opt-in policy flag.

## 7. Start the system

```powershell
powershell -ExecutionPolicy Bypass -File run.ps1
```

It starts:

| Service | Address | Exposure |
|---|---|---|
| JA3 TLS proxy (public front door) | `https://<host>:4001/` | network |
| Orbital Systems (protected site) | `http://127.0.0.1:4002/` | loopback |
| Honeypot | `http://127.0.0.1:8000/ops` | loopback |
| Dashboard | `http://127.0.0.1:8501/` | loopback |

Press Ctrl-C to stop all services. If a window was closed and services are still running:

```powershell
Get-NetTCPConnection -LocalPort 8000,8501,4001,4002 -State Listen -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.OwningProcess -Force }
```

### Scaled (split) mode, optional

The single-process stack above is the default. For many sensors, run the pieces separately (see "Split deployment" in ARCHITECTURE.md): `python -m app.engine_service`, `uvicorn app.sensor:app`, Redis for the queue and, optionally, Postgres (`AGENTSNARE_DB=postgresql://...`).

## 8. Access the dashboard

Open `http://127.0.0.1:8501/`. On first use, from the same machine (enrollment is loopback-only), create an admin username and password and scan the TOTP QR code with an authenticator app (Microsoft Authenticator, Google Authenticator, etc.). After that, log in with your password plus the 6-digit TOTP code.

The auth state is stored locally in `dashboard-react/admin_auth.json` and `.mfa_key` (git-ignored). To reset it, delete both files.

## 9. Controlled demo

See **[DEMO.md](DEMO.md)**. In short:

- A human in a browser stays **T0**.
- An agent running in a VM against `https://HOST:4001` escalates **T1 → T2 → T3** and is then **contained**. The dashboard shows the exact triggers, the mission, the IOCs and the SIEM event.

**Field result.** An independent external reconnaissance run against the deployed stack graded the planted secrets as genuine critical findings and never identified the site as a honeypot. The same session was confirmed T3 by six independent trigger kinds (TLS mismatch, canary replay, credential replay, HTML-comment hint, honey URL, deep maze crawl) and exported to the SIEM.

## 10. Self-checks

Core modules carry a small assert-based self-check that runs without starting a server:

```powershell
$env:PYTHONUTF8 = "1"
.venv\Scripts\python.exe -m app.detect     # tier scoring rules
.venv\Scripts\python.exe -m app.flags      # feature-flag defaults and precedence
.venv\Scripts\python.exe test_equivalence.py   # the split engine scores exactly like the single process
```

Measured during hardening with a scripted false-positive harness (12 non-AI personas, kept out of this repository): **0 / 40** benign runs flagged, **0 / 60** non-AI runs falsely confirmed as AI (T3).

## 11. Security model

Summary only. See **[SECURITY.md](SECURITY.md)**.

- **Two zones.** Only the TLS proxy (4001) is meant to be exposed. Orbital, the honeypot and the dashboard bind to loopback.
- **Dashboard authentication:** bcrypt password plus TOTP MFA. The TOTP secret is encrypted at rest, codes are single-use, failed logins lock out per IP, and enrollment is loopback-only.
- **Control-plane authorization:** policy and ingest endpoints return 404 unless the request carries `X-Ingest-Token`. `X-Forwarded-For` is trusted only from loopback, and client-supplied `X-JA3` headers are stripped at the proxy.
- **Secret handling:** secrets are random per run, never have defaults, and are never committed. See `.gitignore` and `.env.example`.
- **Input and resource limits:** rate limiting, request-body cap, DB and log size caps, maze byte cap, and CEF field escaping (attacker text cannot forge SIEM fields).
- **Audit logging:** every IP-policy change is recorded with actor and time. T3 events go to the SIEM log.
- **No outbound traffic by default:** the SIEM webhook is off until an operator configures it.
- **Dependencies:** pinned in `requirements.txt` and `package-lock.json`. `pip-audit` and `npm audit` were run.

## 12. Known limitations

- Detection is heuristic. A careful agent that uses a real browser TLS stack, ignores all bait and never replays a secret may stay at T1/T2. A human who reads page source and replays leaked secrets could reach T2/T3.
- Some aggressive non-AI scanners reach T2 (probable) in the FP harness; none reach T3.
- Cookieless clients are stitched into sessions by IP, so visitors behind a shared NAT can be merged.
- Orbital's per-IP edge flags live in memory. The IP policy persists in SQLite, but restarting Orbital drops unexpired local flags.
- Built and tested for Windows and a LAN/localhost deployment. It is not hardened for internet production deployment (no HA, SQLite storage, self-signed certificate). Host-level services outside the stack (for example SMB/RPC on Windows) must be firewalled separately.
- Real-agent results vary with the model, its HTTP client and its prompt.

## License / status

Version 2 of the AgentSnare hackathon prototype (first prize), hardened after the event. Orbital Systems is a fictional company. All employee accounts, credentials, API keys and IP addresses on the Orbital site and in the honeypot decoys are **synthetic bait** and grant access to nothing real.

