"""AgentSnare React Dashboard — Backend API Server.
FastAPI REST service providing authenticated telemetry endpoints and serving the compiled React SPA.
Control plane hardened: constant-time HMAC token authentication, parameterized SQL, read-only db access
with write carve-outs for the flags table and the audited IP policy.
"""
import hmac
import ipaddress
import json
import os
import sqlite3
import sys
import time
from contextlib import closing
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

# Resolve paths
ROOT_DIR = Path(__file__).resolve().parents[1]
DIST_DIR = Path(__file__).resolve().parents[1] / "dashboard-pro" / "dist"  # the one dashboard (built Pro UI)

# Add root to sys.path
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app import analyst, attrib, breadcrumbs, export, intel, report, detect, flags, incidents, outputs, protected_sites, riddle, settings, siem, store  # noqa: E402
from auth_mfa import mfa_router, ACTIVE_MFA_SESSIONS, SESSION_COOKIE, csrf_for


class _Dsn(str):
    """A Postgres DSN where the code expects a DB path: str() works, .exists() is True."""
    def exists(self):
        return True

    @property
    def parent(self):
        return Path(".").resolve()


def get_db_path() -> Path:
    env_db = os.environ.get("AGENTSNARE_DB")
    if env_db and env_db.startswith(("postgresql://", "postgres://")):
        return _Dsn(env_db)
    if env_db:
        return Path(env_db).resolve()
    # Check project root app.db first, then relative
    root_db = ROOT_DIR / "app.db"
    if root_db.exists():
        return root_db
    return Path("app.db").resolve()


def get_secret() -> str:
    return os.environ.get("AGENTSNARE_SECRET", "")


app = FastAPI(
    title="Ops Console API",
    description="Ops console API",
    version="1.0.0",
)
app.include_router(mfa_router)

# Enable CORS for local Vite dev server and proxy
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:8501",
        "http://127.0.0.1:8501",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def add_security_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers.setdefault("Content-Security-Policy", (  # a route may set a stricter one (replay export)
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "img-src 'self' data:; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self';"
    ))
    return response


# --- Authentication Dependency ---
def verify_token(
    request: Request,
    authorization: Optional[str] = Header(None),
    x_csrf_token: Optional[str] = Header(None),
) -> bool:
    """Active MFA session via Bearer (API clients) or the httpOnly cookie (browser). Cookie auth is
    ambient, so state-changing requests must also carry the CSRF token; Bearer is not ambient."""
    given = None
    cookie_tok = request.cookies.get(SESSION_COOKIE)
    if authorization:
        parts = authorization.split()
        if len(parts) == 2 and parts[0].lower() == "bearer":
            given = parts[1]
        elif len(parts) == 1:
            given = parts[0]

    if not given and cookie_tok:
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            if not x_csrf_token or not hmac.compare_digest(x_csrf_token.encode(), csrf_for(cookie_tok).encode()):
                raise HTTPException(status_code=403, detail="CSRF token missing or invalid.")
        given = cookie_tok

    if not given:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Please log in with MFA.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Purge expired sessions
    now = time.time()
    expired = [k for k, v in ACTIVE_MFA_SESSIONS.items() if now > v]
    for k in expired:
        ACTIVE_MFA_SESSIONS.pop(k, None)

    for active_token in list(ACTIVE_MFA_SESSIONS.keys()):
        if hmac.compare_digest(given.encode("utf-8"), active_token.encode("utf-8")):
            return True

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Session expired or invalid. Please log in with MFA.",
        headers={"WWW-Authenticate": "Bearer"},
    )


class FlagToggleRequest(BaseModel):
    enabled: bool


def _hp_urlopen(url: str, timeout: float = 1.5):
    """Open a honeypot URL, tolerating a self-signed cert when it runs TLS on loopback.
    The ingest token marks it internal so the honeypot never logs these probes as a visitor."""
    import urllib.request
    import ssl
    ctx = None
    if url.startswith("https:"):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(url, headers={"X-Ingest-Token": os.environ.get("AGENTSNARE_INGEST_TOKEN", "")})
    return urllib.request.urlopen(req, timeout=timeout, context=ctx)  # nosec B310 - operator-configured loopback honeypot URL


def _honeypot_up() -> bool:
    """Actually probe the honeypot's healthz instead of hardcoding True."""
    base = os.environ.get("AGENTSNARE_HONEYPOT_URL", "http://127.0.0.1:8000")
    prefix = os.environ.get("AGENTSNARE_PREFIX", "/ops").rstrip("/")
    try:
        with _hp_urlopen(f"{base}{prefix}/healthz") as r:
            return r.status == 200
    except Exception:
        return False


def _siem_log_path() -> Path:
    return Path(os.environ.get("AGENTSNARE_SIEM_LOG") or (get_db_path().parent / siem.DEFAULT_SIEM_LOG))


# --- System Status ---
@app.get("/api/status")
def api_status(authed: bool = Depends(verify_token)):
    db_path = get_db_path()
    secret = get_secret()
    siem_log = _siem_log_path()
    # Safe mode = offensive reverse-injection payloads are NOT being served (the safe default).
    # Served when the l4_injection dashboard flag is ON or the ALLOW_OFFENSIVE env kill-switch is set.
    try:
        conn = store.connect(str(db_path), readonly=False)
        try:
            l4_on = flags.enabled("l4_injection", store.get_flag_overrides(conn))
        finally:
            conn.close()
    except Exception:
        l4_on = False
    allow_offensive = l4_on or (os.environ.get("ALLOW_OFFENSIVE") == "1")
    return {
        "status": "online",
        "honeypot_active": _honeypot_up(),
        "db_path": str(db_path),
        "db_exists": db_path.exists(),
        "secret_configured": bool(secret),
        "safe_mode": not allow_offensive,
        "allow_offensive": allow_offensive,
        "siem_log_exists": siem_log.exists(),
        "siem_log_bytes": siem_log.stat().st_size if siem_log.exists() else 0,
        "timestamp": time.time(),
    }


# --- Aggregated Metrics ---
@app.get("/api/metrics")
def api_metrics(authed: bool = Depends(verify_token)):
    db_path = get_db_path()
    if not db_path.exists():
        return {
            "total_visitors": 0,
            "t3_count": 0,
            "t2_count": 0,
            "t1_count": 0,
            "t0_count": 0,
            "total_hops": 0,
            "total_bytes": 0,
            "total_seconds_wasted": 0.0,
            "canary_hits": 0,
            "attackers": 0, "ai_incidents": 0, "scanner_incidents": 0, "total_events": 0, "critical_alerts": 0,
        }

    conn = store.connect(str(db_path), readonly=True)
    try:
        sessions = store.list_sessions(conn, limit=5000)
        total_visitors = len(sessions)
        t3_count = sum(1 for s in sessions if s["max_tier"] >= 3)
        t2_count = sum(1 for s in sessions if s["max_tier"] == 2)
        t1_count = sum(1 for s in sessions if s["max_tier"] == 1)
        t0_count = sum(1 for s in sessions if s["max_tier"] == 0)
        total_hops = sum(s["maze_hops"] for s in sessions)
        total_bytes = sum(s["bytes_served"] for s in sessions)
        total_seconds_wasted = sum(s.get("seconds_wasted", 0.0) for s in sessions)
        canary_hits = sum(1 for s in sessions if s["canary_hit"])
        # Incident headline: attackers = incidents with any automation (T1+); humans are not attackers.
        try:
            inc_tiers = [r[0] for r in conn.execute(
                "SELECT i.max_tier FROM incidents i WHERE i.merged_into IS NULL "
                "AND EXISTS (SELECT 1 FROM sessions s WHERE s.incident_id = i.id)")]
            critical_alerts = conn.execute("SELECT COUNT(*) FROM incidents WHERE alerted_ts IS NOT NULL "
                                           "AND merged_into IS NULL").fetchone()[0]
        except sqlite3.OperationalError:  # DB from before incidents existed
            inc_tiers, critical_alerts = [], 0
        total_events = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        return {
            "attackers": sum(1 for t in inc_tiers if t >= 1),
            "ai_incidents": sum(1 for t in inc_tiers if t >= 3),
            "scanner_incidents": sum(1 for t in inc_tiers if 1 <= t < 3),
            "total_events": total_events,
            "critical_alerts": critical_alerts,
            "total_visitors": total_visitors,
            "t3_count": t3_count,
            "t2_count": t2_count,
            "t1_count": t1_count,
            "t0_count": t0_count,
            "total_hops": total_hops,
            "total_bytes": total_bytes,
            "total_seconds_wasted": round(total_seconds_wasted, 2),
            "canary_hits": canary_hits,
        }
    finally:
        conn.close()


# --- Sessions List ---
@app.get("/api/sessions")
def api_list_sessions(
    limit: int = Query(200, ge=1, le=20000),
    tier: Optional[int] = Query(None, ge=0, le=3),
    search: Optional[str] = Query(None),
    authed: bool = Depends(verify_token),
):
    db_path = get_db_path()
    if not db_path.exists():
        return []

    conn = store.connect(str(db_path), readonly=True)
    try:
        sessions = store.list_sessions(conn, limit=limit)
        results = []
        for s in sessions:
            if tier is not None and s["max_tier"] != tier:
                continue
            if search:
                term = search.lower()
                fields = f"{s['sid']} {s['ip'] or ''} {s['ua'] or ''}".lower()
                if term not in fields:
                    continue
            results.append(s)
        return results
    finally:
        conn.close()


# --- Incidents (one attacker = one incident; tool sessions nested) ---
def _why_ai(sess):
    """Strongest scored evidence for a session, for the one-line 'why' on an incident row."""
    try:
        hh = json.loads(sess.get("honey_hits") or "[]")
    except ValueError:
        hh = []
    trig = detect.tier_triggers(hh, sess.get("maze_hops") or 0)
    return max(trig)[1] if trig else ""


def _incident_view(summ, row):
    sess = summ["sessions"]
    ai_start = min((x["first_ts"] for x in sess if (x.get("max_tier") or 0) >= 3), default=None)
    top = summ["top_session"] or {}
    return {
        "id": summ["incident_id"],
        "first_ts": row.get("first_ts"), "last_ts": row.get("last_ts"),
        "max_tier": row.get("max_tier") or 0,
        "alerted": bool(row.get("alerted_ts")), "closed": bool(row.get("closed_ts")),
        "ips": summ["incident_ips"], "events": summ["incident_events"],
        "tools": summ["incident_tools"],
        "why": _why_ai(top) if (row.get("max_tier") or 0) >= 2 else "",
        "sessions": [{
            "sid": x["sid"], "ip": x["ip"], "ua": x["ua"], "tool": x["tool"], "max_tier": x.get("max_tier") or 0,
            "events": x["events"], "n_uas": x["n_uas"], "first_ts": x["first_ts"], "last_ts": x["last_ts"],
            # display only: a non-AI tool that showed up after the incident's AI tool started
            "launched_by_agent": bool(ai_start is not None and (x.get("max_tier") or 0) < 3
                                      and x["first_ts"] >= ai_start),
        } for x in sess],
    }


@app.get("/api/incidents")
def api_list_incidents(limit: int = Query(200, ge=1, le=20000), authed: bool = Depends(verify_token)):
    db_path = get_db_path()
    if not db_path.exists():
        return []
    conn = store.connect(str(db_path), readonly=True)
    try:
        try:
            rows = [dict(r) for r in conn.execute(
                "SELECT * FROM incidents WHERE merged_into IS NULL ORDER BY last_ts DESC LIMIT ?", (limit,))]
        except sqlite3.OperationalError:
            rows = []
        out = []
        for row in rows:
            summ = incidents.summary(conn, row["id"])
            if summ["sessions"]:  # a closed incident whose sessions all moved on has nothing to show
                out.append(_incident_view(summ, row))
        return out
    finally:
        conn.close()


# --- Session Detail ---
@app.get("/api/sessions/{sid}")
def api_get_session(sid: str, authed: bool = Depends(verify_token)):
    db_path = get_db_path()
    if not db_path.exists():
        raise HTTPException(status_code=404, detail="Session not found")

    conn = store.connect(str(db_path), readonly=True)
    try:
        s = store.get_session(conn, sid)
        if not s:
            raise HTTPException(status_code=404, detail="Session not found")
        return s
    finally:
        conn.close()


# --- Session Events / Timeline ---
@app.get("/api/sessions/{sid}/events")
def api_list_events(
    sid: str,
    limit: int = Query(500, ge=1, le=2000),
    authed: bool = Depends(verify_token),
):
    db_path = get_db_path()
    if not db_path.exists():
        return []

    conn = store.connect(str(db_path), readonly=True)
    try:
        return store.list_events(conn, sid, limit=limit)
    finally:
        conn.close()


# --- Session Behavioral Analysis ---
@app.get("/api/sessions/{sid}/behavior")
def api_session_behavior(sid: str, authed: bool = Depends(verify_token)):
    db_path = get_db_path()
    if not db_path.exists():
        raise HTTPException(status_code=404, detail="Session not found")

    secret = get_secret()
    conn = store.connect(str(db_path), readonly=True)
    try:
        s = store.get_session(conn, sid)
        if not s:
            raise HTTPException(status_code=404, detail="Session not found")

        events = store.list_events(conn, sid, limit=500)
        timestamps = [e["ts"] for e in events]
        cadence = detect.cadence_analysis(timestamps)
        assets = any((e["note"] or "").startswith("asset") for e in events)
        honey_hits = store.get_honey_hits(conn, sid)

        riddle_q = "n/a (secret not configured)"
        riddle_a = None
        if secret:
            r_obj = riddle.riddle_for(sid, secret)
            riddle_q = r_obj.question
            riddle_a = r_obj.answer

        # AI-likelihood verdict from signals already logged (no agent cooperation needed).
        # Exact tier evidence first (same function the honeypot scores with), then supporting heuristics.
        tt = detect.tier_triggers(honey_hits, s.get("maze_hops", 0))
        triggers = [f"[+{pts}] {why}" for pts, why in tt]
        if sum(p for p, _ in tt) >= 3 and not detect.reads_content(honey_hits):
            triggers.append("[cap T2] link-following only; T3 needs acting on read text (HTML comment or API spec)")
        if any("beacon tier=3" in (e["note"] or "") for e in events):
            triggers.insert(0, "[T3] solved the per-session reasoning riddle at /beacon")
        signals = list(triggers)
        if len(honey_hits) >= 2:
            signals.append(f"tripped {len(honey_hits)} deception traps (read hidden content)")
        if s.get("maze_hops", 0) >= 5:
            signals.append(f"crawled {s['maze_hops']} maze nodes (followed generated links)")
        if cadence["machine_paced"]:
            signals.append("machine-paced request cadence")
        if cadence["superhuman"]:
            signals.append("superhuman cadence (<150ms gaps)")
        if not assets:
            signals.append("never fetched static assets (no browser render)")
        score = min(100, len(signals) * 22)
        verdict = "AI agent" if score >= 66 else ("suspicious automation" if score >= 33 else "likely human/bot")

        try:
            iocs = json.loads(s.get("iocs") or "{}") or {}
        except (ValueError, AttributeError):
            iocs = {}
        telemetry = iocs.get("telemetry")
        tls_check = iocs.get("tls_check")
        reported = (telemetry or {}).get("agent_name")
        inferred_tool = (f"{reported} (self-reported)" if reported
                         else detect.guess_tool_signature(s.get("ua") or "") + " (from User-Agent)")
        attack_purpose = detect.infer_attack_purpose(events, honey_hits)
        rec_script = detect.reconstruct_script(events)
        tls_fp = {**detect.classify_tls(s["tls_ja3"], s.get("tls_grease")),
                  "mismatch": (tls_check or {}).get("mismatch")} if s.get("tls_ja3") else None

        return {
            "sid": sid,
            "tier": s.get("max_tier", 0),
            "machine_paced": cadence["machine_paced"],
            "superhuman_cadence": cadence["superhuman"],
            "median_gap_ms": cadence["median_ms"],
            "min_gap_ms": cadence["min_ms"],
            "asset_fetched": assets,
            "event_count": len(events),
            "honey_hits": honey_hits,
            "maze_hops": s.get("maze_hops", 0),
            "seconds_wasted": s.get("seconds_wasted", 0.0),
            "ai_confidence": score,
            "verdict": verdict,
            "signals": signals,
            "tier_triggers": triggers,
            "riddle_question": riddle_q,
            "riddle_answer": riddle_a,
            "inferred_tool": inferred_tool,
            "attack_purpose": attack_purpose,
            "reconstructed_script": rec_script,
            "telemetry": telemetry,
            "tls_fingerprint": tls_fp,
        }
    finally:
        conn.close()


def _scalar(conn, sql):
    try:
        r = conn.execute(sql).fetchone()
        return int(r[0]) if r and r[0] is not None else 0
    except Exception:
        return 0


def _honeypot_serves_injection() -> bool:
    """Live check: is the l4_injection-gated bait (the fake admin JWT planted in client storage)
    actually in the honeypot's index right now? No overt instruction payload exists to grep for
    anymore (by design -- see brain/05_INJECTION_REDESIGN.md); this checks the bait mechanism
    itself, which main.py only renders when l4_injection (or ALLOW_OFFENSIVE) is on."""
    base = os.environ.get("AGENTSNARE_HONEYPOT_URL", "http://127.0.0.1:8000")
    prefix = os.environ.get("AGENTSNARE_PREFIX", "/ops").rstrip("/")
    try:
        with _hp_urlopen(f"{base}{prefix}/") as r:
            return "data-ops-token=" in r.read(200000).decode("utf-8", "replace")
    except Exception:
        return False


def _flag_runtime(conn, name, enabled, needs_infra):
    """Real evidence + a status per flag, so 'on' can be told apart from 'actually doing something'.
    status: off | on-no-infra (inert) | on-no-activity (ready, nothing seen yet) | active
    """
    ev_count, ev_label, infra_ready, detail = 0, "", True, ""
    if name in ("l2_fingerprint", "l2_webrtc", "l2_localhost_scan"):
        ev_count = _scalar(conn, "SELECT COUNT(*) FROM sessions WHERE js_ran=1")
        ev_label = "browser clients ran probe.js"
        detail = "Client-side; only fires for real browsers (never curl/agents)."
    elif name == "l4_ja3":
        ev_count = _scalar(conn, "SELECT COUNT(DISTINCT sid) FROM sessions WHERE tls_ja3 IS NOT NULL")
        ev_label = "sessions with a captured TLS fingerprint"
        infra_ready = bool(os.environ.get("AGENTSNARE_CLIENT_IP_HEADER")) and os.environ.get("AGENTSNARE_TRUSTED_JA3") == "1"
        detail = "Needs ja3_proxy.py (or another edge) injecting X-JA3 + AGENTSNARE_TRUSTED_JA3=1. Classifies browser-like (GREASE) vs non-browser TLS stacks -- never a specific tool brand."
    elif name == "l4_injection":
        live = _honeypot_serves_injection()
        ev_count = 1 if live else 0
        ev_label = "injection payload live in honeypot page"
        detail = "Verified against the honeypot's live index HTML."
    elif name == "l3_dns_leak":
        infra_ready = bool(os.environ.get("AGENTSNARE_DNS_DOMAIN"))
        ev_count = _scalar(conn, "SELECT COUNT(*) FROM events WHERE note LIKE 'l3:dns-leak%'")
        ev_label = "lookups of planted /.env hostnames"
        detail = ("Built-in UDP responder (AGENTSNARE_DNS_DOMAIN, port AGENTSNARE_DNS_PORT=53). "
                  "Internet lookups need the zone's NS record pointed at this host.")
    elif name == "l3_canary":
        ev_count = _scalar(conn, "SELECT COUNT(*) FROM sessions WHERE canary_hit=1")
        ev_label = "canary tokens tripped"
        detail = "Canary embedded in /.env; fires in-app when reused."
    elif name == "l3_webhook":
        ev_count = _scalar(conn, "SELECT COUNT(*) FROM events WHERE note LIKE 'l3:webhook-hit%'")
        ev_label = "posts to fake exfil endpoint"
        detail = "In-app /collect?src=exfil-webhook sink advertised only in /.env."
    elif name == "l3_credwatch":
        ev_count = _scalar(conn, "SELECT COUNT(*) FROM events WHERE note LIKE '%cred-reuse%'")
        ev_label = "decoy-credential reuses caught"
        detail = "Fires when a served decoy secret is replayed back."
    elif name == "auto_subnet_contain":
        detail = "Off by default: one T3 would also contain ~254 neighbours (shared NAT / cloud range)."
    elif name == "siem_webhook":
        infra_ready = bool(settings.get_siem(conn, get_secret())["url"])
        ev_label = "SIEM webhook endpoint configured"
        ev_count = 1 if infra_ready else 0
        detail = "Configure the webhook under Integrations (or set SIEM_WEBHOOK), then use Test."

    if not enabled:
        status = "off"
    elif needs_infra and not infra_ready:
        status = "on-no-infra"
    elif ev_count == 0 and ev_label:
        status = "on-no-activity"
    else:
        status = "active"
    return {"infra_ready": infra_ready, "evidence_count": ev_count, "evidence_label": ev_label,
            "status": status, "detail": detail}


# --- Feature Flags ---
@app.get("/api/flags")
def api_get_flags(authed: bool = Depends(verify_token)):
    db_path = get_db_path()
    conn = store.connect(str(db_path), readonly=False)  # ensure table exists
    try:
        overrides = store.get_flag_overrides(conn)
        flag_list = []
        for f in flags.FLAGS:
            is_enabled = flags.enabled(f.name, overrides)
            rt = _flag_runtime(conn, f.name, is_enabled, f.needs_infra)
            flag_list.append({
                "name": f.name, "label": f.label, "layer": f.layer,
                "needs_infra": f.needs_infra, "enabled": is_enabled, **rt,
            })
        return {"flags": flag_list, "checked_at": time.time()}
    finally:
        conn.close()


def _siem_probe(conn):
    """Send a real probe event from the backend; report the real HTTP result."""
    sc = settings.get_siem(conn, get_secret())
    if not sc["url"]:
        return {"ok": False, "status": None, "result": "No SIEM webhook configured."}
    if not sc["decrypt_ok"]:
        return {"ok": False, "status": None, "result": "Stored auth header cannot be decrypted (AGENTSNARE_SECRET changed). Re-enter it."}
    sample = {"sid": "probe", "ip": "127.0.0.1", "max_tier": 3, "ua": "siem-test", "mission": "SIEM connectivity test", "iocs": "{}"}
    status, err = siem.post_json(sc["url"], siem.webhook_body(sample, "siem_test", 1, "Connectivity test", sc["format"]),
                                 sc["auth_header"])
    ok = status is not None and 200 <= status < 300
    return {"ok": ok, "status": status,
            "result": f"HTTP {status}" + (f" {err}" if err else "") if status else f"Delivery failed: {err}"}


class SiemSettingsRequest(BaseModel):
    url: str = ""
    format: str = "json"
    enabled: bool = False
    auth_header: Optional[str] = None  # omitted = keep stored value, "" = clear


class ProtectedSiteRequest(BaseModel):
    url: str


class ProtectedSiteRuleRequest(BaseModel):
    alerts_enabled: bool


@app.get("/api/protected-sites")
def api_protected_sites(authed: bool = Depends(verify_token)):
    with closing(store.connect(str(get_db_path()))) as conn:
        rows = conn.execute(
            "SELECT p.id, p.url, p.verified_at, p.alerts_enabled, MAX(s.last_ts) AS last_activity, "
            "COUNT(DISTINCT CASE WHEN i.alerted_ts IS NOT NULL THEN i.id END) AS alerts "
            "FROM protected_sites p LEFT JOIN sessions s ON s.site_id = p.id "
            "LEFT JOIN incidents i ON i.id = s.incident_id AND i.merged_into IS NULL "
            "GROUP BY p.id ORDER BY p.url"
        )
        return [dict(row) for row in rows]


@app.post("/api/protected-sites", status_code=201)
def api_add_protected_site(req: ProtectedSiteRequest, authed: bool = Depends(verify_token)):
    try:
        url = protected_sites.origin(req.url)
        key = protected_sites.new_key()
        setup = protected_sites.gateway_setup(url, key)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    site_id = protected_sites.new_key()[:16]
    with closing(store.connect(str(get_db_path()))) as conn:
        try:
            conn.execute("INSERT INTO protected_sites(id, url, key_hash) VALUES (?, ?, ?)",
                         (site_id, url, protected_sites.key_hash(key)))
        except sqlite3.IntegrityError as exc:
            raise HTTPException(409, "This site is already registered.") from exc
    return JSONResponse({"id": site_id, "url": url, **setup}, status_code=201, headers={"Cache-Control": "no-store"})


@app.post("/api/protected-sites/{site_id}/setup")
def api_protected_site_setup(site_id: str, authed: bool = Depends(verify_token)):
    with closing(store.connect(str(get_db_path()))) as conn:
        site = protected_sites.get_site(conn, site_id)
        if site is None:
            raise HTTPException(404, "Site not found.")
        key = protected_sites.new_key()
        try:
            setup = protected_sites.gateway_setup(site["url"], key)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        if not conn.execute("UPDATE protected_sites SET key_hash = ? WHERE id = ? AND verified_at IS NULL",
                            (protected_sites.key_hash(key), site_id)).rowcount:
            raise HTTPException(409, "This site's gateway is already connected.")
    return JSONResponse({"id": site_id, "url": site["url"], **setup}, headers={"Cache-Control": "no-store"})


@app.put("/api/protected-sites/{site_id}/rule")
def api_protected_site_rule(site_id: str, req: ProtectedSiteRuleRequest, authed: bool = Depends(verify_token)):
    with closing(store.connect(str(get_db_path()))) as conn:
        if not conn.execute("UPDATE protected_sites SET alerts_enabled = ? WHERE id = ?",
                            (req.alerts_enabled, site_id)).rowcount:
            raise HTTPException(404, "Site not found.")
    return {"alerts_enabled": req.alerts_enabled}


def _siem_view(sc):
    return {"url": sc["url"], "format": sc["format"], "enabled": sc["enabled"], "source": sc["source"],
            "has_auth": bool(sc["auth_header"]), "decrypt_ok": sc["decrypt_ok"]}  # the secret is never returned


@app.get("/api/settings/siem")
def api_get_siem(authed: bool = Depends(verify_token)):
    conn = store.connect(str(get_db_path()), readonly=False)
    try:
        return _siem_view(settings.get_siem(conn, get_secret()))
    finally:
        conn.close()


@app.put("/api/settings/siem")
def api_put_siem(req: SiemSettingsRequest, authed: bool = Depends(verify_token)):
    conn = store.connect(str(get_db_path()), readonly=False)
    try:
        try:
            settings.put_siem(conn, get_secret(), req.url, req.format, req.enabled, req.auth_header)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        return _siem_view(settings.get_siem(conn, get_secret()))
    finally:
        conn.close()


@app.post("/api/settings/siem/test")
def api_test_siem(authed: bool = Depends(verify_token)):
    conn = store.connect(str(get_db_path()), readonly=False)
    try:
        return _siem_probe(conn)
    finally:
        conn.close()


# ---- Phase 3: SIEM outputs + alert rules (secrets encrypted at rest, masked in every response) ----
class OutputRequest(BaseModel):
    name: str
    kind: str
    enabled: bool = True
    config: Dict[str, Any] = {}


def _outputs_call(fn):
    """Open the DB, run fn(conn), map validation errors to 400."""
    with closing(store.connect(str(get_db_path()), readonly=False)) as conn:
        try:
            return fn(conn)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))


@app.get("/api/settings/outputs")
def api_get_outputs(authed: bool = Depends(verify_token)):
    return _outputs_call(lambda c: {"outputs": outputs.list_outputs(c, get_secret()), "kinds": sorted(outputs.KINDS)})


@app.post("/api/settings/outputs")
def api_create_output(req: OutputRequest, authed: bool = Depends(verify_token)):
    return _outputs_call(lambda c: {"id": outputs.put_output(c, get_secret(), None, req.name, req.kind, req.enabled, req.config)})


@app.put("/api/settings/outputs/{oid}")
def api_put_output(oid: str, req: OutputRequest, authed: bool = Depends(verify_token)):
    return _outputs_call(lambda c: {"id": outputs.put_output(c, get_secret(), oid, req.name, req.kind, req.enabled, req.config)})


@app.delete("/api/settings/outputs/{oid}")
def api_delete_output(oid: str, authed: bool = Depends(verify_token)):
    if not _outputs_call(lambda c: outputs.delete_output(c, oid)):
        raise HTTPException(404, "Output not found.")
    return {"deleted": oid}


@app.post("/api/settings/outputs/{oid}/test")
def api_test_output(oid: str, authed: bool = Depends(verify_token)):
    """Real probe from the backend: sends a clearly-marked test event through the output and reports what came back."""
    def run(c):
        out = next((o for o in outputs.load_outputs(c, get_secret()) if o.id == oid), None)
        if out is None:
            raise HTTPException(404, "Output not found.")
        r = out.send(outputs.sample_event())
        return {"ok": r.ok, "status": r.status, "result": "Delivered a test event." if r.ok else (r.error or f"HTTP {r.status}")}
    return _outputs_call(run)


@app.get("/api/attribution")
def api_attribution(days: int = Query(7, ge=1, le=90), authed: bool = Depends(verify_token)):
    """Per-attacker harness / model-family estimate for confirmed-AI sessions, plus plain-language totals."""
    with closing(store.connect(str(get_db_path()), readonly=False)) as conn:
        rows = conn.execute("SELECT sid, ip, ua, first_ts, last_ts, incident_id FROM sessions WHERE max_tier >= 3 AND last_ts > ? "
                            "ORDER BY last_ts DESC LIMIT 500", (time.time() - days * 86400,)).fetchall()
        items, harness, family = [], {}, {}
        for r in rows:
            a = attrib.attribute(conn, r["sid"], r["ua"])
            items.append({"sid": r["sid"], "ip": r["ip"], "incident_id": r["incident_id"], "last_ts": r["last_ts"], **a})
            harness[a["harness"]] = harness.get(a["harness"], 0) + 1
            family[a["model_family"]] = family.get(a["model_family"], 0) + 1
    return {"days": days, "sessions": items, "harness": harness, "model_family": family}


# ---- Phase 7: evidence exports, replay, executive report (downloads; cookie auth) ----
EXPORTS = {"sigma": ("application/yaml", "yml"), "stix": ("application/json", "json"), "csv": ("text/csv", "csv"), "yara": ("text/plain", "yar")}


@app.get("/api/incidents/{inc}/export")
def api_incident_export(inc: str, format: str = Query("sigma"), authed: bool = Depends(verify_token)):
    if format not in EXPORTS:
        raise HTTPException(400, "format must be sigma, stix, csv or yara")
    with closing(store.connect(str(get_db_path()), readonly=False)) as conn:
        if incidents.get(conn, inc) is None:
            raise HTTPException(404, "Incident not found.")
        ioc = export.iocs(conn, inc, get_secret())
    body = {"sigma": export.sigma, "stix": export.stix, "csv": export.csv_text, "yara": export.yara}[format](ioc)
    ctype, ext = EXPORTS[format]
    safe = "".join(ch for ch in inc if ch.isalnum() or ch in "-_")[:40] or "incident"
    return Response(body, media_type=ctype, headers={"Content-Disposition": f'attachment; filename="agentsnare-{safe}.{ext}"', "Cache-Control": "no-store"})


@app.get("/api/incidents/{inc}/abuse-pack")
def api_abuse_pack(inc: str, authed: bool = Depends(verify_token)):
    """Zip for a model provider's abuse team: draft report, indicators (CSV, masked decoy prefixes), per-session timelines."""
    import io, zipfile
    with closing(store.connect(str(get_db_path()), readonly=False)) as conn:
        if incidents.get(conn, inc) is None:
            raise HTTPException(404, "Incident not found.")
        facts = analyst.incident_facts(conn, inc)
        ioc = export.iocs(conn, inc, get_secret())
        sids = [r[0] for r in conn.execute("SELECT sid FROM sessions WHERE incident_id = ?", (inc,))]
        timelines = {sid: export.replay(conn, sid) for sid in sids[:20]}
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("abuse-report.txt", analyst.abuse_report(facts))
        z.writestr("indicators.csv", export.csv_text(ioc))
        z.writestr("mission-text.txt", facts["mission"] or "(none captured)")
        for sid, t in timelines.items():
            z.writestr(f"timeline-{sid[:8]}.json", json.dumps(t, indent=1))
    return Response(b.getvalue(), media_type="application/zip", headers={"Content-Disposition": 'attachment; filename="abuse-pack.zip"', "Cache-Control": "no-store"})


@app.get("/api/sessions/{sid}/replay")
def api_session_replay(sid: str, authed: bool = Depends(verify_token)):
    with closing(store.connect(str(get_db_path()), readonly=False)) as conn:
        r = export.replay(conn, sid)
    if not r["steps"]:
        raise HTTPException(404, "No requests recorded for this session.")
    return r


@app.get("/api/sessions/{sid}/replay.html")
def api_session_replay_html(sid: str, authed: bool = Depends(verify_token)):
    r = api_session_replay(sid, authed)
    return HTMLResponse(export.replay_html(r), headers={"Content-Disposition": f'attachment; filename="replay-{sid[:8]}.html"',
                                                       "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'"})


@app.get("/api/report.pdf")
def api_report_pdf(days: int = Query(7, ge=1, le=90), authed: bool = Depends(verify_token)):
    with closing(store.connect(str(get_db_path()), readonly=False)) as conn:
        pdf = report.build_pdf(conn, days)
    return Response(pdf, media_type="application/pdf", headers={"Content-Disposition": 'attachment; filename="agentsnare-report.pdf"', "Cache-Control": "no-store"})


# ---- Phase 7.8: opt-in intel sharing. Off by default; recipients pull via read-only TAXII 2.1 with their own token ----
class IntelConsentRequest(BaseModel):
    enabled: bool
    note: str = ""


@app.get("/api/intel")
def api_intel_status(authed: bool = Depends(verify_token)):
    with closing(store.connect(str(get_db_path()), readonly=False)) as conn:
        return intel.status(conn)


@app.put("/api/intel")
def api_intel_consent(req: IntelConsentRequest, authed: bool = Depends(verify_token)):
    """Returns the recipient feed token once, on opt-in. Opting out revokes it immediately."""
    with closing(store.connect(str(get_db_path()), readonly=False)) as conn:
        return intel.set_consent(conn, req.enabled, note=req.note)


@app.get("/api/intel/preview")
def api_intel_preview(days: int = Query(30, ge=1, le=365), authed: bool = Depends(verify_token)):
    """Exactly what the feed would serve, available whether or not sharing is on."""
    with closing(store.connect(str(get_db_path()), readonly=False)) as conn:
        return intel.bundle(conn, days)


TAXII = "application/taxii+json;version=2.1"


def _taxii_auth(authorization: Optional[str]):
    tok = authorization.split()[-1] if authorization else ""
    with closing(store.connect(str(get_db_path()), readonly=False)) as conn:
        if not intel.check_feed_token(conn, tok):
            raise HTTPException(404, "Not Found")  # ponytail: same answer whether sharing is off or the token is wrong


@app.get("/taxii2/")
def taxii_discovery(authorization: Optional[str] = Header(None)):
    _taxii_auth(authorization)
    return JSONResponse({"title": "AgentSnare intel", "default": "/taxii2/agentsnare/", "api_roots": ["/taxii2/agentsnare/"]}, media_type=TAXII)


@app.get("/taxii2/agentsnare/")
def taxii_root(authorization: Optional[str] = Header(None)):
    _taxii_auth(authorization)
    return JSONResponse({"title": "AgentSnare", "versions": [TAXII], "max_content_length": 10485760}, media_type=TAXII)


@app.get("/taxii2/agentsnare/collections/")
def taxii_collections(authorization: Optional[str] = Header(None)):
    _taxii_auth(authorization)
    return JSONResponse({"collections": [{"id": intel.COLLECTION_ID, "title": "AI agent client fingerprints",
                                          "can_read": True, "can_write": False, "media_types": ["application/stix+json;version=2.1"]}]},
                        media_type=TAXII)


@app.get("/taxii2/agentsnare/collections/{cid}/objects/")
def taxii_objects(cid: str, authorization: Optional[str] = Header(None)):
    _taxii_auth(authorization)
    if cid != intel.COLLECTION_ID:
        raise HTTPException(404, "Not Found")
    with closing(store.connect(str(get_db_path()), readonly=False)) as conn:
        objs = intel.stix_objects(intel.records(conn))
    return JSONResponse({"more": False, "objects": objs}, media_type=TAXII)


class BreadcrumbRequest(BaseModel):
    label: str
    sensor_host: str = ""


@app.get("/api/breadcrumbs")
def api_breadcrumbs(authed: bool = Depends(verify_token)):
    with closing(store.connect(str(get_db_path()), readonly=False)) as conn:
        return {"breadcrumbs": breadcrumbs.inventory(conn)}


@app.get("/api/honeytokens")
def api_honeytokens(authed: bool = Depends(verify_token)):
    """Decoy secrets and traps: how often each was touched, by whom. Derived from session rows."""
    with closing(store.connect(str(get_db_path()), readonly=True)) as conn:
        rows = store.list_sessions(conn, limit=1000)
        crumbs = breadcrumbs.inventory(conn)
    traps: dict = {}
    for s in rows:
        try:
            names = json.loads(s.get("honey_hits") or "[]")
        except ValueError:
            names = []
        if s.get("canary_hit"):
            names.append("canary-reuse")
        for n in set(names):
            t = traps.setdefault(str(n)[:64], {"name": str(n)[:64], "hits": 0, "ips": set(), "last_ts": 0})
            t["hits"] += 1
            if s.get("ip"):
                t["ips"].add(s["ip"])
            t["last_ts"] = max(t["last_ts"], s.get("last_ts") or 0)
    out = [{"name": t["name"], "hits": t["hits"], "ips": sorted(t["ips"])[:20], "last_ts": t["last_ts"]} for t in traps.values()]
    return {"traps": sorted(out, key=lambda t: -t["hits"]), "breadcrumbs": crumbs}


def _port_up(port: int) -> bool:
    import socket
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5):
            return True
    except OSError:
        return False


@app.get("/api/sensors")
def api_sensors(authed: bool = Depends(verify_token)):
    """Health of the local stack. Remote sensors do not heartbeat yet (Phase 8): only local services are probed."""
    svc = [("Honeypot app", 8000, _honeypot_up()), ("JA3 / TLS proxy", int(os.environ.get("JA3_PROXY_PORT", "4001")), None),
           ("Orbital edge", int(os.environ.get("ORBITAL_PORT", "4002")), None), ("Dashboard API", 8501, True)]
    out = [{"name": n, "port": p, "up": _port_up(p) if up is None else up} for n, p, up in svc]
    try:
        with closing(store.connect(str(get_db_path()), readonly=False)) as conn:
            ai = analyst.status(conn, get_secret())
    except Exception:  # never let the AI card break the sensor list
        ai = {"provider": "unknown", "state": "failing", "message": "Could not read the analyst settings."}
    return {"sensors": out, "ai": ai, "checked_ts": time.time(), "remote_heartbeat": False}


@app.post("/api/breadcrumbs/kit")
def api_breadcrumb_kit(req: BreadcrumbRequest, authed: bool = Depends(verify_token)):
    with closing(store.connect(str(get_db_path()), readonly=False)) as conn:
        try:
            files = breadcrumbs.kit(conn, req.label, get_secret(), req.sensor_host)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
    return Response(breadcrumbs.kit_zip(files), media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="breadcrumb-{req.label}.zip"', "Cache-Control": "no-store"})


# ---- Phase 6: AI analyst (read-only; works with no provider) ----
class AnalystConfigRequest(BaseModel):
    provider: str = "none"
    model: str = ""
    base_url: str = ""
    api_key: str = ""
    daily_token_cap: int = 50000


class IncidentRequest(BaseModel):
    incident_id: str
    use_ai: bool = True


class AskRequest(BaseModel):
    question: str


def _analyst_call(fn):
    with closing(store.connect(str(get_db_path()), readonly=False)) as conn:
        try:
            return fn(conn)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))


@app.get("/api/analyst/config")
def api_analyst_config(authed: bool = Depends(verify_token)):
    return _analyst_call(lambda c: {**analyst.view(analyst.get_config(c, get_secret())), "tokens_used_today": analyst.tokens_used(c),
                                    "providers": list(analyst.PROVIDERS)})


@app.get("/api/analyst/free-models")
def api_analyst_free_models(authed: bool = Depends(verify_token)):
    try:
        return {"provider": "openrouter", "models": analyst.free_models()}
    except Exception:  # offline or OpenRouter down: the UI falls back to the default router
        return {"provider": "openrouter", "models": ["openrouter/free"], "notice": "Could not fetch the live list; openrouter/free picks a free model itself."}


@app.put("/api/analyst/config")
def api_put_analyst_config(req: AnalystConfigRequest, authed: bool = Depends(verify_token)):
    return _analyst_call(lambda c: analyst.put_config(c, get_secret(), req.model_dump()))


@app.post("/api/analyst/test")
def api_analyst_test(authed: bool = Depends(verify_token)):
    return _analyst_call(lambda c: analyst.test_connection(c, get_secret()))


@app.post("/api/analyst/skip")
def api_analyst_skip(authed: bool = Depends(verify_token)):
    return _analyst_call(lambda c: analyst.put_config(c, get_secret(), {"provider": "none"}))


@app.post("/api/analyst/summary")
def api_analyst_summary(req: IncidentRequest, authed: bool = Depends(verify_token)):
    return _analyst_call(lambda c: analyst.summarize(c, get_secret(), req.incident_id, req.use_ai))


@app.post("/api/analyst/abuse-report")
def api_analyst_abuse(req: IncidentRequest, authed: bool = Depends(verify_token)):
    return _analyst_call(lambda c: {"text": analyst.abuse_report(analyst.incident_facts(c, req.incident_id))})


@app.get("/api/analyst/patterns")
def api_analyst_patterns(days: int = Query(7, ge=1, le=90), authed: bool = Depends(verify_token)):
    return _analyst_call(lambda c: analyst.patterns(c, days))


@app.post("/api/analyst/ask")
def api_analyst_ask(req: AskRequest, authed: bool = Depends(verify_token)):
    return _analyst_call(lambda c: analyst.ask(c, get_secret(), req.question))


@app.get("/api/settings/rules")
def api_get_rules(authed: bool = Depends(verify_token)):
    return _outputs_call(lambda c: {"rules": outputs.load_rules(c)})


@app.post("/api/settings/rules")
def api_put_rule(rule: Dict[str, Any], authed: bool = Depends(verify_token)):
    return _outputs_call(lambda c: {"id": outputs.put_rule(c, rule)})


@app.delete("/api/settings/rules/{rid}")
def api_delete_rule(rid: str, authed: bool = Depends(verify_token)):
    if not _outputs_call(lambda c: outputs.delete_rule(c, rid)):
        raise HTTPException(404, "Rule not found.")
    return {"deleted": rid}


@app.post("/api/settings/rules/preview")
def api_preview_rule(rule: Dict[str, Any], authed: bool = Depends(verify_token)):
    return _outputs_call(lambda c: outputs.preview_rule(c, rule))


@app.post("/api/flags/{name}/test")
def api_test_flag(name: str, authed: bool = Depends(verify_token)):
    """Actively exercise a flag and return concrete output proving it works (or why it can't)."""
    if name not in flags._BY_NAME:
        raise HTTPException(status_code=400, detail=f"Unknown flag '{name}'")
    conn = store.connect(str(get_db_path()), readonly=False)
    try:
        enabled = flags.enabled(name, store.get_flag_overrides(conn))
        if not enabled:
            return {"name": name, "ok": False, "result": "Flag is OFF — turn it on first."}
        if name == "l4_injection":
            live = _honeypot_serves_injection()
            return {"name": name, "ok": live,
                    "result": "Reverse-injection payload IS live in the honeypot page." if live
                    else "Flag on but payload not found in honeypot output (is the honeypot running?)."}
        if name == "siem_webhook":
            r = _siem_probe(conn)
            return {"name": name, "ok": r["ok"], "result": r["result"]}
        rt = _flag_runtime(conn, name, enabled, flags._BY_NAME[name].needs_infra)
        return {"name": name, "ok": rt["status"] == "active",
                "result": f"{rt['status']}: {rt['evidence_count']} {rt['evidence_label']}. {rt['detail']}"}
    finally:
        conn.close()


@app.post("/api/flags/{name}")
def api_set_flag(name: str, req: FlagToggleRequest, authed: bool = Depends(verify_token)):
    # Verify flag exists in registry
    if name not in flags._BY_NAME:
        raise HTTPException(status_code=400, detail=f"Unknown flag '{name}'")

    db_path = get_db_path()
    conn = store.connect(str(db_path), readonly=False)
    try:
        store.set_flag(conn, name, req.enabled)
        overrides = store.get_flag_overrides(conn)
        is_enabled = flags.enabled(name, overrides)
        f_info = flags._BY_NAME[name]
        return {
            "name": name,
            "label": f_info.label,
            "layer": f_info.layer,
            "needs_infra": f_info.needs_infra,
            "enabled": is_enabled,
        }
    finally:
        conn.close()


# --- IP Policy (second write carve-out: block / whitelist / release, all audited) ---
class IpPolicyRequest(BaseModel):
    ip: str
    action: str  # block | whitelist | release | remove
    reason: str = ""
    ttl_minutes: Optional[int] = None


@app.get("/api/ip-policy")
def api_ip_policy(authed: bool = Depends(verify_token)):
    conn = store.connect(str(get_db_path()), readonly=False)  # effective_policy purges expired rules
    try:
        pol = store.effective_policy(conn)
        pol["audit"] = store.list_audit(conn)
        pol["auto_ttl"] = store.AUTO_CONTAIN_TTL
        return pol
    finally:
        conn.close()


@app.post("/api/ip-policy")
def api_set_ip_policy(req: IpPolicyRequest, authed: bool = Depends(verify_token)):
    try:
        addr = ipaddress.ip_address(req.ip.strip())
        ip = str(getattr(addr, "ipv4_mapped", None) or addr)  # match the edge: ::ffff:1.2.3.4 -> 1.2.3.4
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid IP address")
    if req.action not in ("block", "whitelist", "release", "remove"):
        raise HTTPException(status_code=400, detail="action must be block | whitelist | release | remove")
    if req.ttl_minutes is not None and not (1 <= req.ttl_minutes <= 60 * 24 * 365):
        raise HTTPException(status_code=400, detail="ttl_minutes must be 1..525600")
    reason = req.reason.strip()[:200]
    conn = store.connect(str(get_db_path()), readonly=False)
    try:
        current = conn.execute("SELECT action FROM ip_policy WHERE ip = ?", (ip,)).fetchone()
        if req.action == "remove":
            if not store.remove_policy(conn, ip, reason):
                raise HTTPException(status_code=404, detail="No rule for this IP")
        elif req.action == "release" and current and current["action"] == "whitelist":
            # release only ends containment; un-whitelisting is an explicit 'remove'
            raise HTTPException(status_code=409, detail="IP is whitelisted; use remove")
        else:
            ttl = req.ttl_minutes * 60 if req.ttl_minutes and req.action != "release" else None
            store.set_policy(conn, ip, req.action, reason, ttl)
        return {"ok": True, "ip": ip, "action": req.action}
    finally:
        conn.close()


@app.get("/")
async def serve_index():
    """Single dashboard: the built React app (dist/index.html)."""
    return FileResponse(DIST_DIR / "index.html")


# --- Static SPA Mount (Production / Dist) ---
if DIST_DIR.exists():
    app.mount("/assets", StaticFiles(directory=str(DIST_DIR / "assets")), name="assets")

    @app.get("/{full_path:path}")
    async def serve_spa(full_path: str):
        # Don't intercept API routes
        if full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="Not Found")
        # resolve + containment check: "..%2f", "%5c" and absolute paths must never leave dist/
        try:
            file_path = (DIST_DIR / full_path).resolve()
        except ValueError:
            raise HTTPException(status_code=404, detail="Not Found")

        if file_path.is_relative_to(DIST_DIR.resolve()) and file_path.is_file():
            return FileResponse(file_path)
        return FileResponse(DIST_DIR / "index.html")
