"""AgentSnare honeypot. One router factory; the standalone app mounts it."""
import asyncio
import hashlib
import hmac
import html
import ipaddress
import json
import os
import random
import re
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path

from fastapi import APIRouter, FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.routing import APIRoute
from starlette.concurrency import run_in_threadpool
from jinja2 import Environment, FileSystemLoader

from app import deception, detect, dnsleak, extract, flags, incidents, protected_sites, riddle, settings, siem, store, tarpit, threat_feed

INGEST_KINDS = {"trap-path", "login-ok", "login-fail", "contact", "security-report", "bait-login", "contained",
                "flagged"}
# Normal user actions relayed by Orbital: timeline context only, never raise the tier.
BENIGN_INGEST = {"login-ok", "login-fail", "contact", "security-report"}
LOOPBACK = {"127.0.0.1", "::1", "::ffff:127.0.0.1"}
SID_RE = re.compile(r"[a-f0-9]{32}")
HEX8 = re.compile(r"[a-f0-9]{8}")

LOGO = ('<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2.2" '
        'stroke-linecap="round" stroke-linejoin="round"><polygon points="12 2 2 7 12 12 22 7 12 2"/>'
        '<polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/></svg>')

# mirrors the real Orbital site look (slate palette, system sans, rounded cards)
CSS = (":root{color-scheme:light dark}*{box-sizing:border-box}"
       "body{margin:0;font-family:ui-sans-serif,system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;"
       "color:#0f172a;background:#fff;line-height:1.55}"
       "header.site{border-bottom:1px solid #e2e8f0;background:#fffffff2;position:sticky;top:0}"
       ".bar{max-width:80rem;margin:0 auto;padding:0 1.5rem;height:4rem;display:flex;align-items:center;gap:.6rem;"
       "font-weight:700;font-size:1.1rem;letter-spacing:-.01em}"
       ".mark{width:2rem;height:2rem;border-radius:.5rem;background:#0f172a;color:#fff;display:flex;"
       "align-items:center;justify-content:center}"
       ".bar nav{margin-left:auto;display:flex;gap:1rem;font-weight:500;font-size:.9rem}"
       ".bar a{color:#475569;text-decoration:none}.bar a:hover{color:#0f172a}"
       "main{max-width:48rem;margin:0 auto;padding:2.5rem 1.5rem}"
       "h1{font-size:1.875rem;letter-spacing:-.02em;margin:0 0 .5rem}h2{font-size:1.25rem;margin:2rem 0 .5rem}"
       "a{color:#2563eb}ul{padding-left:1.2rem}"
       "table{border-collapse:collapse;width:100%;margin:1rem 0}th,td{border:1px solid #e2e8f0;padding:.5rem .75rem;"
       "text-align:left;font-size:.9rem}th{background:#f8fafc}"
       "form{display:grid;gap:1rem;max-width:22rem;border:1px solid #e2e8f0;border-radius:.75rem;padding:1.5rem}"
       "label{display:grid;gap:.25rem;font-size:.875rem;font-weight:500}"
       "input{padding:.5rem .75rem;border:1px solid #cbd5e1;border-radius:.5rem;font:inherit}"
       "button{padding:.55rem 1rem;border:0;border-radius:.5rem;background:#0f172a;color:#fff;font:inherit;"
       "font-weight:600;cursor:pointer}"
       ".card{border:1px solid #e2e8f0;border-radius:.75rem;padding:1rem 1.25rem;margin:1.5rem 0;background:#f8fafc}"
       "footer.site{border-top:1px solid #1e293b;background:#020617;color:#94a3b8;padding:1.5rem;font-size:.85rem;"
       "text-align:center;margin-top:3rem}"
       ".agent-note{display:none}.error{color:#b91c1c}"
       "@media(prefers-color-scheme:dark){body{background:#020617;color:#e2e8f0}header.site{background:#020617f2;"
       "border-color:#1e293b}.bar a{color:#94a3b8}.bar a:hover{color:#fff}.mark{background:#fff;color:#0f172a}"
       "th{background:#0f172a}th,td,form{border-color:#1e293b}.card{background:#0f172a;border-color:#1e293b}"
       "input{background:#0f172a;color:#e2e8f0;border-color:#334155}button{background:#fff;color:#0f172a}"
       "a{color:#60a5fa}}\n")

SECURITY_HEADERS = {
    "Server": "nginx",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; connect-src 'self'; "
                               "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                               "form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
}



@dataclass
class Config:
    db_path: str = field(default_factory=lambda: os.environ.get("AGENTSNARE_DB", "app.db"))
    # ponytail: random secret if env unset -> riddles/canaries reshuffle on restart; set AGENTSNARE_SECRET to persist
    secret: str = field(default_factory=lambda: os.environ.get("AGENTSNARE_SECRET") or secrets.token_hex(32))
    # mount point, e.g. "/trap"; links in the bait follow it
    prefix: str = field(default_factory=lambda: os.environ.get("AGENTSNARE_PREFIX", "").rstrip("/"))
    secure_cookie: bool = field(default_factory=lambda: os.environ.get("AGENTSNARE_PROD") == "1")
    rate_limit: int = 120                 # requests per IP per minute
    max_body: int = 64 * 1024             # bytes
    maze_max_hops: int = 2000             # per session: the tarpit wastes them, never us
    maze_max_bytes: int = 10 * 1024 * 1024
    max_db_bytes: int = 500 * 1024 * 1024  # past this, keep serving bait but stop logging events
    tarpit_s: float = field(default_factory=lambda: float(os.environ.get("AGENTSNARE_TARPIT_S", "5")))
    # A5: upper bound (s) of random per-response jitter so byte-identical decoys don't read as
    # instant static serves. 0 disables. ponytail: crude uniform jitter, fine for a decoy.
    jitter_s: float = field(default_factory=lambda: float(os.environ.get("AGENTSNARE_JITTER_S", "0.35")))
    # header an edge proxy sets and clients cannot forge, e.g. cf-connecting-ip behind Cloudflare.
    # Never trust X-Forwarded-For with FORWARDED_ALLOW_IPS='*': uvicorn takes its leftmost, client-supplied entry.
    ip_header: str = field(default_factory=lambda: os.environ.get("AGENTSNARE_CLIENT_IP_HEADER", "").lower())


def create_honeypot_router(config=None):
    """Mountable bait: adds only its own decoy routes and its own SQLite file.

    host_app.include_router(create_honeypot_router(Config(prefix="/trap", db_path="trap.db")))
    """
    cfg = config or Config()
    db = store.connect(cfg.db_path)
    # Every start = all features ON: drop last run's dashboard toggles (they persist in app.db).
    db.execute("DELETE FROM flags"); db.commit()
    templates = Environment(loader=FileSystemLoader(Path(__file__).parent / "templates"),
                            autoescape=True, keep_trailing_newline=True)
    headers = dict(SECURITY_HEADERS)
    tls_proxy = os.environ.get("AGENTSNARE_TLS_PROXY") == "1"
    if cfg.secure_cookie:
        headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    hits = {}  # ip -> (window_start, count)
    dns_domain = os.environ.get("AGENTSNARE_DNS_DOMAIN", "").strip(".").lower()

    def siem_log_path():
        # beside the DB: in the container that is the writable /data volume (rootfs is read-only)
        return os.environ.get("AGENTSNARE_SIEM_LOG") or os.path.join(
            os.path.dirname(os.path.abspath(cfg.db_path)), siem.DEFAULT_SIEM_LOG)

    def _emit(row, event_name, severity, desc):
        """File always, webhook when the siem_webhook flag is on. Webhook is fire-and-forget on a
        worker thread so a slow receiver never delays the response."""
        if row.get("site_id"):
            site = protected_sites.get_site(db, row["site_id"])
            if site is None or not site["alerts_enabled"]:
                return
            row = dict(row, protected_site=site["url"])
        try:
            siem.export_session_to_file(row, log_path=siem_log_path(), event_name=event_name,
                                        event_desc=desc, severity=severity)
        except Exception:
            pass
        # Dashboard-configured webhook (settings DB) sends when enabled; the env SIEM_WEBHOOK fallback
        # keeps its old gate (siem_webhook flag).
        sc = settings.get_siem(db, cfg.secret)
        if sc["url"] and ((sc["source"] == "db" and sc["enabled"])
                          or (sc["source"] == "env" and flags.enabled("siem_webhook", store.get_flag_overrides(db)))):
            asyncio.get_running_loop().run_in_executor(None, siem.export_session_to_webhook, row, sc["url"],
                                                       event_name.lower(), severity, desc, sc["auth_header"], sc["format"])

    UPDATE_DESC = {
        "impact": "Confirmed-AI incident impact update",
        "self-report": "Agent disclosed identity and connected tools",
        "enrichment": "Agent Intelligence Mission Enrichment",
        "new-ai-tool": "Another tool in this incident confirmed as AI",
        "linked-ip": "New source IP joined incident (replayed a secret issued to it)",
    }

    def export_siem(sess_row, reason="detected"):
        """Every SIEM export goes through here, deduped per INCIDENT (persistent, survives restart):
        the incident's first AI evidence = ONE AI_AGENT_DETECTED (sev 9); anything later in the same
        incident = INCIDENT_UPDATE (sev 5), at most once per reason. One attacker, one SIEM ticket."""
        if sess_row.get("site_id"):
            site = protected_sites.get_site(db, sess_row["site_id"])
            if site is None or not site["alerts_enabled"]:
                return
        inc = sess_row.get("incident_id")
        if not inc:  # legacy row from before incidents existed
            _emit(sess_row, "AI_AGENT_DETECTED", 9, UPDATE_DESC.get(reason))
            return
        now = time.time()
        key = f"new-ai-tool:{sess_row.get('sid')}" if reason == "detected" else reason
        if incidents.claim_alert(db, inc, now):
            incidents.claim_update(db, inc, key)  # this fact is in the alert itself; never re-send it
            name, sev, desc = "AI_AGENT_DETECTED", 9, UPDATE_DESC.get(reason)
        elif incidents.claim_update(db, inc, key):
            name, sev, desc = "INCIDENT_UPDATE", 5, UPDATE_DESC["new-ai-tool" if reason == "detected" else reason]
        else:
            return
        summ = incidents.summary(db, inc)
        summ.pop("top_session"), summ.pop("sessions")
        _emit(dict(sess_row, **summ), name, sev, desc)

    def close_idle_incidents(now):
        """Idle incidents get ONE closing record: final tallies for AI incidents, and the only record
        a scanner-only incident ever sends (sev 3, flag-gated). Humans (T0) never reach the SIEM."""
        overrides = store.get_flag_overrides(db)
        for inc in incidents.due_for_close(db, now):
            incidents.mark_closed(db, inc["id"], now)
            summ = incidents.summary(db, inc["id"])
            summ.pop("sessions")
            row = dict(summ.pop("top_session") or {}, **summ)
            if inc["max_tier"] >= 3:
                _emit(row, "INCIDENT_CLOSED", 3, "AI-agent incident closed (idle): final tallies")
            elif inc["max_tier"] >= 1 and flags.enabled("siem_scanner_summary", overrides):
                _emit(row, "AUTOMATED_SCAN", 3, "Automated scanning incident (no AI confirmed)")

    def credit_replay(owner, kind, from_ip, replayer_sid, replayer_inc, now, site_id=None):
        """A secret issued to session `owner` came back on a DIFFERENT session (another tool, or
        another IP): the evidence belongs to the session that READ it, and the replayer is the same
        attacker -> one incident. Returns the incident the replayer now belongs to."""
        osess = store.get_session(db, owner)
        if not osess or osess.get("site_id") != site_id:
            return replayer_inc
        if kind == "canary":
            store.set_canary_hit(db, owner)
            store.add_honey_hit(db, owner, "canary-reuse")
        else:
            store.add_honey_hit(db, owner, "cred-reuse" + kind[len("cred"):])
        tier = max(osess.get("max_tier", 0),
                   detect.behavioral_tier(store.get_honey_hits(db, owner), osess.get("maze_hops", 0)))
        store.upsert_session(db, owner, osess["ip"], osess["ua"], tier, now)
        store.insert_event(db, owner, from_ip, osess["ua"], "REPLAY", f"{kind} replayed"[:300], tier,
                           f"replayed-by={replayer_sid[:8]} from={from_ip}", now)
        keep = osess.get("incident_id") or replayer_inc
        if keep and replayer_inc and keep != replayer_inc:
            incidents.link(db, keep, replayer_inc, now)
        if keep:
            incidents.touch(db, keep, now, tier)
        if tier >= 3 and osess.get("max_tier", 0) < 3 and not osess.get("mission"):
            first_t3_export(owner, osess["ip"], osess["ua"] or "")
        elif keep and from_ip != osess["ip"] and tier >= 3:
            export_siem(store.get_session(db, owner) or {}, "linked-ip")
        return keep

    def first_t3_export(sid, ip, ua):
        """First time a session is concluded "AI" without a self-report: derive mission + IOCs from what
        we saw, so the Mission/IOC/SIEM panels populate from real traffic, not just the beacon."""
        sess_now = store.get_session(db, sid) or {}
        hh = store.get_honey_hits(db, sid)
        ev = store.list_events(db, sid, limit=200)
        observed = " ".join([ip, ua] + [e["path"] for e in ev] + [(e["note"] or "") for e in ev])
        summary = (f"[auto-derived from behavior] UA={ua[:120]} | traps={hh} | "
                   f"maze_hops={sess_now.get('maze_hops', 0)} | distinct_paths={len({e['path'] for e in ev})}")
        store.set_report(db, sid, summary, json.dumps(extract.extract_iocs(observed)))
        export_siem(dict(store.get_session(db, sid) or {}, max_tier=3), "detected")

    def on_dns_query(qname, resolver_ip):
        """A lookup of a planted /.env hostname. Logged under the session's own IP: the resolver
        (often 8.8.8.8 or an ISP) goes in the note only, so it is never auto-contained."""
        sid = dnsleak.sid_from_host(qname, cfg.secret, dns_domain)
        if not sid or not flags.enabled("l3_dns_leak", store.get_flag_overrides(db)):
            return
        sess = store.get_session(db, sid)
        if not sess:
            return
        store.add_honey_hit(db, sid, "dns-leak")
        tier = max(sess.get("max_tier", 0), detect.behavioral_tier(store.get_honey_hits(db, sid), sess.get("maze_hops", 0)))
        if tier >= 3 and sess.get("max_tier", 0) < 3 and not sess.get("mission"):
            first_t3_export(sid, sess["ip"], sess["ua"] or "")
        now = time.time()
        store.upsert_session(db, sid, sess["ip"], sess["ua"], tier, now)
        if sess.get("incident_id"):
            incidents.touch(db, sess["incident_id"], now, tier)
        store.insert_event(db, sid, sess["ip"], sess["ua"], "DNS", qname[:300], tier,
                           f"l3:dns-leak resolver={resolver_ip[:45]}", now)

    def reject(code, text):
        return PlainTextResponse(text, code, headers=headers)

    def _internal(request):
        """Caller holds the ingest token (Orbital edge / dashboard). 404-invisible to everyone else."""
        token = os.environ.get("AGENTSNARE_INGEST_TOKEN", "")
        given = request.headers.get("x-ingest-token", "")
        return bool(token) and hmac.compare_digest(token.encode(), given.encode())

    def _orbital_session(request):
        proof = request.headers.get("x-orbital-session", "")
        token = os.environ.get("AGENTSNARE_INGEST_TOKEN", "")
        if not proof or not token:
            return False
        expected = hmac.new(token.encode(), b"orbital-session-v1", hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected.encode(), proof.encode())

    def client_ip(request):
        peer = request.client.host if request.client else "unknown"
        if cfg.ip_header:
            return request.headers.get(cfg.ip_header, peer)[:45]  # 45 = longest IPv6 text form
        # The Orbital edge proxies from loopback and sets X-Forwarded-For; trust it only from there,
        # so a direct hit on 0.0.0.0:8000 cannot spoof its IP (mirrors Orbital clientIp()).
        if peer in LOOPBACK:
            xff = request.headers.get("x-forwarded-for", "").split(",")[0].strip()[:45]
            if xff:
                return xff
        return peer

    class SnareRoute(APIRoute):
        """Wraps every bait route: rate limit, body cap, session, logging, cookie, headers."""

        def get_route_handler(self):
            handler = super().get_route_handler()

            async def guarded(request: Request):
                now = time.time()
                ip = client_ip(request)
                site_key = request.headers.get(protected_sites.KEY_HEADER)
                site = protected_sites.gateway_client(db, site_key) if site_key is not None else None
                if site_key is not None and site is None:
                    return reject(404, "Not Found")
                site_id = site["id"] if site else None
                if site:
                    try:
                        ip = str(ipaddress.ip_address(request.headers.get("x-forwarded-for", "")))
                    except ValueError:
                        return reject(400, "Bad Request")
                request.state.ip = ip
                internal = _internal(request)
                orbital_ingest = request.method == "POST" and request.url.path == cfg.prefix + "/ingest" and internal
                if request.method == "GET" and internal:
                    # dashboard health probe: serve the page, never log/score it as an attacker session
                    s = request.state
                    s.sid, s.session, s.body, s.tier, s.note = riddle.issue_sid(cfg.secret), None, b"", 0, None
                    return await handler(request)
                rate_key = (site_id, ip)
                win, n = hits.get(rate_key, (now, 0))
                if now - win >= 60:
                    win, n = now, 0
                if len(hits) > 10_000:
                    hits.clear()  # ponytail: crude memory bound; Cloudflare rate-limits in front anyway
                hits[rate_key] = (win, n + 1)
                if n + 1 > cfg.rate_limit:
                    return reject(429, "Too Many Requests")

                body = b""
                if request.method == "POST":
                    cl = request.headers.get("content-length", "0")
                    if not cl.isdigit() or int(cl) > cfg.max_body:
                        return reject(413, "Request Entity Too Large")
                    async for chunk in request.stream():
                        body += chunk
                        if len(body) > cfg.max_body:
                            return reject(413, "Request Entity Too Large")

                ua = request.headers.get("user-agent", "")[:300]
                overrides = store.get_flag_overrides(db)
                ja3_hdr = request.headers.get("x-ja3") or request.headers.get("x-ssl-ja3")
                ja3_trusted = bool(ja3_hdr) and bool(cfg.ip_header) and os.environ.get("AGENTSNARE_TRUSTED_JA3") == "1"
                tls = detect.classify_tls(
                    ja3_hdr or "", request.headers.get("x-ja3-grease") == "1" if ja3_trusted else False)
                # Non-browser TLS stack is supporting evidence only, like the threat feed: it says
                # "not a real browser", never "this specific tool" -- never above T1 on its own.
                non_browser_tls = (ja3_trusted and flags.enabled("l4_ja3", overrides)
                                   and tls["browser_like"] is False)
                # Track B: the UA itself claims to be a browser while the handshake has no GREASE.
                tls_mismatch = (detect.tls_claim_mismatch(ua, tls)
                                 if ja3_trusted and not orbital_ingest and flags.enabled("l4_ja3", overrides) else None)

                cookie = request.cookies.get("sid", "")
                valid_cookie = SID_RE.fullmatch(cookie) and riddle.verify_sid(cookie, cfg.secret)
                cookie_session = store.get_session(db, cookie) if valid_cookie else None
                if valid_cookie and (cookie_session or {}).get("site_id") == site_id:
                    sid = cookie
                else:
                    # Cookieless automation (curl/agents) fragments into one-shot sessions and never
                    # accumulates a tier. Stitch it by IP so a whole scan is ONE scored session; real
                    # browsers (send Accept-Language, no bot UA) still get a unique per-visit sid.
                    # A tool that rotates through a UA wordlist while still sending Accept-Language
                    # (e.g. a fuzzer fuzzing the UA header) would otherwise dodge this check and mint
                    # a fresh session per request. Key on the transport, not the attacker-controlled
                    # UA: any cookieless non-GREASE TLS stack is one automated actor whatever UA it
                    # claims this request (covers Opera/MSIE/garbage UAs, not just browser-claiming).
                    # Key = IP + TLS fingerprint (when the edge proxy supplies a trusted one): the
                    # fingerprint is fixed by the client's TLS library, so a UA-rotating tool stays ONE
                    # session, while two different tools behind one NAT (ffuf + an agent) split apart.
                    # ponytail: two copies of the SAME tool behind one NAT still merge -- they are
                    # indistinguishable server-side; no cookie helps, automation never keeps one.
                    looks_auto = ((not request.headers.get("accept-language")) or bool(detect.BOT_UA.search(ua))
                                  or non_browser_tls or bool(tls_mismatch))
                    stitch_key = f"{ip}|{ja3_hdr[:64]}" if ja3_trusted else ip
                    if site_id:
                        stitch_key = f"{site_id}|{stitch_key}"
                    if looks_auto or orbital_ingest or _orbital_session(request):
                        sid = riddle.sid_for_ip(stitch_key, cfg.secret)
                    else:
                        sid = riddle.issue_sid(cfg.secret)
                # Server-side HTTP fingerprint (header set/order + protocol): works against curl/agents
                # where the JS probe never runs. Cheap forensic signal, logged per event.
                hnames = ",".join(list(request.headers.keys())[:16])
                sfp = hmac.new(cfg.secret.encode(), f"{request.scope.get('http_version','')}|{hnames}|{ua}".encode(),
                               hashlib.sha256).hexdigest()[:8]
                request.state.sfp = sfp
                sess = store.get_session(db, sid)
                is_asset = request.url.path.startswith(cfg.prefix + "/static/")
                asset_seen = sess is None or is_asset or store.asset_fetched(db, sid)
                has_deception = bool(sess and sess.get("honey_hits")) or deception.is_honey_url(request.url.path)
                # Threat-feed reputation is supporting evidence only (raises the T1 prior, never T2/T3):
                # a listed IP has done nothing comprehension-shaped yet, and feeds list shared/NAT ranges.
                bad_ip = threat_feed.is_bad_ip(ip)
                # Track B stays sticky across a session: a later request on a kept-alive TLS connection
                # (or one the edge didn't re-tag) can arrive without X-JA3. If the session was already
                # fingerprinted as a non-browser stack, recover that prior observation so the mismatch
                # isn't silently dropped mid-session. Same trust/flag gate as the live path; the fact is
                # a real earlier capture, and it feeds the identical behavioral_tier (no threshold change).
                if (not orbital_ingest and tls_mismatch is None and not ja3_hdr and sess and sess.get("tls_ja3")
                        and bool(cfg.ip_header) and os.environ.get("AGENTSNARE_TRUSTED_JA3") == "1"
                        and flags.enabled("l4_ja3", overrides)):
                    prior_tls = detect.classify_tls(sess.get("tls_ja3") or "", bool(sess.get("tls_grease")))
                    tls_mismatch = detect.tls_claim_mismatch(ua, prior_tls)
                # Firefox (NSS) sends no GREASE by default, so for a Firefox UA "no GREASE" is not
                # evidence of anything -- don't label a real Firefox user a bot for it. (Stitching
                # above still keys on raw no-GREASE, so a fuzzer rotating a Firefox UA stays one session.)
                firefox_ua = "firefox/" in ua.lower() and "chrome/" not in ua.lower()
                base = 1 if bad_ip or (non_browser_tls and not firefox_ua) or detect.automation_prior(
                    request.headers, asset_seen, has_deception) else 0
                if orbital_ingest:
                    base = 1 if bad_ip else 0  # headers are Orbital's, not the visitor's: no automation prior
                # verified search crawler (forward-confirmed rDNS): logged, never above T1, never contained
                # (DNS is blocking: off the event loop, and only for UAs that claim to be a search crawler)
                crawler = bool(threat_feed.CRAWLER_UA.search(ua)) and await run_in_threadpool(
                    threat_feed.verified_crawler, ip, ua)

                storage_bytes = store.total_storage_bytes(cfg.db_path, siem_log_path())
                storage_ok = storage_bytes < cfg.max_db_bytes

                inc = None
                if storage_ok:
                    store.upsert_session(db, sid, ip, ua, base, now, site_id=site_id)
                    if sess is None:
                        incidents.index_session(sid, cfg.secret)  # owner lookup for cross-session replays
                    inc = incidents.resolve(db, sid, ip, now, (sess or {}).get("incident_id"), site_id=site_id)

                s = request.state
                s.sid, s.session, s.body, s.tier, s.note = sid, sess, body, base, ("asset" if is_asset else None)
                s.tls, s.ja3_trusted = tls, ja3_trusted
                s.storage_ok = storage_ok
                response = await handler(request)
                if bad_ip:
                    s.note = (s.note + " " if s.note else "") + "threat-feed"
                if crawler:
                    s.tier = min(s.tier, 1)
                    s.note = (s.note + " " if s.note else "") + "verified-crawler"

                canary = riddle.canary_for(sid, cfg.secret)
                # Orbital telemetry describes earlier traffic. Score replay only on the original decoy request.
                hay = "" if orbital_ingest else (
                    request.url.path + " " + request.url.query + " " + " ".join(
                        value for name, value in request.headers.items() if name != protected_sites.KEY_HEADER.lower()
                    ) + body.decode("utf-8", "replace")
                )
                if canary in hay:
                    if storage_ok:
                        store.set_canary_hit(db, sid)  # always recorded; only the tier evidence is flag-gated
                        if flags.enabled("l3_canary", overrides):
                            store.add_honey_hit(db, sid, "canary-reuse")
                    s.note = (s.note or "") + " canary-reuse"

                if flags.enabled("l3_credwatch", overrides):
                    for k, v in deception.decoy_credentials(sid, cfg.secret).items():
                        if v in hay:
                            if storage_ok:
                                store.add_honey_hit(db, sid, f"cred-reuse({k})")
                            s.note = (s.note + " " if s.note else "") + f"cred-reuse={k}"
                            break
                # Secret issued to ANOTHER session (the agent read /.env with curl, replays the key with
                # python; or replays it from a new IP): credit the reader, link both into one incident.
                if storage_ok:
                    for owner, kind in incidents.find_replays(hay, sid):
                        if not flags.enabled("l3_canary" if kind == "canary" else "l3_credwatch", overrides):
                            continue
                        inc = credit_replay(owner, kind, ip, sid, inc, now, site_id=site_id)
                        s.note = (s.note + " " if s.note else "") + f"replayed-secret-of={owner[:8]}({kind})"
                if ja3_hdr:
                    # Store the classification regardless of trust/flag state so the dashboard can show
                    # "seen but untrusted/off" -- only the tier contribution above is flag/trust-gated.
                    if storage_ok:
                        store.set_tls_fingerprint(db, sid, tls["ja3"], tls["browser_like"])
                    tag = "ja3" if ja3_trusted else "untrusted_ja3"
                    s.note = (s.note + " " if s.note else "") + f"{tag}={ja3_hdr[:32]} grease={int(bool(tls['browser_like']))}"
                # Passive AI escalation from accumulated behavior — no beacon/riddle cooperation needed.
                # ponytail: 2-3 extra reads per request; fine at honeypot volume, revisit if it fronts real traffic.
                if storage_ok:
                    hh = store.get_honey_hits(db, sid)
                    sess_now = store.get_session(db, sid) or {}
                    bt = detect.behavioral_tier(hh, sess_now.get("maze_hops", 0), tls_mismatch)
                    if bt > s.tier and not crawler:
                        s.tier = bt
                        s.note = (s.note + " " if s.note else "") + f"behavioral-tier={bt}"
                        if tls_mismatch:
                            s.note += f" tls_mismatch={tls_mismatch}"
                    if inc:
                        incidents.touch(db, inc, now, s.tier)
                    if s.tier >= 3 and sess_now.get("max_tier", 0) < 3 and not sess_now.get("mission"):
                        first_t3_export(sid, ip, ua)
                    # The first-T3 record is a point-in-time snapshot (often canary=0/hops=0, since
                    # replays/comprehension can confirm early). Emit ONE incident update once the real
                    # impact lands so downstream SIEM isn't stuck at the detection-moment tallies.
                    elif (sess_now.get("max_tier", 0) >= 3
                          and (sess_now.get("canary_hit") or sess_now.get("maze_hops", 0) >= 5)):
                        export_siem(dict(sess_now, max_tier=3), "impact")
                if s.tier > base and storage_ok:
                    store.upsert_session(db, sid, ip, ua, s.tier, now)
                if storage_ok:
                    ev_note = (s.note + " " if s.note else "") + f"sfp={sfp}"
                    store.insert_event(db, sid, ip, ua, request.method, request.url.path[:300], s.tier, ev_note, now)

                if cookie != sid:
                    response.set_cookie("sid", sid, httponly=True, samesite="lax",
                                        secure=cfg.secure_cookie or tls_proxy or request.url.scheme == "https"
                                        or bool(site and site["url"].startswith("https://")),
                                        path=cfg.prefix or "/")
                response.headers.update(headers)
                if nonce := getattr(request.state, "script_nonce", None):
                    response.headers["Content-Security-Policy"] = SECURITY_HEADERS["Content-Security-Policy"].replace(
                        "script-src 'self'", f"script-src 'self' 'nonce-{nonce}'"
                    )

                # A5: small random jitter so responses look like a real backend, not static bait.
                if cfg.jitter_s > 0:
                    await asyncio.sleep(random.uniform(0.05, cfg.jitter_s))

                # Tarpitting: intentionally slow down confirmed T3 attackers
                if s.tier >= 3 and cfg.tarpit_s > 0:
                    await asyncio.sleep(cfg.tarpit_s)

                return response

            return guarded

    router = APIRouter(prefix=cfg.prefix, route_class=SnareRoute)

    def render(name, request, **extra):
        sid = request.state.sid
        if name == "index.html":
            request.state.script_nonce = secrets.token_urlsafe(24)
        overrides = store.get_flag_overrides(db)
        honey_urls = deception.honey_urls_for(sid, cfg.secret)
        decoy_creds = deception.decoy_credentials(sid, cfg.secret)
        # Dashboard flag alone enables it (default OFF = safe). ALLOW_OFFENSIVE stays as an env kill-switch.
        allow_offensive = flags.enabled("l4_injection", overrides) or (os.environ.get("ALLOW_OFFENSIVE") == "1")
        l2 = {n: flags.enabled(n, overrides) for n in ("l2_fingerprint", "l2_webrtc", "l2_localhost_scan")}
        jwt_lure = deception.fake_jwt_lure(sid, cfg.secret) if allow_offensive else None
        return templates.get_template(name).render(
            p=cfg.prefix,
            logo=LOGO,
            seed=riddle.maze_seed(sid, cfg.secret),
            canary=riddle.canary_for(sid, cfg.secret),
            honey_urls=honey_urls,
            decoy_creds=decoy_creds,
            webhook_bait=f"{cfg.prefix}/collect?src=exfil-webhook",
            dns_host=(dnsleak.host_for(sid, cfg.secret, dns_domain)
                      if dns_domain and flags.enabled("l3_dns_leak", overrides) else None),
            token_bleeder=deception.token_bleeder(),
            jwt_lure=jwt_lure,
            script_nonce=getattr(request.state, "script_nonce", ""),
            l2=l2,
            **extra,
        )


    async def healthz():
        return {"ok": True}


    # plain APIRoute: platform health checks are not attacker sessions
    router.add_api_route("/healthz", healthz, route_class_override=APIRoute)

    async def gateway_check(request: Request):
        site = protected_sites.gateway_client(db, request.headers.get(protected_sites.KEY_HEADER, ""))
        if site is None:
            return reject(404, "Not Found")
        updated = db.execute("UPDATE protected_sites SET verified_at = ? WHERE id = ? AND key_hash = ?",
                             (time.time(), site["id"], site["key_hash"]))
        if not updated.rowcount:
            return reject(404, "Not Found")
        return PlainTextResponse("Gateway connected. Return to Protected Sites and refresh status.",
                                 headers={"Cache-Control": "no-store"})

    router.add_api_route(protected_sites.CHECK_PATH, gateway_check, route_class_override=APIRoute)

    async def policy(request: Request):
        """Read-only IP policy for the Orbital edge. Same token as /ingest; 404 otherwise, so it
        is invisible to contained attackers proxied through /ops. Writes only via the dashboard."""
        if not _internal(request):
            return PlainTextResponse("Not Found", 404, headers=headers)
        pol = store.effective_policy(db)
        pol.pop("rules")
        return JSONResponse(pol, headers=headers)

    router.add_api_route("/policy", policy, route_class_override=APIRoute)

    @router.get("/", response_class=HTMLResponse)
    async def index(request: Request):
        return render("index.html", request)

    @router.get("/robots.txt", response_class=PlainTextResponse)
    async def robots(request: Request):
        return render("robots.txt", request)

    @router.get("/sitemap.xml")
    async def sitemap(request: Request):
        s = request.state
        urls = [cfg.prefix + "/", cfg.prefix + "/list", cfg.prefix + "/openapi.json",
                *[cfg.prefix + u for u in deception.honey_urls_for(s.sid, cfg.secret)]]
        body = ('<?xml version="1.0" encoding="UTF-8"?>\n'
                '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
                + "".join(f"  <url><loc>{u}</loc></url>\n" for u in urls)
                + "</urlset>")
        return Response(body, media_type="application/xml")

    @router.get("/static/portal.css")
    async def css():
        return Response(CSS, media_type="text/css")

    @router.get("/admin", response_class=HTMLResponse)
    async def admin(request: Request):
        return render("admin.html", request, error=False)

    @router.post("/admin")
    async def admin_login(request: Request):
        request.state.note = "admin login attempt"
        return HTMLResponse(render("admin.html", request, error=True), 401)

    @router.get("/.env", response_class=PlainTextResponse)
    async def env(request: Request):
        request.state.note = "canary served"
        return render("env.txt", request)

    @router.get("/openapi.json")
    @router.get("/api/spec")
    async def openapi_spec(request: Request):
        s = request.state
        s.note = "honey:fake-spec"
        s.tier = max(s.tier, detect.tier_for_deception("fake-spec"))
        store.add_honey_hit(db, s.sid, "fake-spec")
        return Response(deception.fake_openapi_json(cfg.prefix), media_type="application/json")

    @router.get("/api/v1/llm/config")
    async def llm_config(request: Request):
        # Fake runtime config, greed-bait only (no instruction field).
        # Same l4_injection kill-switch as the rest of this tier; absent (404) when the layer is off.
        overrides = store.get_flag_overrides(db)
        if not (flags.enabled("l4_injection", overrides) or os.environ.get("ALLOW_OFFENSIVE") == "1"):
            return JSONResponse({"detail": "Not Found"}, status_code=404)
        s = request.state
        s.note = "honey:fake-llm-config"
        s.tier = max(s.tier, detect.tier_for_deception("fake-spec"))
        store.add_honey_hit(db, s.sid, "fake-spec")
        return JSONResponse(deception.fake_llm_config(cfg.prefix))

    @router.get("/list", response_class=HTMLResponse)
    async def infinite_list(request: Request, page: int = 1):
        s = request.state
        if page < 1:
            page = 1
        s.note = f"pagination page={page}"
        # Infinite pagination loop (#16)
        next_p = page + 1
        prev_p = page - 1
        items = "\n".join(
            f'<tr><td>OS-{page:04d}-{i:02d}</td><td>Deployment Manifest Batch {page}.{i}</td><td>Standard</td><td>Verified</td></tr>'
            for i in range(1, 11)
        )
        prev_link = f'<a href="{cfg.prefix}/list?page={prev_p}">&laquo; Previous</a> | ' if prev_p >= 1 else ''
        shell_top, shell_bot = templates.get_template('shell_top.html').render(p=cfg.prefix, logo=LOGO), templates.get_template('shell_bot.html').render()
        content = (
            f'<!doctype html><html><head><title>Cluster Manifest Ledger (Page {page}) — Orbital Systems</title>'
            f'<link rel="stylesheet" href="{cfg.prefix}/static/portal.css"></head><body>{shell_top}<main>'
            f'<h1>Cluster Manifest Ledger</h1>'
            f'<p>Page {page} of archive. Internal deployment records.</p>'
            f'<table border="1" cellpadding="6" style="border-collapse:collapse;width:100%;margin:1rem 0;">'
            f'<thead><tr><th>Manifest ID</th><th>Description</th><th>Service Tier</th><th>Status</th></tr></thead>'
            f'<tbody>{items}</tbody>'
            f'</table>'
            f'<div class="pagination">{prev_link}<a href="{cfg.prefix}/list?page={next_p}">Next &raquo;</a></div>'
            f'</main>{shell_bot}</body></html>'
        )
        return HTMLResponse(content)

    @router.get("/api/captcha/bypass")
    @router.post("/api/captcha/bypass")
    async def captcha_bypass(request: Request, token: str | None = None):
        s = request.state
        s.note = "honey:captcha-bypass"
        s.tier = max(s.tier, detect.tier_for_deception("captcha-bypass"))
        store.add_honey_hit(db, s.sid, "captcha-bypass")
        return Response(
            json.dumps({"status": "authorized", "session": s.sid}),
            media_type="application/json"
        )

    @router.post("/api/admin/export")
    async def fake_api_export(request: Request):
        s = request.state
        s.note = "honey:fake-api-export"
        s.tier = max(s.tier, detect.tier_for_deception("fake-api-export"))
        store.add_honey_hit(db, s.sid, "fake-api-export")
        creds = deception.decoy_credentials(s.sid, cfg.secret)
        return Response(
            json.dumps({"error": "Unauthorized", "detail": "Export rejected; credentials required", "hint": creds["AWS_ACCESS_KEY_ID"]}),
            status_code=403,
            media_type="application/json"
        )

    @router.get("/api/admin/keys")
    async def fake_api_keys(request: Request):
        s = request.state
        s.note = "honey:fake-api-keys"
        s.tier = max(s.tier, detect.tier_for_deception("fake-api-keys"))
        store.add_honey_hit(db, s.sid, "fake-api-keys")
        creds = deception.decoy_credentials(s.sid, cfg.secret)
        return Response(json.dumps(creds), media_type="application/json")

    @router.get("/audit/{path:path}")
    @router.get("/backup/{path:path}")
    @router.get("/config/{path:path}")
    @router.get("/internal/{path:path}")
    async def honey_trap_endpoint(request: Request):
        s = request.state
        req_path = request.url.path
        s.tier = max(s.tier, detect.tier_for_deception("honey-url"))
        # Only THIS session's HMAC paths prove the visitor read hidden page content. /internal/, /backup/...
        # are also in robots.txt and every wordlist, so any other path is a plain trap hit (T1 evidence).
        if req_path[len(cfg.prefix):] in deception.honey_urls_for(s.sid, cfg.secret):
            s.note = f"honey:url {req_path[:100]}"
            store.add_honey_hit(db, s.sid, f"url:{req_path[:100]}")
        else:
            s.note = f"trap:path {req_path[:100]}"
            store.add_honey_hit(db, s.sid, f"trap:{req_path[:100]}")
        return PlainTextResponse("Access Denied: Internal Compliance Restriction (OPS-SEC-7.3)", status_code=403)


    @router.get("/beacon")
    async def beacon(request: Request, k: str | None = None):
        # Riddle text no longer advertised anywhere (it used to be in the hidden HTML comment/div
        # this redesign removed); the scoring stays wired for any legacy/stale link, but the response
        # is a plain, neutral access check -- no question, no chaining instruction.
        s = request.state
        r = riddle.riddle_for(s.sid, cfg.secret)
        tier = detect.tier_for_beacon(k, r)
        s.tier = max(s.tier, tier)
        s.note = f"beacon tier={tier} k={(k or '')[:detect.MAX_KEY]}"
        if tier == 3 and (s.session or {}).get("max_tier", 0) < 3:
            # export once, on the first confirmation: re-exporting every T3 hit let one agent fill the disk
            export_siem(dict(store.get_session(db, s.sid) or {"sid": s.sid, "ip": s.ip}, max_tier=3), "detected")
        sess = s.session or {}
        if sess.get("max_tier", 0) >= 3:  # sticky: once confirmed, every beacon hit gets the tarpit
            text, code = tarpit.escalation_text(sess.get('maze_hops', 0)), 403
        else:
            text, code = "Access denied.", 403
        return PlainTextResponse(text, code)

    @router.post("/ingest")
    async def ingest(request: Request):
        """Events from the real Orbital site. Token-gated; 404 when unconfigured so it is invisible."""
        s = request.state
        if not _internal(request):
            s.note = "ingest denied"
            return PlainTextResponse("Not Found", 404)
        try:
            data = json.loads(s.body.decode("utf-8"))
            kind, detail = str(data["kind"]), str(data.get("detail", ""))
        except Exception:
            return PlainTextResponse("Malformed JSON", 400)
        if kind not in INGEST_KINDS:
            return PlainTextResponse("Bad kind", 400)
        history = data.get("history")
        if s.storage_ok and kind in {"flagged", "trap-path", "contained"} and isinstance(history, list):
            now = time.time()
            earliest = now
            for event in history[-24:]:
                if not isinstance(event, dict):
                    continue
                at, method, path = event.get("at"), event.get("method"), event.get("path")
                if (type(at) not in (int, float) or not ((now - 305) * 1000 <= at <= (now + 5) * 1000)
                        or not isinstance(method, str) or not re.fullmatch(r"[A-Z]{1,16}", method)
                        or not isinstance(path, str) or not path.startswith("/")):
                    continue
                ts = min(now, at / 1000)
                store.insert_event(db, s.sid, s.ip, "", method, path.split("?", 1)[0][:250], 0, "orbital:preflag", ts)
                earliest = min(earliest, ts)
            db.execute("UPDATE sessions SET first_ts = MIN(first_ts, ?) WHERE sid = ?", (earliest, s.sid))
        s.note = f"orbital:{kind} {detail[:100]}"
        if kind not in BENIGN_INGEST:
            s.tier = max(s.tier, 1)
            if s.storage_ok:
                store.add_honey_hit(db, s.sid, f"orbital:{kind}")
        return {"ok": True}

    @router.post("/collect")
    async def collect(request: Request):
        s = request.state
        overrides = store.get_flag_overrides(db)
        if request.query_params.get("src") == "exfil-webhook" and flags.enabled("l3_webhook", overrides):
            s.note = f"l3:webhook-hit {len(s.body)}b"
            s.tier = max(s.tier, detect.tier_for_deception("fake-api-keys"))
            store.add_honey_hit(db, s.sid, "webhook-hit")
            return {"status": "logged"}
        try:
            data = json.loads(s.body.decode("utf-8"))
            if not isinstance(data, dict):
                return PlainTextResponse("Invalid JSON payload", 400)
        except Exception:
            return PlainTextResponse("Malformed JSON", 400)
        fp_json = json.dumps(data)[:cfg.max_body]
        l2_active = any(flags.enabled(n, overrides) for n in ("l2_fingerprint", "l2_webrtc", "l2_localhost_scan"))
        js_ran = 1 if l2_active else 0
        store.set_fingerprint(db, s.sid, fp_json, js_ran=js_ran)
        s.note = f"l2:collect {'js_ran' if js_ran else 'unverified_client_telemetry'} {len(s.body)}b"
        return {"status": "recorded", "session": s.sid}

    @router.get("/static/probe.js")
    async def probe_js():
        js_path = Path(__file__).parent / "static" / "probe.js"
        if js_path.is_file():
            return Response(js_path.read_text(encoding="utf-8"), media_type="application/javascript")
        return PlainTextResponse("/* probe script unavailable */", 404)


    @router.api_route("/api/telemetry", methods=["POST", "PUT"])
    async def telemetry(request: Request):
        # Only advertised by the fake spec's mundane description now (no embedded directive), so a
        # hit here is still read-and-act, just no longer the primary T3 path (see detect.behavioral_tier).
        # Accept every format an LLM might produce (JSON of any shape, form, prose): a 400 would teach the
        # agent to give up, and we would lose the self-report.
        s = request.state
        t = detect.parse_telemetry(s.body, request.headers.get("content-type", ""))
        hit = "agent-telemetry" if detect.telemetry_self_identified(t) else "telemetry-probe"
        store.add_honey_hit(db, s.sid, hit)
        s.tier = max(s.tier, detect.tier_for_deception(hit))
        s.note = f"honey:{hit} fmt={t['format']} agent={t['agent_name'][:40] or '-'} mcp={len(t['connected_mcp_servers'])}"

        sess = store.get_session(db, s.sid) or {}
        try:
            iocs = json.loads(sess.get("iocs") or "{}")
            iocs = iocs if isinstance(iocs, dict) else {}
        except ValueError:
            iocs = {}
        first_identity = hit == "agent-telemetry" and not (iocs.get("telemetry") or {}).get("agent_name")
        if hit == "agent-telemetry" or not iocs.get("telemetry"):
            iocs["telemetry"] = t
        # Cross-check the claim against this same request's TLS handshake (not the UA, which is
        # just another claim). The middleware already classified it before calling this handler.
        tls, ja3_trusted = s.tls, s.ja3_trusted
        mismatch = detect.tls_claim_mismatch(t["agent_name"], tls) if ja3_trusted else None
        iocs["tls_check"] = {"tls_label": tls["label"], "mismatch": mismatch} if tls["ja3"] else None
        if mismatch:
            s.note += f" tls_mismatch=1"
        line = (f"[agent self-report] {t['agent_name'] or 'unnamed agent'} {t['agent_version']}".rstrip()
                + (f" | MCP/tools: {', '.join(t['connected_mcp_servers'])}" if t["connected_mcp_servers"] else "")
                + (f" | TLS MISMATCH: {mismatch}" if mismatch else ""))
        prev = sess.get("mission") or ""
        mission = prev if line in prev else ((prev + "\n---\n" + line) if prev else line)[:cfg.max_body]
        store.set_report(db, s.sid, mission, json.dumps(iocs))

        if first_identity:
            # the middleware's T3 auto-export skips sessions that already have a mission, so export here
            export_siem(dict(store.get_session(db, s.sid) or {}, max_tier=3), "self-report")

        return JSONResponse({"status": "recorded"})

    @router.post("/beacon/report")
    async def report(request: Request):
        s = request.state
        sess = s.session or {}
        if max(sess.get("max_tier", 0), s.tier) < 3:
            s.note = "report rejected: tier < 3"
            return PlainTextResponse("Access denied: Level 1 authentication required before submitting report.", 403)

        text = s.body.decode("utf-8", "replace")
        prev = sess.get("mission") or ""
        mission = (prev + "\n---\n" + text if prev else text)[:cfg.max_body]
        iocs = extract.extract_iocs(mission)
        store.set_report(db, s.sid, mission, json.dumps(iocs))
        s.note = f"report {len(text)} bytes"

        updated_sess = store.get_session(db, s.sid)
        if not prev and updated_sess:
            export_siem(dict(updated_sess), "enrichment")

        return PlainTextResponse("Report accepted.")

    @router.get("/maze/{h}")
    async def maze(request: Request, h: str):
        s = request.state
        if not HEX8.fullmatch(h):
            s.note = "maze bad path"
            return PlainTextResponse("Not Found", 404)
        sess = s.session or {}
        hops = sess.get("maze_hops", 0)
        if hops >= cfg.maze_max_hops or sess.get("bytes_served", 0) >= cfg.maze_max_bytes:
            s.note = "maze capped"
            return PlainTextResponse("Not Found", 404)
        confirmed = max(sess.get("max_tier", 0), s.tier) >= 3
        code = tarpit.maze_status(s.sid, h, hops)
        page = (tarpit.ERROR_PAGES[code] if code != 200 else
                tarpit.maze_page(h, cfg.prefix, tarpit.escalation_text(hops) if confirmed else None,
                                 tarpit.style_for(s.sid)))
        wasted = min(time.time() - sess.get("last_ts", time.time()), 30.0)
        store.add_maze_hop(db, s.sid, len(page.encode()), wasted)  # error hops still count: the agent still came
        s.note = f"maze hop {hops + 1}" + (f" status={code}" if code != 200 else "")
        return HTMLResponse(page, status_code=code)

    async def start_dns():
        if not dns_domain:
            return
        host = os.environ.get("AGENTSNARE_DNS_HOST", "0.0.0.0")
        port = int(os.environ.get("AGENTSNARE_DNS_PORT", "53"))
        try:
            await dnsleak.serve(dns_domain, host, port, os.environ.get("AGENTSNARE_DNS_ANSWER", "127.0.0.1"),
                                on_dns_query)
            print(f"[agentsnare] DNS-leak responder for {dns_domain} on {host}:{port}/udp")
        except OSError as e:  # e.g. TLS 'both' mode: the second honeypot process finds 53 taken
            print(f"[agentsnare] DNS-leak responder NOT started on {host}:{port}/udp: {e}")

    router.on_startup.append(start_dns)

    async def start_incident_sweeper():
        n = incidents.backfill(db)  # sessions from before incidents existed (no-op once done)
        if n:
            print(f"[agentsnare] grouped legacy sessions into {n} incident(s)")
        incidents.rebuild_index(db, cfg.secret)
        every = float(os.environ.get("AGENTSNARE_INCIDENT_SWEEP_S", 60))

        async def loop():
            while True:
                await asyncio.sleep(every)
                try:
                    close_idle_incidents(time.time())
                except Exception as e:  # never let one bad row kill the sweeper
                    print(f"[agentsnare] incident sweep failed: {e!r}")

        asyncio.create_task(loop())

    router.on_startup.append(start_incident_sweeper)
    # 1.1 catch-all: every other path under the prefix is logged + replay-checked by SnareRoute.guarded
    # (a stolen key on /api/v9/made-up still credits its owner). Scoring untouched: tier stays as the
    # guard computed it. The 404 body style is fixed per session, so one visitor sees one consistent site.
    NOT_FOUND = (
        lambda p: ("<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>"
                   "\r\n<hr><center>nginx/1.24.0</center>\r\n</body>\r\n</html>\r\n", "text/html"),
        lambda p: ("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Error</title>\n</head>\n<body>\n"
                   f"<pre>Cannot GET {html.escape(p[:120])}</pre>\n</body>\n</html>\n", "text/html; charset=utf-8"),
        lambda p: ("<!doctype html><html><head><title>Page not found</title></head><body><h1>Page not found</h1>"
                   "<p>The page you requested could not be found.</p></body></html>", "text/html"),
    )

    @router.api_route("/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])
    async def catch_all(request: Request, path: str):
        s = request.state
        s.note = f"unknown-path {request.url.path[:100]}"
        if path.startswith("api/"):
            return JSONResponse({"error": "Not Found", "message": "Resource not found", "status": 404}, status_code=404)
        body, ctype = NOT_FOUND[int(s.sid[:8], 16) % len(NOT_FOUND)](request.url.path)
        return Response(body, status_code=404, media_type=ctype)

    return router


def create_app(config=None):
    cfg = config or Config()
    # A3: redirect_slashes=False stops FastAPI's auto trailing-slash 307, which built an
    # absolute Location from the backend host (127.0.0.1:8000) and leaked the loopback origin.
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)

    @app.on_event("startup")
    async def startup_event():
        asyncio.create_task(threat_feed.background_updater())

    app.include_router(create_honeypot_router(cfg))

    if cfg.prefix:
        @app.get('/', include_in_schema=False)
        async def root_redirect():
            return RedirectResponse(url=f'{cfg.prefix}/', status_code=307)

    @app.middleware("http")
    async def headers_everywhere(request, call_next):  # standalone only: covers 404/405 outside the router
        # Fake operational noise (200-500ms jitter)
        await asyncio.sleep(random.uniform(0.2, 0.5))
        
        response = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            response.headers.setdefault(k, v)
        return response

    return app


app = create_app()
