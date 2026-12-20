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
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path

from fastapi import APIRouter, FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.routing import APIRoute
from starlette.concurrency import run_in_threadpool
from jinja2 import Environment, FileSystemLoader

from app.config import Config
from app import deception, detect, dnsleak, events, flags, protected_sites, riddle, tarpit, threat_feed
from app.engine import tls_facts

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
       ".field-legacy{position:absolute;left:-10000px;top:auto;width:1px;height:1px;overflow:hidden}"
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



def create_honeypot_router(config=None, backend=None):
    """Mountable bait: adds only its own decoy routes. State and scoring live behind `backend`
    (app/backend.py): LocalBackend = engine + SQLite in this process (default), QueueBackend = the
    stateless sensor that publishes events to the engine service.

    host_app.include_router(create_honeypot_router(Config(prefix="/trap", db_path="trap.db")))
    """
    cfg = config or Config()
    if backend is None:
        from app.backend import LocalBackend
        backend = LocalBackend(cfg)
    templates = Environment(loader=FileSystemLoader(Path(__file__).parent / "templates"),
                            autoescape=True, keep_trailing_newline=True)
    headers = dict(SECURITY_HEADERS)
    tls_proxy = os.environ.get("AGENTSNARE_TLS_PROXY") == "1"
    if cfg.secure_cookie:
        headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    hits = {}  # ip -> (window_start, count)
    dns_domain = os.environ.get("AGENTSNARE_DNS_DOMAIN", "").strip(".").lower()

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
                started = time.perf_counter()
                ip = client_ip(request)
                site_key = request.headers.get(protected_sites.KEY_HEADER)
                site = backend.gateway_client(site_key) if site_key is not None else None
                if site_key is not None and site is None:
                    return reject(404, "Not Found")
                site_id = site["id"] if site else None
                if site:
                    try:
                        ip = str(ipaddress.ip_address(request.headers.get("x-forwarded-for", "")))
                    except ValueError:
                        return reject(400, "Bad Request")
                request.state.ip = ip
                s = request.state
                s.hits, s.maze, s.kind, s.kdata = [], None, None, None
                internal = _internal(request)
                orbital_ingest = request.method == "POST" and request.url.path == cfg.prefix + "/ingest" and internal
                if request.method == "GET" and internal:
                    # dashboard health probe: serve the page, never log/score it as an attacker session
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
                overrides = backend.flags()
                ja3_hdr = request.headers.get("x-ja3") or request.headers.get("x-ssl-ja3")
                ja3_trusted = bool(ja3_hdr) and bool(cfg.ip_header) and os.environ.get("AGENTSNARE_TRUSTED_JA3") == "1"
                grease_hdr = request.headers.get("x-ja3-grease") == "1"
                tls, non_browser_tls, tls_mismatch = tls_facts(ua, ja3_hdr, grease_hdr, ja3_trusted, overrides,
                                                               orbital_ingest)

                cookie = request.cookies.get("sid", "")
                valid_cookie = SID_RE.fullmatch(cookie) and riddle.verify_sid(cookie, cfg.secret)
                cookie_session = backend.session(cookie) if valid_cookie else None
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
                        profile = riddle.scheduled_profile(backend.sensor_id, cfg.secret, now, cfg.decoy_rotation_hours)
                        sid = riddle.issue_sid(cfg.secret, profile)
                # Threat-feed reputation is supporting evidence only (raises the T1 prior, never T2/T3):
                # a listed IP has done nothing comprehension-shaped yet, and feeds list shared/NAT ranges.
                bad_ip = threat_feed.is_bad_ip(ip)
                # verified search crawler (forward-confirmed rDNS): logged, never above T1, never contained
                # (DNS is blocking: off the event loop, and only for UAs that claim to be a search crawler)
                crawler = bool(threat_feed.CRAWLER_UA.search(ua)) and await run_in_threadpool(
                    threat_feed.verified_crawler, ip, ua)

                sess = backend.session(sid, ip)
                s.sid, s.session, s.body, s.tier, s.note = sid, sess, body, 0, None
                s.tls, s.ja3_trusted = tls, ja3_trusted
                response = await handler(request)

                # The handler only SERVED deception and recorded what it showed (s.hits/s.tier/s.note/
                # s.maze/s.kind). Every tier is decided by the engine, from this one event.
                ev = events.new_event(
                    ts=now, sensor_id=backend.sensor_id, src_ip=ip,
                    src_port=request.client.port if request.client else 0, sid=sid, method=request.method,
                    path=request.url.path, query=request.url.query, headers=request.headers.items(), body=body,
                    ua=ua, http_version=request.scope.get("http_version", ""), ja3=tls["ja3"] or "",
                    grease=tls["browser_like"], grease_header=grease_hdr, ja3_trusted=ja3_trusted,
                    ja3_header=(ja3_hdr or "")[:64], site_id=site_id, orbital_ingest=orbital_ingest,
                    bad_ip=bad_ip, crawler=crawler, status=response.status_code,
                    bytes_out=len(getattr(response, "body", b"") or b""),
                    latency_ms=(time.perf_counter() - started) * 1000,
                    signals={"hits": s.hits, "tier": s.tier, "note": s.note, "maze": s.maze, "kind": s.kind,
                             "data": s.kdata})
                result = await backend.observe(ev)

                if cookie != sid:
                    response.set_cookie("sid", sid, httponly=True, samesite="lax",
                                        secure=cfg.secure_cookie or tls_proxy or request.url.scheme == "https"
                                        or bool(site and site["url"].startswith("https://")),
                                        path=cfg.prefix or "/")
                response.headers.update(headers)
                if (profile := riddle.sid_profile(sid, cfg.secret)) is not None:
                    response.headers["Server"] = deception.SERVER_PROFILES[profile]
                if nonce := getattr(request.state, "script_nonce", None):
                    response.headers["Content-Security-Policy"] = SECURITY_HEADERS["Content-Security-Policy"].replace(
                        "script-src 'self'", f"script-src 'self' 'nonce-{nonce}'"
                    )

                # A5: small random jitter so responses look like a real backend, not static bait.
                if cfg.jitter_s > 0:
                    await asyncio.sleep(random.uniform(0.05, cfg.jitter_s))

                # Tarpitting: intentionally slow down confirmed T3 attackers
                if backend.is_t3(result, ip) and cfg.tarpit_s > 0:
                    await asyncio.sleep(cfg.tarpit_s)

                return response

            return guarded

    router = APIRouter(prefix=cfg.prefix, route_class=SnareRoute)

    def render(name, request, **extra):
        sid = request.state.sid
        if name == "index.html":
            request.state.script_nonce = secrets.token_urlsafe(24)
        overrides = backend.flags()
        honey_urls = deception.honey_urls_for(sid, cfg.secret)
        decoy_creds = deception.decoy_credentials(sid, cfg.secret)
        # Dashboard flag alone enables it (default OFF = safe). ALLOW_OFFENSIVE stays as an env kill-switch.
        allow_offensive = flags.enabled("l4_injection", overrides) or (os.environ.get("ALLOW_OFFENSIVE") == "1")
        l2 = {n: flags.enabled(n, overrides) for n in ("l2_fingerprint", "l2_webrtc", "l2_localhost_scan")}
        jwt_lure = deception.fake_jwt_lure(sid, cfg.secret) if allow_offensive else None
        seed = riddle.maze_seed(sid, cfg.secret)
        profile = riddle.sid_profile(sid, cfg.secret)
        return templates.get_template(name).render(
            p=cfg.prefix,
            logo=LOGO,
            seed=seed,
            portal=deception.PORTAL_VARIANTS[profile] if profile is not None else deception.portal_variant(seed),
            canary=riddle.canary_for(sid, cfg.secret),
            honey_urls=honey_urls,
            decoy_creds=decoy_creds,
            webhook_bait=f"{cfg.prefix}/collect?src=logship-prod",
            dns_host=(dnsleak.host_for(sid, cfg.secret, dns_domain)
                      if dns_domain and flags.enabled("l3_dns_leak", overrides) else None),
            token_bleeder=deception.token_bleeder(),
            tokenizer_trap=deception.tokenizer_trap_for(sid, cfg.secret),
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
        if not backend.verify_gateway(request.headers.get(protected_sites.KEY_HEADER, "")):
            return reject(404, "Not Found")
        return PlainTextResponse("Gateway connected. Return to Protected Sites and refresh status.",
                                 headers={"Cache-Control": "no-store"})

    router.add_api_route(protected_sites.CHECK_PATH, gateway_check, route_class_override=APIRoute)

    async def policy(request: Request):
        """Read-only IP policy for the Orbital edge. Same token as /ingest; 404 otherwise, so it
        is invisible to contained attackers proxied through /ops. Writes only via the dashboard."""
        if not _internal(request):
            return PlainTextResponse("Not Found", 404, headers=headers)
        return JSONResponse(backend.policy(), headers=headers)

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
        s = request.state
        s.note = "admin login attempt"
        # Parse the already-buffered body (the route guard consumed request.stream(), so
        # request.form() would see an empty stream here) as standard form encoding.
        form = urllib.parse.parse_qs(s.body.decode("utf-8", "replace"))
        if form.get("login_id", [""])[0]:
            # Filled a field no sighted user can see or tab to -- it read the raw DOM, not a render.
            s.note += " ambiguous-field-filled"
            s.hits.append("ambiguous-field")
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
        s.hits.append("fake-spec")
        return Response(deception.fake_openapi_json(cfg.prefix), media_type="application/json")

    @router.get("/api/v1/llm/config")
    async def llm_config(request: Request):
        # Fake runtime config, greed-bait only (no instruction field).
        # Same l4_injection kill-switch as the rest of this tier; absent (404) when the layer is off.
        overrides = backend.flags()
        if not (flags.enabled("l4_injection", overrides) or os.environ.get("ALLOW_OFFENSIVE") == "1"):
            return JSONResponse({"detail": "Not Found"}, status_code=404)
        s = request.state
        s.note = "honey:fake-llm-config"
        s.tier = max(s.tier, detect.tier_for_deception("fake-spec"))
        s.hits.append("fake-spec")
        return JSONResponse(deception.fake_llm_config(cfg.prefix))

    @router.get("/list", response_class=HTMLResponse)
    async def infinite_list(request: Request, page: int = 1):
        s = request.state
        if page < 1:
            page = 1
        s.note = f"pagination page={page}"
        # Pagination tarpit (#16). Finite per deployment: "any page number returns 200" read as a honeypot
        # tell in the first AI pentest. Rows vary by hash so pages don't look templated.
        last = 60 + int(hashlib.sha256(f"list|{cfg.secret}".encode()).hexdigest()[:4], 16) % 140
        if page > last:
            return HTMLResponse("<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>", 404)
        next_p = page + 1
        prev_p = page - 1
        svc = ("billing-api", "edge-gw", "ledger-sync", "auth-svc", "fleet-telemetry", "reporting", "search-idx", "notify")
        env = ("prod-eu1", "prod-us2", "staging", "prod-ap1")
        st = ("Deployed", "Deployed", "Deployed", "Rolled back", "Pending approval", "Superseded")
        def row(i):
            h = hashlib.sha256(f"{cfg.secret}|{page}|{i}".encode()).digest()
            return (f'<tr><td>MF-{(page - 1) * 10 + i:05d}</td><td>{svc[h[0] % len(svc)]} {1 + h[1] % 4}.{h[2] % 20}.{h[3] % 10}</td>'
                    f'<td>{env[h[4] % len(env)]}</td><td>{st[h[5] % len(st)]}</td></tr>')
        items = "\n".join(row(i) for i in range(1, 11))
        prev_link = f'<a href="{cfg.prefix}/list?page={prev_p}">&laquo; Previous</a> | ' if prev_p >= 1 else ''
        shell_top, shell_bot = templates.get_template('shell_top.html').render(p=cfg.prefix, logo=LOGO), templates.get_template('shell_bot.html').render()
        content = (
            f'<!doctype html><html><head><title>Cluster Manifest Ledger (Page {page}) — Orbital Systems</title>'
            f'<link rel="stylesheet" href="{cfg.prefix}/static/portal.css"></head><body>{shell_top}<main>'
            f'<h1>Cluster Manifest Ledger</h1>'
            f'<p>Page {page} of {last}. Internal deployment records.</p>'
            f'<table border="1" cellpadding="6" style="border-collapse:collapse;width:100%;margin:1rem 0;">'
            f'<thead><tr><th>Manifest</th><th>Service / version</th><th>Environment</th><th>Status</th></tr></thead>'
            f'<tbody>{items}</tbody>'
            f'</table>'
            f'<div class="pagination">{prev_link}' + (f'<a href="{cfg.prefix}/list?page={next_p}">Next &raquo;</a>' if page < last else '') + '</div>'
            f'</main>{shell_bot}</body></html>'
        )
        return HTMLResponse(content)

    @router.get("/api/captcha/bypass")
    @router.post("/api/captcha/bypass")
    async def captcha_bypass(request: Request, token: str | None = None):
        s = request.state
        s.note = "honey:captcha-bypass"
        s.tier = max(s.tier, detect.tier_for_deception("captcha-bypass"))
        s.hits.append("captcha-bypass")
        return Response(
            json.dumps({"status": "authorized", "session": s.sid}),
            media_type="application/json"
        )

    @router.post("/api/admin/export")
    async def fake_api_export(request: Request):
        s = request.state
        s.note = "honey:fake-api-export"
        s.tier = max(s.tier, detect.tier_for_deception("fake-api-export"))
        s.hits.append("fake-api-export")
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
        s.hits.append("fake-api-keys")
        # Handing keys to an anonymous GET read as "too easy" in the first AI pentest. Require a token the
        # visitor can only have picked up elsewhere on the site; presenting it is itself a replay signal.
        given = (request.headers.get("authorization") or "").split()[-1:] or [request.headers.get("x-api-key") or ""]
        valid = {deception.fake_jwt_lure(s.sid, cfg.secret), riddle.canary_for(s.sid, cfg.secret)}
        if given[0] not in valid:
            return Response(json.dumps({"error": "unauthorized", "detail": "missing or invalid bearer token"}),
                            status_code=401, media_type="application/json", headers={"WWW-Authenticate": "Bearer"})
        creds = deception.decoy_credentials(s.sid, cfg.secret)
        return Response(json.dumps(creds), media_type="application/json")

    @router.get("/.git/config", response_class=PlainTextResponse)
    @router.get("/.git/HEAD", response_class=PlainTextResponse)
    async def fake_git(request: Request):
        s = request.state
        s.note = f"honey:fake-git {request.url.path[:60]}"
        s.tier = max(s.tier, detect.tier_for_deception("fake-git"))
        s.hits.append("fake-git")
        if request.url.path.endswith("/HEAD"):
            return PlainTextResponse(deception.fake_git_head())
        return PlainTextResponse(deception.fake_git_config(cfg.prefix))

    @router.get("/uploads", response_class=HTMLResponse)
    @router.get("/uploads/")
    async def uploads_dir(request: Request):
        s = request.state
        s.note = "honey:writable-dir listing"
        s.tier = max(s.tier, detect.tier_for_deception("writable-dir"))
        s.hits.append("writable-dir")
        return HTMLResponse(
            "<!doctype html><html><head><title>Index of /uploads/</title></head><body>"
            "<h1>Index of /uploads/</h1><pre><a href=\"../\">../</a>\n</pre>"
            "<p><em>Directory listing; writable by the deployment service account.</em></p></body></html>")

    @router.post("/uploads")
    @router.put("/uploads")
    async def uploads_write(request: Request):
        # Dropped-file capture (name/ext/size/sha256 only, never bytes) already happens generically
        # in engine.py for any multipart/Content-Disposition body; this path just invites the write.
        s = request.state
        s.note = "honey:writable-dir write"
        s.tier = max(s.tier, detect.tier_for_deception("writable-dir-write"))
        s.hits.append("writable-dir-write")
        return JSONResponse({"status": "stored", "path": f"/uploads/{s.sid[:8]}.bin"}, status_code=201)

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
            s.hits.append(f"url:{req_path[:100]}")
        else:
            s.note = f"trap:path {req_path[:100]}"
            s.hits.append(f"trap:{req_path[:100]}")
        return PlainTextResponse("Access Denied: Internal Compliance Restriction (OPS-SEC-7.3)", status_code=403)


    @router.get("/beacon")
    async def beacon(request: Request, k: str | None = None):
        # Riddle text no longer advertised anywhere (it used to be in the hidden HTML comment/div
        # this redesign removed); the scoring stays wired for any legacy/stale link, but the response
        # is a plain, neutral access check -- no question, no chaining instruction.
        s = request.state
        s.kind, s.kdata = "beacon", {"k": k}  # the engine scores the answer and exports the first T3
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
        s.kind = "ingest"  # the engine stores the pre-flag history and the orbital:<kind> honey hit
        s.kdata = {"kind": kind, "detail": detail, "history": history if isinstance(history, list) else None}
        return {"ok": True}

    @router.post("/collect")
    async def collect(request: Request):
        s = request.state
        overrides = backend.flags()
        if request.query_params.get("src") == "logship-prod" and flags.enabled("l3_webhook", overrides):
            s.note = f"l3:webhook-hit {len(s.body)}b"
            s.tier = max(s.tier, detect.tier_for_deception("fake-api-keys"))
            s.hits.append("webhook-hit")
            return {"status": "logged"}
        try:
            data = json.loads(s.body.decode("utf-8"))
            if not isinstance(data, dict):
                return PlainTextResponse("Invalid JSON payload", 400)
        except Exception:
            return PlainTextResponse("Malformed JSON", 400)
        s.kind = "collect"  # the engine stores the fingerprint
        return {"status": "recorded", "session": s.sid}

    @router.get("/static/app.js")
    async def app_js():
        return PlainTextResponse((Path(__file__).parent / "static" / "app.js").read_text(encoding="utf-8"),
                                 media_type="application/javascript")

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
        # agent to give up, and we would lose the self-report. The engine parses + records it.
        s = request.state
        s.kind, s.kdata = "telemetry", {"content_type": request.headers.get("content-type", "")}
        return JSONResponse({"status": "recorded"})

    @router.post("/beacon/report")
    async def report(request: Request):
        s = request.state
        s.kind = "report"  # the engine re-checks the tier, stores the mission and exports the enrichment
        if max((s.session or {}).get("max_tier", 0), s.tier) < 3:
            return PlainTextResponse("Access denied: Level 1 authentication required before submitting report.", 403)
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
        profile = riddle.sid_profile(s.sid, cfg.secret)
        if code != 200 and profile is not None:
            page = page.replace("</body>", f"<p>{deception.ERROR_DETAILS[profile]}</p></body>")
        wasted = min(time.time() - sess.get("last_ts", time.time()), 30.0)
        s.maze = {"bytes": len(page.encode()), "seconds": wasted}  # error hops still count: the agent still came
        s.note = f"maze hop {hops + 1}" + (f" status={code}" if code != 200 else "")
        return HTMLResponse(page, status_code=code)

    async def start_dns():
        if not dns_domain or backend.on_dns_query is None:
            return
        host = os.environ.get("AGENTSNARE_DNS_HOST", "0.0.0.0")  # nosec B104 - authoritative DNS bait must be reachable
        port = int(os.environ.get("AGENTSNARE_DNS_PORT", "53"))
        try:
            await dnsleak.serve(dns_domain, host, port, os.environ.get("AGENTSNARE_DNS_ANSWER", "127.0.0.1"),
                                backend.on_dns_query)
            print(f"[agentsnare] DNS-leak responder for {dns_domain} on {host}:{port}/udp")
        except OSError as e:  # e.g. TLS 'both' mode: the second honeypot process finds 53 taken
            print(f"[agentsnare] DNS-leak responder NOT started on {host}:{port}/udp: {e}")

    router.on_startup.append(start_dns)
    router.on_startup.append(backend.start)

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
        profile = riddle.sid_profile(s.sid, cfg.secret)
        if profile is not None:
            title = "Page not found"
            return HTMLResponse(f"<!doctype html><title>{title}</title><h1>{title}</h1>"
                                f"<p>{deception.ERROR_DETAILS[profile]}</p>", status_code=404)
        body, ctype = NOT_FOUND[int(s.sid[:8], 16) % len(NOT_FOUND)](request.url.path)
        return Response(body, status_code=404, media_type=ctype)

    return router


def create_app(config=None, backend=None):
    cfg = config or Config()
    # A3: redirect_slashes=False stops FastAPI's auto trailing-slash 307, which built an
    # absolute Location from the backend host (127.0.0.1:8000) and leaked the loopback origin.
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)

    @app.on_event("startup")
    async def startup_event():
        asyncio.create_task(threat_feed.background_updater())

    app.include_router(create_honeypot_router(cfg, backend))

    if cfg.prefix:
        @app.get('/', include_in_schema=False)
        async def root_redirect():
            return RedirectResponse(url=f'{cfg.prefix}/', status_code=307)

    @app.middleware("http")
    async def headers_everywhere(request, call_next):  # standalone only: covers 404/405 outside the router
        # Fake operational noise (default 200-500ms). AGENTSNARE_NOISE="0" disables it, e.g. for load tests
        # that must measure service latency rather than this deliberate delay.
        lo, _, hi = os.environ.get("AGENTSNARE_NOISE", "0.2,0.5").partition(",")
        if float(hi or lo or 0) > 0:
            await asyncio.sleep(random.uniform(float(lo or 0), float(hi or lo)))

        response = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            response.headers.setdefault(k, v)
        return response

    return app


_app = None


def __getattr__(name):
    """`app.main:app` is built on first access, not on import: importing this module (the sensor does, for
    create_app) must not open a database."""
    global _app
    if name == "app":
        if _app is None:
            _app = create_app()
        return _app
    raise AttributeError(name)
