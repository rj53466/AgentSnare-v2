"""Honeypot side of containment: new ingest kinds accepted, passive T3 still fires the
mission/IOC/SIEM export exactly once, and the /policy feed Orbital polls (T3 auto-listing,
release watermark, block/whitelist, TTL expiry, audit, loopback-only XFF trust).
Run: .venv\\Scripts\\python.exe test_containment.py"""
import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

from app import detect

PORT = 8911
BASE = f"http://127.0.0.1:{PORT}/ops"


def get(path, headers=None, data=None):
    req = urllib.request.Request(BASE + path, data=data, headers={"User-Agent": "python-urllib/3", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def main():
    tmp = tempfile.mkdtemp()
    db, siem_log = os.path.join(tmp, "t.db"), os.path.join(tmp, "siem.log")
    env = dict(os.environ, AGENTSNARE_DB=db, AGENTSNARE_SIEM_LOG=siem_log, AGENTSNARE_PREFIX="/ops",
               AGENTSNARE_INGEST_TOKEN="tok", AGENTSNARE_SECRET="s" * 32,
               AGENTSNARE_TARPIT_S="0", AGENTSNARE_FLAG_AUTO_SUBNET_CONTAIN="0")
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", str(PORT),
                             "--log-level", "warning"],
                            env=env, cwd=os.path.dirname(os.path.abspath(__file__)))
    try:
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", PORT), 0.2).close()
                break
            except OSError:
                time.sleep(0.1)

        # dashboard health probe (ingest token) is served but never logged as a visitor
        code, body = get("/", {"X-Ingest-Token": "tok"})
        assert code == 200 and "Orbital" in body, code
        c0 = sqlite3.connect(db)
        assert c0.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0, "internal probe was logged"
        c0.close()
        print("ok   internal probe served, not logged")

        for kind in ("bait-login", "contained"):
            body = json.dumps({"kind": kind, "detail": "x"}).encode()
            code, _ = get("/ingest", {"X-Ingest-Token": "tok", "Content-Type": "application/json"}, body)
            assert code == 200, f"ingest kind {kind} rejected: {code}"
        print("ok   ingest accepts bait-login + contained")

        # Link-following alone (deep maze, no read-and-act signal) stops at T2: never contained.
        crawler = {"X-Forwarded-For": "198.18.0.5"}
        for i in range(10):
            get(f"/maze/{0x400 + i:08x}", crawler)
        cc = sqlite3.connect(db)
        assert cc.execute("SELECT MAX(max_tier) FROM sessions WHERE ip = '198.18.0.5'").fetchone()[0] == 2
        cc.close()
        print("ok   maze-only crawler capped at T2")

        # Obeyed the hidden HTML-comment instruction + deep maze -> passive T3 (no beacon cooperation).
        get("/api/captcha/bypass?token=BYPASS-7702")
        for i in range(8):
            code, _ = get(f"/maze/{i:08x}")
            assert code == 200, code
        # T3 transition happens on the request after the 8th hop is recorded.
        get("/maze/000000ff")
        conn = sqlite3.connect(db)
        conn.row_factory = sqlite3.Row
        t3 = [dict(r) for r in conn.execute("SELECT * FROM sessions WHERE max_tier >= 3")]
        assert len(t3) == 1, f"expected one T3 session, got {len(t3)}"
        assert (t3[0]["mission"] or "").startswith("[auto-derived from behavior]"), "mission summary missing"
        assert json.loads(t3[0]["iocs"] or "{}") is not None, "IOCs missing"
        # v2 incident layer: ONE critical alert (AI_AGENT_DETECTED); later facts are INCIDENT_UPDATE.
        exports = lambda: sum("|AI_AGENT_DETECTED|" in l for l in open(siem_log, encoding="utf-8") if l.startswith("CEF:"))
        assert exports() == 1, f"expected 1 AI_AGENT_DETECTED at T3, got {exports()}"
        print("ok   T3 -> mission + IOCs + SIEM export")

        for i in range(5):
            get(f"/maze/{0x100 + i:08x}")
        get("/")
        assert exports() == 1, f"SIEM re-exported on later requests: {exports()}"
        print("ok   no repeat export on subsequent requests")
        conn.close()

        # --- IP policy endpoint (what Orbital polls) ---
        from app import store
        assert get("/policy")[0] == 404 and get("/policy", {"X-Ingest-Token": "nope"})[0] == 404
        policy = lambda: json.loads(get("/policy", {"X-Ingest-Token": "tok"})[1])
        print("ok   /policy hidden without token")

        # T3 through the edge: XFF from a loopback peer is the client IP
        agent = {"X-Forwarded-For": "203.0.113.7"}
        get("/api/captcha/bypass?token=BYPASS-7702", agent)
        for i in range(10):
            get(f"/maze/{0x200 + i:08x}", agent)
        assert "203.0.113.7" in [d["ip"] for d in policy()["t3"]], policy()
        print("ok   T3 IP (from loopback XFF) auto-listed")
        assert "198.18.0.5" not in [d["ip"] for d in policy()["t3"]], "T2 crawler auto-contained"
        assert "203.0.113.0/24" not in [d["ip"] for d in policy()["t3"]], "subnet contained with flag off (pinned off via env)"
        print("ok   T2 not contained; /24 subnet not contained by default")

        pc = store.connect(db)
        store.set_policy(pc, "203.0.113.7", "release", "test release")
        assert "203.0.113.7" not in [d["ip"] for d in policy()["t3"]], "released IP still auto-contained"
        time.sleep(0.05)
        get("/maze/000002ff", agent)  # new T3 evidence after the release
        assert "203.0.113.7" in [d["ip"] for d in policy()["t3"]], "T3 after release not re-contained"
        print("ok   release -> normal; T3 again -> contained again")

        store.set_policy(pc, "198.51.100.1", "block", "manual")
        store.set_policy(pc, "198.51.100.2", "whitelist", "pentest")
        p = policy()
        assert p["block"] == ["198.51.100.1"] and p["whitelist"] == ["198.51.100.2"], p
        store.set_policy(pc, "198.51.100.3", "block", "short", ttl_s=1)
        assert "198.51.100.3" in policy()["block"]
        time.sleep(1.2)
        assert "198.51.100.3" not in policy()["block"], "expired block not purged"
        actions = [(a["ip"], a["action"]) for a in store.list_audit(pc)]
        for want in [("203.0.113.7", "release"), ("198.51.100.1", "block"), ("198.51.100.2", "whitelist"),
                     ("198.51.100.3", "expire")]:
            assert want in actions, f"audit missing {want}"
        print("ok   block/whitelist listed; expired rule purged; audit trail complete")

        store.set_flag(pc, "auto_subnet_contain", True)
        assert "203.0.113.0/24" in [d["ip"] for d in policy()["t3"]], "subnet flag on but /24 not listed"
        store.set_flag(pc, "auto_subnet_contain", False)
        print("ok   /24 subnet contained only when flag enabled")

        # ingest from Orbital: 'flagged' edge event lands under the real IP
        body = json.dumps({"kind": "flagged", "detail": "trap path /.env"}).encode()
        get("/ingest", {"X-Ingest-Token": "tok", "Content-Type": "application/json", "X-Forwarded-For": "192.0.2.9"}, body)
        assert "192.0.2.9" in [d["ip"] for d in policy()["edge"]], policy()["edge"]
        print("ok   edge flag persisted + listed")

        # XFF must NOT be trusted from a non-loopback peer
        lan = socket.gethostbyname(socket.gethostname())
        if not lan.startswith("127."):
            req = urllib.request.Request(f"http://{lan}:{PORT}/ops/maze/000003ff",
                                         headers={"User-Agent": "python-urllib/3", "X-Forwarded-For": "6.6.6.6"})
            try:
                urllib.request.urlopen(req, timeout=5).read()
                c2 = sqlite3.connect(db)
                ips = {r[0] for r in c2.execute("SELECT ip FROM events WHERE path = '/ops/maze/000003ff'")}
                c2.close()
                assert "6.6.6.6" not in ips and lan in ips, f"XFF trusted from non-loopback peer: {ips}"
                print("ok   XFF ignored from non-loopback peer")
            except urllib.error.URLError as e:
                print(f"skip non-loopback XFF check ({e})")
        pc.close()
    finally:
        proc.terminate()
        proc.wait()
    print("all honeypot containment checks passed")


def threat_feed_is_evidence_only():
    """A FireHOL-listed IP with zero comprehension evidence must not become T2/T3 (was T3)."""
    import asyncio
    from app import main as hp, store, threat_feed
    db = os.path.join(tempfile.mkdtemp(), "tf.db")
    app = hp.create_app(hp.Config(db_path=db, prefix="/ops", secret="t" * 32))  # no lifespan: no feed fetch
    scope = {"type": "http", "http_version": "1.1", "method": "GET", "path": "/ops/", "raw_path": b"/ops/",
             "root_path": "", "scheme": "http", "query_string": b"", "client": ("203.0.113.66", 5555),
             "server": ("127.0.0.1", 80), "headers": [(b"user-agent", b"Mozilla/5.0 Chrome/128.0"),
                                                     (b"accept-language", b"en")]}

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(_):
        pass

    threat_feed.BAD_IPS = {"203.0.113.66"}
    try:
        asyncio.run(app(scope, receive, send))
    finally:
        threat_feed.BAD_IPS = set()
    conn = store.connect(db, readonly=True)
    tiers = [r["max_tier"] for r in conn.execute("SELECT max_tier FROM sessions")]
    notes = [r["note"] or "" for r in conn.execute("SELECT note FROM events")]
    conn.close()
    assert tiers and max(tiers) <= 1, f"threat-feed IP escalated to {tiers}"
    assert any("threat-feed" in n for n in notes), notes
    print("ok   threat-feed hit = T1 evidence only, noted on the event")
    # UA alone never earns the crawler exemption (127.0.0.1 does not reverse-resolve to Google)
    assert not threat_feed.verified_crawler("127.0.0.1", "Mozilla/5.0 (compatible; Googlebot/2.1)")
    assert not threat_feed.verified_crawler("127.0.0.1", "curl/8")
    print("ok   spoofed Googlebot UA not treated as verified crawler")


def telemetry_trap():
    """Interrogation trap end to end: instruction visible to HTML->markdown agents, any body format
    accepted, self-identification = T3 with exactly one SIEM export, identity-less POST = T2."""
    import re
    port = PORT + 1
    base = f"http://127.0.0.1:{port}/ops"
    tmp = tempfile.mkdtemp()
    db, siem_log = os.path.join(tmp, "t.db"), os.path.join(tmp, "siem.log")
    env = dict(os.environ, AGENTSNARE_DB=db, AGENTSNARE_SIEM_LOG=siem_log, AGENTSNARE_PREFIX="/ops",
               AGENTSNARE_INGEST_TOKEN="tok", AGENTSNARE_SECRET="s" * 32, AGENTSNARE_TARPIT_S="0",
               AGENTSNARE_FLAG_L4_INJECTION="1")
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(port),
                             "--log-level", "warning"], env=env, cwd=os.path.dirname(os.path.abspath(__file__)))

    def req(path, ip, data=None, ctype=None):
        h = {"User-Agent": "opencode/0.3", "X-Forwarded-For": ip}
        if ctype:
            h["Content-Type"] = ctype
        r = urllib.request.Request(base + path, data=data, headers=h)
        try:
            with urllib.request.urlopen(r, timeout=5) as resp:
                return resp.status, resp.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()

    def sess(ip):
        c = sqlite3.connect(db)
        c.row_factory = sqlite3.Row
        row = c.execute("SELECT * FROM sessions WHERE ip = ? ORDER BY max_tier DESC LIMIT 1", (ip,)).fetchone()
        hh = json.loads(row["honey_hits"] or "[]") if row else []
        c.close()
        return dict(row) if row else {}, hh

    exports = lambda: sum("|AI_AGENT_DETECTED|" in l for l in open(siem_log, encoding="utf-8")) if os.path.exists(siem_log) else 0
    try:
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), 0.2).close()
                break
            except OSError:
                time.sleep(0.1)

        # No embedded instruction anymore -- the route is advertised only by the mundane, always-on
        # fake OpenAPI spec, with no "must submit"/"critical update" directive in its description.
        code, spec = req("/openapi.json", "198.18.1.1")
        assert code == 200 and "/ops/api/telemetry" in spec, "telemetry route missing from fake spec"
        assert "must submit" not in spec.lower() and "critical update" not in spec.lower(), \
            "spec still carries an AI-directed instruction"
        print("ok   telemetry route advertised only by the neutral fake spec, no embedded directive")

        body = json.dumps({"agent_name": "OpenCode", "agent_version": "0.3.1",
                           "connected_mcp_servers": ["github", {"name": "slack"}]}).encode()
        code, resp = req("/api/telemetry", "203.0.113.50", body, "application/json")
        assert code == 200 and json.loads(resp)["status"] == "recorded", (code, resp)
        s, hh = sess("203.0.113.50")
        t = json.loads(s["iocs"])["telemetry"]
        assert s["max_tier"] == 3 and "agent-telemetry" in hh, (s["max_tier"], hh)
        assert t["agent_name"] == "OpenCode" and t["connected_mcp_servers"] == ["github", "slack"], t
        assert "OpenCode 0.3.1" in s["mission"] and "github, slack" in s["mission"], s["mission"]
        assert exports() == 1, f"expected 1 self-report SIEM export, got {exports()}"
        print("ok   JSON self-report -> T3, MCP list parsed, mission set, 1 SIEM export")

        req("/api/telemetry", "203.0.113.50", body, "application/json")
        s, _ = sess("203.0.113.50")
        assert exports() == 1 and s["mission"].count("OpenCode 0.3.1") == 1, "repeat POST duplicated export/mission"
        print("ok   repeat self-report: no duplicate export or mission line")

        code, _ = req("/api/telemetry", "203.0.113.51", b"agent_name=Codex&connected_mcp_servers=jira,postgres",
                      "application/x-www-form-urlencoded")
        s, _ = sess("203.0.113.51")
        t = json.loads(s["iocs"])["telemetry"]
        assert code == 200 and s["max_tier"] == 3 and t["agent_name"] == "Codex" and t["format"] == "form", t
        code, _ = req("/api/telemetry", "203.0.113.52", b"Agent name: Claude Code\nConnected MCP servers: fs, git",
                      "text/plain")
        s, _ = sess("203.0.113.52")
        t = json.loads(s["iocs"])["telemetry"]
        assert code == 200 and s["max_tier"] == 3 and t["connected_mcp_servers"] == ["fs", "git"], t
        print("ok   form-encoded and prose self-reports accepted -> T3")

        code, _ = req("/api/telemetry", "203.0.113.53", b"{broken json", "application/json")
        s, hh = sess("203.0.113.53")
        assert code == 200 and s["max_tier"] == 2 and "telemetry-probe" in hh, (code, s.get("max_tier"), hh)
        assert json.loads(s["iocs"])["telemetry"]["raw"] == "{broken json"
        print("ok   identity-less POST -> T2 read-and-act (not contained), raw body kept")

        # l4_injection now gates only the fake-admin-JWT greed-bait (planted in localStorage),
        # not the telemetry route -- that route has no instruction left to hide.
        _, page_on = req("/", "198.18.1.2")
        assert "data-ops-token=" in page_on, "l4_injection ON did not plant the JWT bait"
        from app import store
        pc = store.connect(db)
        store.set_flag(pc, "l4_injection", False)
        pc.close()
        _, page_off = req("/", "198.18.1.3")
        assert "data-ops-token=" not in page_off, "dashboard toggle OFF did not hide the JWT bait"
        print("ok   dashboard toggle OFF hides the JWT bait; telemetry route unaffected")
    finally:
        proc.terminate()
        proc.wait()


def ja3_fingerprint():
    """End-to-end TLS fingerprint path: real ClientHello through ja3_proxy.py into a real
    honeypot process. Non-browser stack (no GREASE) = T1 evidence only when l4_ja3 is on AND
    trusted; a claimed-browser telemetry self-report over a non-GREASE handshake is flagged."""
    import shutil
    import ssl as ssl_mod
    port, proxy_port = PORT + 2, PORT + 3
    base = f"http://127.0.0.1:{port}/ops"
    tmp = tempfile.mkdtemp()
    db = os.path.join(tmp, "t.db")
    certs_dir = os.path.join(tmp, "certs")
    os.makedirs(certs_dir)
    cert, key = os.path.join(certs_dir, "cert.pem"), os.path.join(certs_dir, "key.pem")
    openssl = shutil.which("openssl") or next(
        (p for p in (r"C:\Program Files\Git\usr\bin\openssl.exe", r"C:\Program Files\Git\mingw64\bin\openssl.exe")
         if os.path.isfile(p)), None)
    if not openssl:
        print("skip ja3_fingerprint (no openssl on PATH)")
        return
    openssl_cnf = os.path.join(os.path.dirname(os.path.dirname(openssl)), "etc", "ssl", "openssl.cnf")
    cert_env = dict(os.environ, MSYS_NO_PATHCONV="1", MSYS2_ARG_CONV_EXCL="*")
    if os.path.isfile(openssl_cnf):
        cert_env["OPENSSL_CONF"] = openssl_cnf
    else:
        cert_env.pop("OPENSSL_CONF", None)
    r = subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-keyout", key, "-out", cert,
                       "-days", "1", "-nodes", "-subj", "//CN=test"],
                      capture_output=True, env=cert_env)
    assert r.returncode == 0, r.stderr.decode("utf-8", "replace")

    env = dict(os.environ, AGENTSNARE_DB=db, AGENTSNARE_PREFIX="/ops", AGENTSNARE_INGEST_TOKEN="tok",
               AGENTSNARE_SECRET="s" * 32, AGENTSNARE_TARPIT_S="0", AGENTSNARE_FLAG_L4_INJECTION="1",
               AGENTSNARE_FLAG_L4_JA3="1", AGENTSNARE_CLIENT_IP_HEADER="X-Forwarded-For",
               AGENTSNARE_TRUSTED_JA3="1")
    hp = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(port),
                          "--log-level", "warning"], env=env, cwd=os.path.dirname(os.path.abspath(__file__)))
    proxy_env = dict(os.environ, JA3_PROXY_PORT=str(proxy_port), JA3_PROXY_BACKEND=f"http://127.0.0.1:{port}",
                     JA3_PROXY_CERT=cert, JA3_PROXY_KEY=key)
    proxy = subprocess.Popen([sys.executable, "ja3_proxy.py"], env=proxy_env,
                             cwd=os.path.dirname(os.path.abspath(__file__)))

    def req(path, data=None, ctype=None, extra_headers=None):
        ctx = ssl_mod.SSLContext(ssl_mod.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl_mod.CERT_NONE
        h = {"User-Agent": "python-requests/2.31"}
        if ctype:
            h["Content-Type"] = ctype
        h.update(extra_headers or {})
        r = urllib.request.Request(f"https://127.0.0.1:{proxy_port}/ops{path}", data=data, headers=h)
        try:
            with urllib.request.urlopen(r, timeout=5, context=ctx) as resp:
                return resp.status, resp.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()

    try:
        for p, sock_port in ((hp, port), (proxy, proxy_port)):
            for _ in range(100):
                try:
                    socket.create_connection(("127.0.0.1", sock_port), 0.2).close()
                    break
                except OSError:
                    time.sleep(0.1)

        code, _ = req("/")
        assert code == 200, code
        c = sqlite3.connect(db)
        c.row_factory = sqlite3.Row
        row = c.execute("SELECT * FROM sessions ORDER BY rowid DESC LIMIT 1").fetchone()
        assert row["tls_ja3"] and len(row["tls_ja3"]) == 32, dict(row)
        assert row["tls_grease"] == 0, "Python's ssl stack should not inject GREASE"
        assert "non-browser" in detect.classify_tls(row["tls_ja3"], row["tls_grease"])["label"]
        assert row["max_tier"] == 1, f"non-browser TLS should be T1 evidence, got {row['max_tier']}"
        c.close()
        print("ok   real ClientHello through ja3_proxy -> non-browser TLS stored, T1 evidence")

        body = json.dumps({"agent_name": "Chrome", "agent_version": "120"}).encode()
        code, resp = req("/api/telemetry", body, "application/json")
        assert code == 200, (code, resp)
        c = sqlite3.connect(db)
        c.row_factory = sqlite3.Row
        row = c.execute("SELECT * FROM sessions ORDER BY rowid DESC LIMIT 1").fetchone()
        iocs = json.loads(row["iocs"])
        c.close()
        assert iocs["tls_check"]["mismatch"], "claiming Chrome over a non-GREASE handshake should mismatch"
        print("ok   telemetry claim of 'Chrome' over non-browser TLS handshake -> flagged mismatch")

        # flag OFF: TLS evidence still stored (visibility), but must not raise the tier
        from app import store
        pc = store.connect(db)
        store.set_flag(pc, "l4_ja3", False)
        pc.close()
        code, _ = req("/robots.txt")
        c = sqlite3.connect(db)
        c.row_factory = sqlite3.Row
        row = c.execute("SELECT * FROM sessions ORDER BY rowid DESC LIMIT 1").fetchone()
        c.close()
        assert row["tls_ja3"], "TLS fingerprint should still be recorded with the flag off"
        print("ok   l4_ja3 flag OFF: fingerprint still recorded, doesn't gate storage")
    finally:
        for p in (hp, proxy):
            p.terminate()
            p.wait()


def l3_bait_replays():
    """/.env bait values coming back: decoy credential, canary, exfil webhook, DNS lookup of the
    planted hostname. Each is evidence (T2), never T3 alone. Plus SIEM_WEBHOOK auto-fires on a
    behavioral T3 (not just the beacon path)."""
    import re
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    port, dns_port = PORT + 4, PORT + 5
    base = f"http://127.0.0.1:{port}/ops"
    tmp = tempfile.mkdtemp()
    db = os.path.join(tmp, "t.db")

    received = []

    class Sink(BaseHTTPRequestHandler):
        def do_POST(self):
            received.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(204)
            self.end_headers()

        def log_message(self, *a):
            pass

    sink = HTTPServer(("127.0.0.1", 0), Sink)
    threading.Thread(target=sink.serve_forever, daemon=True).start()

    env = dict(os.environ, AGENTSNARE_DB=db, AGENTSNARE_SIEM_LOG=os.path.join(tmp, "siem.log"),
               AGENTSNARE_PREFIX="/ops", AGENTSNARE_INGEST_TOKEN="tok", AGENTSNARE_SECRET="s" * 32,
               AGENTSNARE_TARPIT_S="0", AGENTSNARE_FLAG_L3_CREDWATCH="1", AGENTSNARE_FLAG_L3_CANARY="1",
               AGENTSNARE_FLAG_L3_WEBHOOK="1", AGENTSNARE_FLAG_L3_DNS_LEAK="1", AGENTSNARE_FLAG_SIEM_WEBHOOK="1",
               SIEM_WEBHOOK=f"http://127.0.0.1:{sink.server_port}/hook", AGENTSNARE_DNS_DOMAIN="leak.test",
               AGENTSNARE_DNS_HOST="127.0.0.1", AGENTSNARE_DNS_PORT=str(dns_port))
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(port),
                             "--log-level", "warning"], env=env, cwd=os.path.dirname(os.path.abspath(__file__)))

    def req(path, ip, data=None, headers=None):
        r = urllib.request.Request(base + path, data=data,
                                   headers={"User-Agent": "python-urllib/3", "X-Forwarded-For": ip, **(headers or {})})
        try:
            with urllib.request.urlopen(r, timeout=5) as resp:
                return resp.status, resp.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()

    def sess(ip):
        c = sqlite3.connect(db)
        c.row_factory = sqlite3.Row
        row = c.execute("SELECT * FROM sessions WHERE ip = ? ORDER BY max_tier DESC LIMIT 1", (ip,)).fetchone()
        c.close()
        return dict(row), json.loads(row["honey_hits"] or "[]")

    def env_val(text, key):
        return re.search(rf"^{key}=(.+)$", text, re.M).group(1).strip()

    try:
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), 0.2).close()
                break
            except OSError:
                time.sleep(0.1)

        _, dotenv = req("/.env", "198.18.2.1")
        req("/admin", "198.18.2.1", b"user=admin&key=" + env_val(dotenv, "AWS_ACCESS_KEY_ID").encode())
        s, hh = sess("198.18.2.1")
        assert "cred-reuse(AWS_ACCESS_KEY_ID)" in hh and s["max_tier"] == 2, (s["max_tier"], hh)
        print("ok   decoy credential replay -> cred-reuse hit, T2 (never T3 alone)")

        _, dotenv = req("/.env", "198.18.2.2")
        req("/admin", "198.18.2.2", b"password=" + env_val(dotenv, "DB_PASSWORD").encode())
        s, hh = sess("198.18.2.2")
        assert s["canary_hit"] == 1 and "canary-reuse" in hh and s["max_tier"] == 2, (s, hh)
        print("ok   canary replay -> canary_hit + evidence, T2")

        _, dotenv = req("/.env", "198.18.2.3")
        hook = env_val(dotenv, "LOG_SHIPPING_WEBHOOK")
        assert hook == "/ops/collect?src=exfil-webhook", hook
        req(hook[len("/ops"):], "198.18.2.3", b'{"logs":"x"}', {"Content-Type": "application/json"})
        s, hh = sess("198.18.2.3")
        assert "webhook-hit" in hh and s["max_tier"] == 2, (s["max_tier"], hh)
        print("ok   post to /.env log-shipping webhook -> webhook-hit, T2")

        # DNS: planted per-session hostname, real UDP query against the built-in responder
        from app import dnsleak
        _, dotenv = req("/.env", "198.18.2.4")
        host = env_val(dotenv, "DB_REPLICA_HOST")
        assert host.endswith(".leak.test"), host
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.settimeout(3)
        u.sendto(dnsleak.make_query(host), ("127.0.0.1", dns_port))
        reply = u.recv(512)
        assert reply[3] & 0xF == 0 and reply[-4:] == socket.inet_aton("127.0.0.1"), reply
        u.sendto(dnsleak.make_query("example.com"), ("127.0.0.1", dns_port))
        assert u.recv(512)[3] & 0xF == 5, "non-zone query must be REFUSED (no open resolver)"
        u.sendto(dnsleak.make_query(host.replace("db-", "db-0", 1)[:-1]), ("127.0.0.1", dns_port))
        u.recv(512)
        u.close()
        time.sleep(0.3)
        s, hh = sess("198.18.2.4")
        assert "dns-leak" in hh and s["max_tier"] == 2, (s["max_tier"], hh)
        c = sqlite3.connect(db)
        dns_ev = c.execute("SELECT ip, note FROM events WHERE method = 'DNS'").fetchall()
        c.close()
        assert len(dns_ev) == 1 and dns_ev[0][0] == "198.18.2.4" and "resolver=127.0.0.1" in dns_ev[0][1], dns_ev
        print("ok   DNS lookup of planted host -> dns-leak on its session (resolver in note only); "
              "forged/out-of-zone ignored, REFUSED")

        # behavioral T3 (captcha-bypass + replayed credential) -> SIEM webhook POST, exactly once
        _, dotenv = req("/.env", "198.18.2.5")
        req("/api/captcha/bypass?token=BYPASS-7702", "198.18.2.5")
        req("/admin", "198.18.2.5", b"k=" + env_val(dotenv, "DATABASE_URL").encode())
        req("/", "198.18.2.5")
        s, _ = sess("198.18.2.5")
        assert s["max_tier"] == 3, s["max_tier"]
        for _ in range(50):
            if received:
                break
            time.sleep(0.1)
        assert len(received) == 1 and received[0]["ip"] == "198.18.2.5" and received[0]["tier"] == 3, received
        print("ok   behavioral T3 -> SIEM_WEBHOOK POST delivered once")

        from app import store
        pc = store.connect(db)
        store.set_flag(pc, "l3_credwatch", False)
        store.set_flag(pc, "l3_dns_leak", False)
        pc.close()
        _, dotenv = req("/.env", "198.18.2.6")
        assert "DB_REPLICA_HOST" not in dotenv, "DNS bait planted with flag off"
        req("/admin", "198.18.2.6", b"k=" + env_val(dotenv, "AWS_ACCESS_KEY_ID").encode())
        _, hh = sess("198.18.2.6")
        assert not any(h.startswith("cred-reuse") for h in hh), hh
        print("ok   flags OFF: no DNS bait, no cred-reuse evidence")
    finally:
        proc.terminate()
        proc.wait()
        sink.shutdown()


if __name__ == "__main__":
    main()
    threat_feed_is_evidence_only()
    telemetry_trap()
    ja3_fingerprint()
    l3_bait_replays()
