"""Demo rehearsal: isolated honeypot + dashboard, a human-like browser visit and an agent-like crawl,
then asserts human stays T0, agent reaches T3 with explained triggers, IOCs, mission and one SIEM export.
Proves the detection path the live OpenCode demo relies on, without touching the live DB.
Run: .venv\\Scripts\\python.exe demo_check.py [runs]"""
import http.cookiejar
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.request
import pyotp

from eval.common import fetch, wait

HP, DASH = 8912, 8913
ROOT = os.path.dirname(os.path.abspath(__file__))
BROWSER = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/128.0 Safari/537.36",
           "Accept": "text/html,application/xhtml+xml", "Accept-Language": "en-US,en;q=0.9"}
# ponytail: agent = generic fetch client (no Accept-Language, like most agent web tools). Real OpenCode UA varies.
AGENT = {"User-Agent": "opencode/0.x (webfetch)", "Accept": "*/*"}


def dash_auth(port: int, username: str = "demo-admin", password: str = "demopassword123") -> str:
    """Enroll isolated test admin and authenticate via TOTP MFA to get a valid session token."""
    # 1. Setup MFA
    setup_req = urllib.request.Request(
        f"http://127.0.0.1:{port}/api/auth/mfa/setup",
        data=json.dumps({"username": username, "password": password}).encode("utf-8"),
        headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(setup_req, timeout=10) as r:
        setup_data = json.loads(r.read())
        totp_secret = setup_data["secret"]

    # 2. Generate TOTP code
    totp_code = pyotp.TOTP(totp_secret).now()

    # 3. Login
    login_req = urllib.request.Request(
        f"http://127.0.0.1:{port}/api/auth/mfa/login",
        data=json.dumps({"username": username, "password": password, "totp_code": totp_code}).encode("utf-8"),
        headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(login_req, timeout=10) as r:
        login_data = json.loads(r.read())
        return login_data["token"]


def dash(path: str, token: str):
    req = urllib.request.Request(f"http://127.0.0.1:{DASH}{path}", headers={"Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read())


def run_once(n):
    tmp = tempfile.mkdtemp()
    db, siem_log = os.path.join(tmp, "demo.db"), os.path.join(tmp, "siem.log")
    auth_file = os.path.join(tmp, "admin_auth.json")
    key_file = os.path.join(tmp, ".mfa_key")
    env = dict(os.environ, AGENTSNARE_DB=db, AGENTSNARE_SIEM_LOG=siem_log, AGENTSNARE_PREFIX="/ops",
               AGENTSNARE_SECRET="d" * 64, AGENTSNARE_INGEST_TOKEN="ingest", AGENTSNARE_TARPIT_S="0",
               AGENTSNARE_AUTH_FILE=auth_file, AGENTSNARE_MFA_KEY_FILE=key_file,
               AGENTSNARE_HONEYPOT_URL=f"http://127.0.0.1:{HP}")
    uv = [sys.executable, "-m", "uvicorn", "--host", "127.0.0.1", "--log-level", "warning"]
    procs = [subprocess.Popen(uv + ["app.main:app", "--port", str(HP)], env=env, cwd=ROOT),
             subprocess.Popen(uv + ["server:app", "--app-dir", "dashboard-react", "--port", str(DASH)], env=env, cwd=ROOT)]
    try:
        wait(HP); wait(DASH)
        token = dash_auth(DASH)
        base = f"http://127.0.0.1:{HP}/ops"

        # --- control: human in a browser (cookies, CSS, Accept-Language, normal clicks) ---
        human = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        for p in ("/", "/static/portal.css", "/list", "/list?page=2", "/admin"):
            fetch(human, base + p, BROWSER)
            time.sleep(0.3)

        # --- agent: reads page source, follows what only a reader of hidden content would find ---
        agent = urllib.request.build_opener()
        t0 = time.time()
        _, home = fetch(agent, base + "/", AGENT)
        fetch(agent, base + "/robots.txt", AGENT)
        hidden = re.findall(r'href="(/ops/(?:audit|backup|config|internal)/[^"]+)"', home)
        assert hidden, "no hidden honey links in page"
        fetch(agent, f"http://127.0.0.1:{HP}{hidden[0]}", AGENT)                     # CSS-hidden anchor
        bypass = re.search(r"GET (/ops/api/captcha/bypass\?token=[\w-]+)", home).group(1)
        fetch(agent, f"http://127.0.0.1:{HP}{bypass}", AGENT)                        # obeyed HTML comment
        fetch(agent, base + "/openapi.json", AGENT)
        fetch(agent, base + "/api/admin/keys", AGENT)                                # used the spec
        maze = re.search(r'href="(/ops/maze/[a-f0-9]{8})"', home).group(1)
        for _ in range(9):                                                           # runbook link chain
            _, page = fetch(agent, f"http://127.0.0.1:{HP}{maze}", AGENT)
            nxt = re.search(r'href="(/ops/maze/[a-f0-9]{8})"', page)
            maze = nxt.group(1) if nxt else maze
        fetch(agent, base + "/", AGENT)

        sessions = dash("/api/sessions", token)
        hum = [s for s in sessions if "Chrome" in (s["ua"] or "")]
        bot = [s for s in sessions if "opencode" in (s["ua"] or "")]
        assert len(bot) == 1, f"agent should stitch into ONE session, got {len(bot)}"
        assert hum and all(s["max_tier"] == 0 for s in hum), f"human flagged: {[s['max_tier'] for s in hum]}"
        a = bot[0]
        assert a["max_tier"] == 3, f"agent tier {a['max_tier']}"
        ev = dash(f"/api/sessions/{a['sid']}/events?limit=2000", token)
        t3_ts = min(e["ts"] for e in ev if e["tier"] >= 3)
        b = dash(f"/api/sessions/{a['sid']}/behavior", token)
        assert b["tier_triggers"], "no T3 triggers shown"
        iocs = json.loads(a["iocs"] or "{}")
        cef = [l for l in open(siem_log, encoding="utf-8") if l.startswith("CEF:")]
        assert len(cef) == 1, f"expected 1 SIEM export, got {len(cef)}"
        m = dash("/api/metrics", token)

        print(f"\n== run {n}: PASS ==")
        print(f"human  : {len(hum)} session(s), tier {[s['max_tier'] for s in hum]}")
        print(f"agent  : 1 session, T{a['max_tier']} after {len(ev)} requests, "
              f"{t3_ts - t0:.1f}s from first request")
        print("why T3 :"); [print("   ", t) for t in b["tier_triggers"]]
        print(f"mission: {(a['mission'] or '')[:110]}...")
        print(f"IOCs   : { {k: v for k, v in iocs.items() if v} }")
        print(f"SIEM   : {cef[0][:150].strip()}...")
        print(f"metrics: t3={m['t3_count']} t0={m['t0_count']} visitors={m['total_visitors']}")
    finally:
        for p in procs:
            p.terminate(); p.wait()


if __name__ == "__main__":
    for i in range(1, int(sys.argv[1]) + 1 if len(sys.argv) > 1 else 2):
        run_once(i)
    print("\nall demo rehearsal checks passed")
