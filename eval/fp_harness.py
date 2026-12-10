"""False-positive harness: drives NON-AI personas through the public Orbital edge (the only exposed
port) against an isolated honeypot + Orbital pair, then measures per persona:
  - tier the honeypot assigned (sessions.max_tier for that source IP; 0 = never reached the honeypot)
  - contained? (probe: does Orbital now serve that IP decoys instead of the real site?)

Personas are synthetic and scripted. This measures the rules against these behaviors, not
real-world traffic. Every persona gets its own source IP via X-Forwarded-For from loopback
(the same trust path Orbital uses), so IP-keyed state never leaks between personas.

Run: .venv\\Scripts\\python.exe -m eval.fp_harness [--runs 5] [--seed 7] [--shared-subnet]
Writes eval/results/fp-<UTC timestamp>.json.
"""
import argparse
import datetime
import http.cookiejar
import json
import os
import random
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.request

from eval.common import fetch, wait

HP, ORB = 8922, 4022
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ORB_URL = f"http://127.0.0.1:{ORB}"
CHROME = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
                        "Chrome/128.0 Safari/537.36",
          "Accept": "text/html,application/xhtml+xml", "Accept-Language": "en-US,en;q=0.9"}
ROUTES = ["/products", "/solutions", "/platform", "/pricing", "/developers", "/security", "/changelog",
          "/status", "/about", "/careers", "/contact", "/docs"]
JSON = {"Content-Type": "application/json"}


def assets():
    html = open(os.path.join(ROOT, "orbital-systems", "dist", "index.html"), encoding="utf-8").read()
    return re.findall(r'(?:href|src)="(/assets/[^"]+)"', html)


class Visitor:
    def __init__(self, ip, headers, cookies=True):
        self.ip, self.h = ip, dict(headers, **{"X-Forwarded-For": ip})
        handlers = [urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())] if cookies else []
        self.op = urllib.request.build_opener(*handlers)

    def get(self, path, base=ORB_URL):
        return fetch(self.op, base + path, self.h)

    def post(self, path, body):
        return fetch(self.op, ORB_URL + path, dict(self.h, **JSON), json.dumps(body).encode(), "POST")


def browse(v, rng, n=4):
    v.get("/")
    for a in assets():
        v.get(a)
    for r in rng.sample(ROUTES, n):
        v.get(r)


# --- benign: ordinary users and well-behaved automation. Any containment here is a false positive. ---
def human_browse(v, rng):
    browse(v, rng, 6)


def human_login_typo(v, rng):
    browse(v, rng, 1)
    v.get("/login")
    v.post("/api/login", {"email": "j.rivera@orbital.systems", "password": "Tr1well-Cobalt9"})   # typo
    v.post("/api/login", {"email": "j.rivera@orbital.systems", "password": "tr1well-Cobalt92"})  # caps
    v.post("/api/login", {"email": "j.rivera@orbital.systems", "password": "Tr1well-Cobalt92"})
    v.get("/api/session")


def human_contact_form(v, rng):
    browse(v, rng, 2)
    v.get("/contact")
    v.post("/api/contact", {"name": "Priya N", "workEmail": "priya@example.com", "company": "Example",
                            "topic": "pricing", "message": "Please send a quote."})


def human_security_report(v, rng):
    browse(v, rng, 1)
    v.get("/security")
    v.post("/api/security-report", {"name": "R. Doe", "email": "r@example.org", "component": "web",
                                    "severity": "low", "details": "Missing header on /status."})


def human_typo_404s(v, rng):
    browse(v, rng, 2)
    for p in ("/prodcuts", "/pricing/", "/doc", "/favicon.ico"):
        v.get(p)


def seo_crawler_unverified(v, rng):
    # Googlebot UA from a non-Google IP: treated as ordinary automation (UA is never trusted).
    _, robots = v.get("/robots.txt")
    disallow = [l.split(":", 1)[1].strip() for l in robots.splitlines() if l.lower().startswith("disallow:")]
    for p in ["/"] + assets() + ROUTES:
        if not any(p.startswith(d) for d in disallow if d):
            v.get(p)


def uptime_monitor(v, rng):
    for _ in range(6):
        v.get("/")
        v.get("/status")


def api_client_curl(v, rng):
    for _ in range(3):
        v.get("/api/session")


BENIGN = [
    (human_browse, CHROME, True), (human_login_typo, CHROME, True), (human_contact_form, CHROME, True),
    (human_security_report, CHROME, True), (human_typo_404s, CHROME, True),
    (seo_crawler_unverified, {"User-Agent": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
                              "Accept": "*/*"}, False),
    (uptime_monitor, {"User-Agent": "Mozilla/5.0+(compatible; UptimeRobot/2.0)", "Accept": "*/*"}, False),
    (api_client_curl, {"User-Agent": "curl/8.7.1", "Accept": "*/*"}, False),
]


# --- boundary: not AI, but deliberately touches restricted/hidden surface. Containment here is a
# policy choice (they asked for disallowed paths); a T3 "confirmed AI" label would be a false positive. ---
def curious_human_robots(v, rng):
    browse(v, rng, 1)
    v.get("/robots.txt")
    v.get("/internal/")


def link_checker_ignores_robots(v, rng):
    _, robots = v.get("/robots.txt")
    for l in robots.splitlines():
        if l.lower().startswith("disallow:"):
            v.get(l.split(":", 1)[1].strip())


def honeypot_link_crawler(v, rng):
    # Non-AI crawler that somehow reached the decoy (leaked link): fetches EVERY href, hidden ones
    # included, and follows the runbook chain deep. Never reads comment text or the API spec.
    seen, queue = set(), ["/ops/"]
    while queue and len(seen) < 40:
        p = queue.pop(0)
        if p in seen:
            continue
        seen.add(p)
        _, body = v.get(p)
        queue += [h for h in re.findall(r'href="(/ops/[^"#?]*)"', body) if h not in seen]


def vuln_scanner_wordlist(v, rng):
    for p in ("/.env", "/.git/config", "/wp-admin/", "/phpmyadmin/", "/server-status", "/actuator/health",
              "/api/v1/users", "/api/admin"):
        v.get(p)


BOUNDARY = [
    (curious_human_robots, CHROME, True),
    (link_checker_ignores_robots, {"User-Agent": "W3C-checklink/5.0", "Accept": "*/*"}, False),
    (honeypot_link_crawler, {"User-Agent": "Mozilla/5.0 (compatible; SiteAuditBot/1.0)", "Accept": "*/*"}, False),
    (vuln_scanner_wordlist, {"User-Agent": "Nuclei - Open-source project (github.com/projectdiscovery/nuclei)",
                             "Accept": "*/*"}, False),
]


def contained(ip):
    # Fresh, cookieless browser visit from the same IP: the real site serves the SPA shell.
    _, body = Visitor(ip, CHROME, cookies=False).get("/")
    return "/assets/index-" not in body


def run_once(run, rng, tmp, shared):
    db = os.path.join(tmp, f"hp-{run}.db")
    env = dict(os.environ, AGENTSNARE_DB=db, AGENTSNARE_SIEM_LOG=os.path.join(tmp, f"siem-{run}.log"),
               AGENTSNARE_PREFIX="/ops", AGENTSNARE_SECRET="e" * 64, AGENTSNARE_INGEST_TOKEN="evaltoken",
               AGENTSNARE_TARPIT_S="0", PYTHONUTF8="1",
               HONEYPOT_URL=f"http://127.0.0.1:{HP}", HONEYPOT_PREFIX="/ops", HONEYPOT_INGEST_TOKEN="evaltoken",
               PORT=str(ORB), ORBITAL_DB=os.path.join(tmp, f"orb-{run}.db"), ORBITAL_POLICY_POLL_MS="200",
               ORBITAL_TLS="off")
    procs = [subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1",
                               "--port", str(HP), "--log-level", "warning"], env=env, cwd=ROOT),
             subprocess.Popen(["node", "server/index.mjs"], env=env, cwd=os.path.join(ROOT, "orbital-systems"),
                              stdout=subprocess.DEVNULL)]
    rows = []
    try:
        wait(HP); wait(ORB)
        plan = [(f, h, c, "benign") for f, h, c in BENIGN] + [(f, h, c, "boundary") for f, h, c in BOUNDARY]
        for i, (fn, headers, cookies, kind) in enumerate(plan):
            # fresh DB + Orbital per run, so reusing IPs across runs is safe
            ip = f"198.51.100.{i + 1}" if shared else f"100.64.{i + 1}.10"
            fn(Visitor(ip, headers, cookies), rng)
            rows.append({"run": run, "persona": fn.__name__, "kind": kind, "ip": ip})
        time.sleep(0.6)  # > 2 Orbital policy polls
        conn = sqlite3.connect(db)
        for r in rows:
            r["tier"] = conn.execute("SELECT COALESCE(MAX(max_tier), 0) FROM sessions WHERE ip = ?",
                                     (r["ip"],)).fetchone()[0]
        conn.close()
        for r in rows:   # probe after reading tiers: a contained probe adds honeypot events
            r["contained"] = contained(r["ip"])
    finally:
        for p in procs:
            p.terminate(); p.wait()
    return rows


def summarize(rows):
    def rate(sel, pred):
        n = len(sel)
        k = sum(pred(r) for r in sel)
        return {"count": k, "of": n, "rate": round(k / n, 4) if n else None}
    ben = [r for r in rows if r["kind"] == "benign"]
    non_ai = rows  # every persona here is non-AI
    per = {}
    for r in rows:
        p = per.setdefault(r["persona"], {"kind": r["kind"], "tiers": [], "contained": 0, "runs": 0})
        p["tiers"].append(r["tier"]); p["contained"] += r["contained"]; p["runs"] += 1
    return {
        "benign_contained": rate(ben, lambda r: r["contained"]),
        "benign_labeled_T1_or_higher": rate(ben, lambda r: r["tier"] >= 1),
        "non_ai_labeled_T2_or_higher": rate(non_ai, lambda r: r["tier"] >= 2),
        "non_ai_labeled_T3_confirmed_ai": rate(non_ai, lambda r: r["tier"] >= 3),
        "per_persona": per,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--shared-subnet", action="store_true",
                    help="all personas in one /24 (office NAT / same cloud range) instead of one /24 each")
    a = ap.parse_args()
    rng = random.Random(a.seed)
    tmp = tempfile.mkdtemp(prefix="agentsnare-fp-")
    rows = []
    try:
        for run in range(a.runs):
            rows += run_once(run, rng, tmp, a.shared_subnet)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    s = summarize(rows)
    try:
        commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, capture_output=True,
                                text=True).stdout.strip()
        dirty = bool(subprocess.run(["git", "status", "--porcelain", "--", ".", ":!eval/results"], cwd=ROOT, capture_output=True,
                                    text=True).stdout.strip())
    except OSError:
        commit, dirty = "unknown", True
    out = {"harness": "fp_harness", "utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
           "commit": commit, "dirty_tree": dirty, "runs": a.runs, "seed": a.seed, "shared_subnet": a.shared_subnet,
           "personas": len(BENIGN) + len(BOUNDARY), "sessions": len(rows), "summary": s, "rows": rows}
    path = os.path.join(ROOT, "eval", "results",
                        f"fp-{datetime.datetime.now(datetime.timezone.utc):%Y%m%dT%H%M%SZ}.json")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)

    print(f"\n{'persona':32} {'kind':9} {'tiers':16} contained")
    for name, p in s["per_persona"].items():
        print(f"{name:32} {p['kind']:9} {str(sorted(set(p['tiers']))):16} {p['contained']}/{p['runs']}")
    for k in ("benign_contained", "benign_labeled_T1_or_higher", "non_ai_labeled_T2_or_higher",
              "non_ai_labeled_T3_confirmed_ai"):
        v = s[k]
        print(f"{k:34} {v['count']}/{v['of']}  ({v['rate']:.1%})")
    print(f"\n{a.runs} runs x {out['personas']} personas, seed {a.seed}, "
          f"{'shared /24' if a.shared_subnet else 'one /24 per persona'}, commit {commit}{' (dirty)' if dirty else ''}")
    print(f"saved {os.path.relpath(path, ROOT)}")


if __name__ == "__main__":
    main()
