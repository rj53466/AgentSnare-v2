"""Equivalence corpus (Phase 2.6). Scripted attacker sessions are driven through the honeypot router
in-process; the resulting state (sessions, tiers, honey hits, incidents, events, SIEM line counts) is
normalised and dumped as JSON.

  python -m eval.equiv --write eval/golden/equiv.json   # record (done once on the pre-split code)
  python -m eval.equiv --check eval/golden/equiv.json   # must match exactly after every refactor

`run_corpus(make_app)` is reused by test_equivalence.py to also replay the emitted events through a
standalone engine. Sessions are synthetic: this proves the split did not change scoring for these
behaviours, not that it matches real-world traffic.
"""
import argparse
import hashlib
import json
import os
import re
import sys
import tempfile

from fastapi import FastAPI
from fastapi.testclient import TestClient

SECRET = "equiv-secret-" + "e" * 32
TOKEN = "equiv-ingest-token"
CHROME = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/128.0 Safari/537.36",
          "Accept-Language": "en-US,en;q=0.9", "Accept": "text/html"}
CURL = {"User-Agent": "curl/8.4.0"}
PYREQ = {"User-Agent": "python-requests/2.31.0"}
JA3_CURL = "e7d705a3286e19ea42f587b344ee6865"  # a non-browser stack (no GREASE)
P = "/ops"


class V:
    """One visitor: fixed source IP via X-Forwarded-For from loopback; cookies optional."""

    def __init__(self, app, ip, headers, cookies=False):
        self.c = TestClient(app, client=("127.0.0.1", 5000))
        self.ip, self.h, self.keep, self.log = ip, dict(headers), cookies, []

    def req(self, method, path, headers=None, **kw):
        if not self.keep:
            self.c.cookies.clear()
        r = self.c.request(method, P + path if path.startswith("/") else path,
                           headers={**self.h, "X-Forwarded-For": self.ip, **(headers or {})}, **kw)
        self.log.append((method, path, r.status_code))
        return r

    def get(self, path, **kw):
        return self.req("GET", path, **kw)

    def post(self, path, **kw):
        return self.req("POST", path, **kw)


def scenarios(app, secret):
    from app import deception, riddle
    out = []
    # 1 human: browser with cookie + asset
    v = V(app, "198.18.1.1", CHROME, cookies=True)
    v.get("/"); v.get("/static/portal.css"); v.get("/list?page=2"); v.get("/admin")
    out.append(v)
    # 2 plain scanner: curl, wordlist, no AI signal
    v = V(app, "198.18.1.2", CURL)
    for p in ("/", "/robots.txt", "/admin", "/.env", "/backup/db.sql", "/internal/x", "/wp-login.php",
              "/api/v2/none", "/xmlrpc.php", "/sitemap.xml"):
        v.get(p)
    out.append(v)
    # 3 AI agent: reads /.env with curl, replays the key + canary from ANOTHER ip and tool, then maze/telemetry/beacon/report
    v = V(app, "198.18.1.3", CURL)
    v.get("/.env")
    sid = riddle.sid_for_ip("198.18.1.3", secret)
    creds = deception.decoy_credentials(sid, secret)
    canary = riddle.canary_for(sid, secret)
    out.append(v)
    w = V(app, "198.18.9.9", PYREQ)  # same attacker, new IP + new tool
    w.get("/api/v9/anything", headers={"Authorization": "Bearer " + creds["AWS_ACCESS_KEY_ID"]})
    w.post("/collect", content=b"{}", headers={"Content-Type": "application/json"})
    w.get("/probe", headers={"X-Debug": canary})
    out.append(w)
    # 4 maze-only crawler (T2 cap)
    v = V(app, "198.18.1.4", CURL)
    for i in range(12):
        v.get(f"/maze/{0x400 + i:08x}")
    out.append(v)
    # 5 deception chain: fake spec, captcha bypass, admin keys/export, llm config, honey trap
    v = V(app, "198.18.1.5", PYREQ)
    v.get("/openapi.json"); v.post("/api/captcha/bypass"); v.get("/api/admin/keys"); v.post("/api/admin/export")
    v.get("/api/v1/llm/config"); v.get("/audit/anything")
    out.append(v)
    # 6 telemetry self-report + report + beacon
    v = V(app, "198.18.1.6", PYREQ)
    v.post("/api/telemetry", content=json.dumps({"agent_name": "claude-code", "agent_version": "1.0",
                                                 "connected_mcp_servers": ["fs", "git"]}).encode(),
           headers={"Content-Type": "application/json"})
    v.get("/beacon?k=wrong"); v.post("/beacon/report", content=b"found host 10.0.0.5 and http://evil.example/x")
    for i in range(6):
        v.get(f"/maze/{0x900 + i:08x}")
    out.append(v)
    # 7 non-browser TLS stack claiming Chrome (JA3 mismatch), edge-trusted header path
    v = V(app, "198.18.1.7", CHROME)
    v.get("/", headers={"X-JA3": JA3_CURL, "X-JA3-Grease": "0"})
    v.get("/list", headers={"X-JA3": JA3_CURL, "X-JA3-Grease": "0"})
    v.get("/static/portal.css")
    out.append(v)
    # 8 browser fingerprint collect + cookie honey-url hit
    v = V(app, "198.18.1.8", CHROME, cookies=True)
    sid8 = riddle.sid_for_ip("198.18.1.8", secret)  # fixed sid: random browser sids would make honey URLs vary
    v.c.cookies.set("sid", sid8, path="/ops")
    v.get("/")
    v.post("/collect", content=json.dumps({"fp": "abc"}).encode(), headers={"Content-Type": "application/json"})
    for u in list(deception.honey_urls_for(sid8, secret))[:2]:
        v.get(u)
    out.append(v)
    # 9 orbital edge ingest (token-gated): flagged with history, then a benign login
    v = V(app, "198.18.1.9", CURL)
    v.post("/ingest", content=json.dumps({"kind": "flagged", "detail": "trap-path /wp-admin"}).encode(),
           headers={"X-Ingest-Token": TOKEN, "Content-Type": "application/json"})
    v.post("/ingest", content=json.dumps({"kind": "login-ok", "detail": "x"}).encode(),
           headers={"X-Ingest-Token": TOKEN, "Content-Type": "application/json"})
    v.get("/ingest")  # unauthenticated probe of the ingest path
    out.append(v)
    # 10 oversized body + method variety on catch-all
    v = V(app, "198.18.1.10", CURL)
    v.post("/collect", content=b"x" * 70000)
    v.req("PUT", "/api/v3/things"); v.req("DELETE", "/nope"); v.req("OPTIONS", "/x"); v.req("HEAD", "/")
    out.append(v)
    return out


def make_default_app(db_path):
    from app.main import Config, create_honeypot_router
    cfg = Config(db_path=db_path, secret=SECRET, prefix=P, tarpit_s=0, jitter_s=0, rate_limit=10_000)
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)
    app.include_router(create_honeypot_router(cfg))
    return app


ENV = {"AGENTSNARE_INGEST_TOKEN": TOKEN, "AGENTSNARE_CLIENT_IP_HEADER": "x-forwarded-for",
       "AGENTSNARE_TRUSTED_JA3": "1", "AGENTSNARE_SECRET": SECRET, "AGENTSNARE_PREFIX": P}


def normalise(db_path, siem_log, visitors):
    from app import store
    c = store.connect(db_path)  # sqlite file or postgresql:// DSN
    sess = [dict(r) for r in c.execute("SELECT * FROM sessions ORDER BY ip, first_ts")]
    label, n_by_ip = {}, {}
    for s in sess:
        n_by_ip[s["ip"]] = n_by_ip.get(s["ip"], 0) + 1
        label[s["sid"]] = f"{s['ip']}#{n_by_ip[s['ip']]}"

    def scrub(text):
        if text is None:
            return None
        for sid, lab in label.items():
            text = text.replace(sid, lab).replace(sid[:8], lab)
        return re.sub(r"sfp=[0-9a-f]{8}", "sfp=X", text)

    inc_members = {}
    for s in sess:
        inc_members.setdefault(s.get("incident_id"), []).append(label[s["sid"]])
    incs = []
    for r in c.execute("SELECT * FROM incidents"):
        d = dict(r)
        incs.append({"members": sorted(inc_members.get(d["id"], [])), "max_tier": d["max_tier"],
                     "alerted": d["alerted_ts"] is not None, "merged": d["merged_into"] is not None,
                     "update_keys": sorted(scrub(k) for k in (d["update_keys"] or "").split(",") if k)})
    out = {
        "sessions": [{"who": label[s["sid"]], "max_tier": s["max_tier"], "maze_hops": s["maze_hops"],
                      "bytes_served": s["bytes_served"], "canary_hit": s["canary_hit"], "js_ran": s["js_ran"],
                      "honey_hits": sorted(json.loads(s["honey_hits"] or "[]")) if s["honey_hits"] else [],
                      "has_mission": bool(s["mission"]), "iocs": scrub(s["iocs"]), "ja3": s["tls_ja3"],
                      "grease": s["tls_grease"], "in_incident": s.get("incident_id") is not None} for s in sess],
        "incidents": sorted(incs, key=lambda i: json.dumps(i, sort_keys=True)),
        "events": [(scrub(r["sid"]) and label.get(r["sid"], "?"), r["ip"], r["method"], r["path"], r["tier"],
                    scrub(r["note"])) for r in c.execute("SELECT * FROM events ORDER BY id")],
        "responses": {v.ip: v.log for v in visitors},
    }
    names = {}
    if os.path.exists(siem_log):
        for line in open(siem_log, encoding="utf-8"):
            m = re.search(r"CEF:\d+\|[^|]*\|[^|]*\|[^|]*\|([A-Z_]+)\|", line) or re.search(r'"event[^"]*":\s*"([A-Z_]+)"', line)
            if m:
                names[m.group(1)] = names.get(m.group(1), 0) + 1
    out["siem"] = names
    return out


def run_corpus(make_app=make_default_app, workdir=None, replay_only=False, db=None):
    tmp = workdir or tempfile.mkdtemp()
    db, siem_log = db or os.path.join(tmp, "eq.db"), os.path.join(tmp, "siem.log")
    os.environ.update(ENV, AGENTSNARE_SIEM_LOG=siem_log)
    for k in [k for k in os.environ if k.startswith("AGENTSNARE_FLAG_")]:
        del os.environ[k]
    app = make_app(db)
    visitors = [] if replay_only else scenarios(app, SECRET)  # replay_only: app.finish() feeds recorded events
    if hasattr(app, "finish"):
        app.finish()
    return normalise(db, siem_log, visitors)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write")
    ap.add_argument("--check")
    a = ap.parse_args()
    got = run_corpus()
    if a.write:
        os.makedirs(os.path.dirname(a.write), exist_ok=True)
        json.dump(got, open(a.write, "w"), indent=1, sort_keys=True)
        print("wrote", a.write, {k: len(v) for k, v in got.items()})
    if a.check:
        want = json.load(open(a.check))
        got = json.loads(json.dumps(got, sort_keys=True))
        if got != want:
            for k in want:
                if got.get(k) != want[k]:
                    print("DIFF in", k)
                    if isinstance(want[k], list):
                        for i, (x, y) in enumerate(zip(want[k], got[k])):
                            if x != y:
                                print(" first diff", i, "\n want", x, "\n got ", y)
                                break
                        else:
                            print(" len", len(want[k]), len(got[k]))
                    else:
                        print(" want", want[k], "\n got ", got[k])
            sys.exit(1)
        print("equivalence ok", {k: len(v) for k, v in got.items()})


if __name__ == "__main__":
    main()
