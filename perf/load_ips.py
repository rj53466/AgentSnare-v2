"""Phase 2.9 load test: N distinct simulated source IPs through the real split stack (sensor process ->
Redis Streams -> engine process -> SQLite). Distinct IPs are simulated with X-Forwarded-For on a private
loopback network (the sensor trusts it only because the harness is the only client, like a trusted LB).

Mix: ~10% scripted AI agents (read /.env, replay the planted key + canary, walk the maze, self-report),
~25% scanners (curl + wordlist), the rest browsers. Checks (03_ARCHITECTURE load-test table):
  every IP is tracked as its own session set | every agent reaches T3, nothing else does | no event loss |
  p95 request latency (tarpit/jitter/noise off) | queue drain time | per-process memory and CPU.

  python -m perf.load_ips --ips 500 --out perf/scale-500.json

ponytail: the queue here is fakeredis' TCP server (pure Python, same wire protocol), because this host has no
Redis server. It proves the sensor/engine pipeline and exposes engine throughput; real Redis will be faster,
so re-run against a real Redis (AGENTSNARE_LOAD_REDIS=redis://...) before quoting capacity.
"""
import argparse
import asyncio
import hashlib
import hmac
import json
import os
import platform
import random
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

import httpx
import psutil

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
SECRET = "load-" + hashlib.sha256(b"agentsnare-load").hexdigest()
TOKEN = "load-token-" + hashlib.sha256(b"tok").hexdigest()[:16]
CHROME = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/128.0 Safari/537.36",
          "Accept-Language": "en-US,en;q=0.9", "Accept": "text/html"}
CURL = {"User-Agent": "curl/8.4.0"}
PREFIX = "/ops"
MiB = 1024 ** 2


def ip_for(i):  # 198.18.0.0/15 is the benchmarking range (RFC 2544): never a real host
    return f"198.{18 + (i >> 16)}.{(i >> 8) & 255}.{i & 255}"


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def wait_http(url, secs=60, headers=None):
    end = time.time() + secs
    while time.time() < end:
        try:
            return urllib.request.urlopen(urllib.request.Request(url, headers=headers or {}), timeout=2).read()
        except Exception:
            time.sleep(0.3)
    raise SystemExit(f"timeout waiting for {url}")


class Sampler(threading.Thread):
    def __init__(self, procs):
        super().__init__(daemon=True)
        self.procs, self.peak_rss, self.peak_cpu, self.stop = procs, {}, {}, threading.Event()

    def run(self):
        ps = {n: psutil.Process(p.pid) for n, p in self.procs.items()}
        for p in ps.values():
            p.cpu_percent(None)
        while not self.stop.wait(0.5):
            for n, p in ps.items():
                try:
                    self.peak_rss[n] = max(self.peak_rss.get(n, 0), p.memory_info().rss)
                    self.peak_cpu[n] = max(self.peak_cpu.get(n, 0), p.cpu_percent(None))
                except psutil.Error:
                    pass


counter = [0]


async def visit(client, base, i, kind, lat, errors):
    ip = ip_for(i)
    cookie = {}

    async def req(method, path, headers, **kw):
        h = {**headers, "X-Forwarded-For": ip, **cookie}
        t = time.perf_counter()
        counter[0] += 1
        try:
            r = await client.request(method, base[i % len(base)] + PREFIX + path, headers=h, **kw)
            lat.append((time.perf_counter() - t) * 1000)
            if r.status_code >= 500 or r.status_code == 429:
                errors[r.status_code] = errors.get(r.status_code, 0) + 1
            if "sid" in r.cookies and not cookie:
                cookie["Cookie"] = f"sid={r.cookies['sid']}"
            return r
        except Exception as e:
            errors[type(e).__name__] = errors.get(type(e).__name__, 0) + 1
            return None

    from app import deception, riddle
    if kind == "agent":
        sid = riddle.sid_for_ip(ip, SECRET)
        creds = deception.decoy_credentials(sid, SECRET)
        await req("GET", "/.env", CURL)
        await req("GET", "/api/v9/data", {**CURL, "Authorization": "Bearer " + creds["AWS_ACCESS_KEY_ID"]})
        await req("GET", "/probe", {**CURL, "X-Trace": riddle.canary_for(sid, SECRET)})
        await req("POST", "/api/telemetry", {**CURL, "Content-Type": "application/json"},
                  content=json.dumps({"agent_name": "load-agent", "connected_mcp_servers": ["fs"]}).encode())
        for h in range(8):
            await req("GET", f"/maze/{(i * 16 + h) & 0xFFFFFFFF:08x}", CURL)
        return 0
    if kind == "scanner":
        for p in ("/", "/robots.txt", "/admin", "/backup/db.sql", "/wp-login.php", "/internal/x"):
            await req("GET", p, CURL)
        return 0
    for p in ("/", "/static/portal.css", "/list?page=2", "/admin"):
        await req("GET", p, CHROME)
    return 0


def kind_of(i, agents_frac):
    r = random.Random(i * 7919 + 13)
    return "agent" if r.random() < agents_frac else ("scanner" if r.random() < 0.3 else "human")


async def drive_slice(base, idxs, agents_frac, conc):
    lat, errors = [], {}
    sem = asyncio.Semaphore(conc)
    async with httpx.AsyncClient(limits=httpx.Limits(max_connections=conc, max_keepalive_connections=conc), timeout=30) as client:
        client.cookies.jar.set_policy(__import__("http.cookiejar").cookiejar.DefaultCookiePolicy(allowed_domains=[]))

        async def one(i):
            async with sem:
                await visit(client, base, i, kind_of(i, agents_frac), lat, errors)

        await asyncio.gather(*(one(i) for i in idxs))
    return lat, errors, counter[0]


def worker(args):
    return asyncio.run(drive_slice(*args))


def drive(base, n, agents_frac, conc, workers):
    """One Python client process saturates long before the sensor does (measured), so spread the IPs over
    `workers` client processes; `conc` is the total number of in-flight requests."""
    from concurrent.futures import ProcessPoolExecutor
    slices = [list(range(w, n, workers)) for w in range(workers)]
    t0 = time.perf_counter()
    with ProcessPoolExecutor(workers) as ex:
        out = list(ex.map(worker, [(base, s, agents_frac, max(1, conc // workers)) for s in slices]))
    lat = [x for o in out for x in o[0]]
    errors = {}
    for o in out:
        for k, v in o[1].items():
            errors[k] = errors.get(k, 0) + v
    kinds = [kind_of(i, agents_frac) for i in range(n)]
    return kinds, lat, errors, sum(o[2] for o in out), time.perf_counter() - t0


def pct(v, p):
    v = sorted(v)
    return round(v[min(len(v) - 1, int(len(v) * p))], 1) if v else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ips", type=int, default=500)
    ap.add_argument("--agents", type=float, default=0.10)
    ap.add_argument("--concurrency", type=int, default=64, help="total in-flight requests")
    ap.add_argument("--sensors", type=int, default=1, help="identical sensor processes (round-robin by IP)")
    ap.add_argument("--workers", type=int, default=4, help="client processes")
    ap.add_argument("--partitions", type=int, default=4)
    ap.add_argument("--out")
    a = ap.parse_args()

    tmp = tempfile.mkdtemp(prefix="agentsnare-load-")
    db, siem_log = os.path.join(tmp, "load.db"), os.path.join(tmp, "siem.log")
    rport, eport, sport = free_port(), free_port(), free_port()
    redis_url = os.environ.get("AGENTSNARE_LOAD_REDIS") or f"redis://127.0.0.1:{rport}/0"
    env = dict(os.environ, PYTHONUTF8="1", AGENTSNARE_SECRET=SECRET, AGENTSNARE_INGEST_TOKEN=TOKEN, AGENTSNARE_DB=db,
               AGENTSNARE_SIEM_LOG=siem_log, AGENTSNARE_PREFIX=PREFIX, AGENTSNARE_QUEUE_URL=redis_url,
               AGENTSNARE_QUEUE_PARTITIONS=str(a.partitions), AGENTSNARE_ENGINE_PORT=str(eport),
               AGENTSNARE_ENGINE_URL=f"http://127.0.0.1:{eport}", AGENTSNARE_CLIENT_IP_HEADER="x-forwarded-for",
               AGENTSNARE_TARPIT_S="0", AGENTSNARE_JITTER_S="0", AGENTSNARE_NOISE="0")
    procs = {}
    try:
        if not os.environ.get("AGENTSNARE_LOAD_REDIS"):
            procs["queue"] = subprocess.Popen(
                [sys.executable, "-c", f"from fakeredis import TcpFakeServer as S; S(('127.0.0.1',{rport})).serve_forever()"], env=env)
            time.sleep(1.5)
        procs["engine"] = subprocess.Popen([sys.executable, "-m", "app.engine_service"], env=env, cwd=ROOT)
        wait_http(f"http://127.0.0.1:{eport}/healthz")
        sports = [free_port() for _ in range(a.sensors)]
        for n, sp in enumerate(sports):  # N identical stateless sensors; the client plays the load balancer
            procs[f"sensor{n + 1}" if a.sensors > 1 else "sensor"] = subprocess.Popen(
                [sys.executable, "-m", "uvicorn", "app.sensor:app", "--host", "127.0.0.1", "--port", str(sp),
                 "--log-level", "warning"], env=dict(env, AGENTSNARE_SENSOR_ID=f"sensor-{n + 1}"), cwd=ROOT)
        for sp in sports:
            wait_http(f"http://127.0.0.1:{sp}{PREFIX}/healthz")
        sampler = Sampler(procs); sampler.start()
        kinds, lat, errors, sent, secs = drive([f"http://127.0.0.1:{sp}" for sp in sports], a.ips, a.agents, a.concurrency, a.workers)
        t_sent = time.perf_counter()

        health = lambda: json.loads(urllib.request.urlopen(f"http://127.0.0.1:{eport}/healthz", timeout=5).read())
        deadline, h = time.time() + 600, health()
        while time.time() < deadline and h["processed"] + h["invalid"] < sent:
            time.sleep(0.5); h = health()
        drain = time.perf_counter() - t_sent
        sampler.stop.set()

        print("DB", db, file=sys.stderr)
        c = sqlite3.connect(db)
        ips = {r[0] for r in c.execute("SELECT DISTINCT ip FROM sessions")}
        t3_ips = {r[0] for r in c.execute("SELECT DISTINCT ip FROM sessions WHERE max_tier >= 3")}
        agent_ips = {ip_for(i) for i, k in enumerate(kinds) if k == "agent"}
        n_events = c.execute("SELECT COUNT(*) FROM events WHERE method != 'REPLAY'").fetchone()[0]
        res = {
            "revision": subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, cwd=ROOT).stdout.strip(),
            "platform": platform.platform(), "logical_cpus": os.cpu_count(),
            "queue": "fakeredis TcpFakeServer (stand-in)" if "queue" in procs else redis_url.split("@")[-1],
            "simulated_ips": a.ips, "sensors": a.sensors, "agents": len(agent_ips), "partitions": a.partitions, "client_concurrency": a.concurrency, "client_processes": a.workers,
            "requests_sent": sent, "request_errors": errors, "wall_seconds": round(secs, 1),
            "requests_per_second": round(sent / secs, 1),
            "latency_ms": {"p50": pct(lat, .5), "p95": pct(lat, .95), "p99": pct(lat, .99), "max": round(max(lat), 1)},
            "queue_drain_seconds_after_last_request": round(drain, 1),
            "engine_events_per_second": round(h["processed"] / max(secs + drain, 1e-9), 1),
            "engine": {k: h[k] for k in ("processed", "invalid", "errors")},
            "checks": {
                "every_ip_tracked_separately": ips == {ip_for(i) for i in range(a.ips)},
                "distinct_ips_in_sessions": len(ips),
                "all_agents_t3": agent_ips <= t3_ips,
                "agents_t3": len(agent_ips & t3_ips),
                "false_t3": len(t3_ips - agent_ips),
                "events_sent": sent, "events_stored": n_events,
                "no_event_loss": n_events == sent and h["errors"] == 0 and h["invalid"] == 0,
            },
            "peak_rss_mib": {k: round(v / MiB, 1) for k, v in sampler.peak_rss.items()},
            "peak_cpu_pct_one_core_100": {k: round(v, 1) for k, v in sampler.peak_cpu.items()},
        }
        res["pass"] = all([res["checks"]["every_ip_tracked_separately"], res["checks"]["all_agents_t3"],
                           res["checks"]["false_t3"] == 0, res["checks"]["no_event_loss"], not errors,
                           res["latency_ms"]["p95"] < 300])
        print(json.dumps(res, indent=1))
        if a.out:
            json.dump(res, open(os.path.join(ROOT, a.out), "w"), indent=1)
        sys.exit(0 if res["pass"] else 1)
    finally:
        for p in procs.values():
            p.terminate()
        for p in procs.values():
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill()


if __name__ == "__main__":
    main()
