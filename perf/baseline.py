"""Measure the local Windows stack at fixed levels of concurrent new decoy sessions."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.client import HTTPConnection, HTTPSConnection
import json
import math
import os
from pathlib import Path
import platform
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time

import psutil


ROOT = Path(__file__).resolve().parents[1]
LEVELS = (1, 8, 16, 32, 64, 128, 256, 384, 512, 768, 1024)
MIB = 1024 ** 2


def request(path, i, context=None):
    start = time.perf_counter()
    try:
        if context is None:
            conn = HTTPConnection("127.0.0.1", 8000, timeout=5)
            block, host = divmod(i, 254)
            headers = {"X-Forwarded-For": f"198.18.{block}.{host + 1}"}
        else:
            conn = HTTPSConnection("127.0.0.1", 4001, context=context, timeout=5)
            headers = {"Accept-Language": "en-US"}
        with closing(conn):
            conn.request("GET", path, headers=headers)
            response = conn.getresponse()
            response.read()
        return (time.perf_counter() - start) * 1000, str(response.status)
    except OSError as exc:
        return (time.perf_counter() - start) * 1000, type(exc).__name__


def percentile(values, fraction):
    return round(sorted(values)[math.ceil(len(values) * fraction) - 1], 2) if values else None


def measure(process, path, concurrency, start_index, count, context=None):
    stopped = threading.Event()
    samples = []

    def sample():
        previous = {}
        last = time.monotonic()
        while not stopped.wait(0.1):
            now = time.monotonic()
            cpu = rss = 0
            current = {}
            for child in process.children(recursive=True):
                try:
                    times = child.cpu_times()
                    total = times.user + times.system
                    current[child.pid] = total
                    cpu += max(0, total - previous.get(child.pid, total))
                    rss += child.memory_info().rss
                except psutil.NoSuchProcess:
                    continue
            samples.append((cpu / (now - last) * 100, rss / MIB))
            previous, last = current, now

    monitor = threading.Thread(target=sample)
    monitor.start()
    begin = time.perf_counter()
    try:
        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            results = list(pool.map(lambda i: request(path, i, context), range(start_index, start_index + count)))
    finally:
        stopped.set()
        monitor.join()
    duration = time.perf_counter() - begin
    good = [latency for latency, result in results if result == "200"]
    errors = {}
    for _, result in results:
        if result != "200":
            errors[result] = errors.get(result, 0) + 1
    return {
        "concurrency": concurrency, "requests": count, "errors": errors,
        "successful_requests_per_second": round(len(good) / duration, 2),
        "p50_ms": percentile(good, 0.50), "p95_ms": percentile(good, 0.95),
        "peak_stack_cpu_pct_one_core_100": round(max((cpu for cpu, _ in samples), default=0), 2),
        "peak_stack_working_set_mib": round(max((rss for _, rss in samples), default=0), 2),
    }


def main():
    context = ssl.create_default_context(cafile=str(ROOT / "certs" / "cert.pem"))
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        state = Path(folder)
        db = state / "app.db"
        environment = dict(os.environ,
                           PATH=str(Path(sys.executable).parent) + os.pathsep + os.environ["PATH"],
                           AGENTSNARE_DB=str(db), AGENTSNARE_SIEM_LOG=str(state / "siem.log"),
                           ORBITAL_DB=str(state / "orbital.db"), AGENTSNARE_AUTH_FILE=str(state / "auth.json"),
                           AGENTSNARE_MFA_KEY_FILE=str(state / "mfa.key"), AGENTSNARE_TLS="off",
                           AGENTSNARE_PREFIX="/ops", AGENTSNARE_HP_HOST="127.0.0.1",
                           AGENTSNARE_DASH_HOST="127.0.0.1")
        environment.pop("SIEM_WEBHOOK", None)
        environment.pop("AGENTSNARE_DNS_DOMAIN", None)
        environment.pop("ORBITAL_DIR", None)
        with (state / "stack.log").open("w+", encoding="utf-8") as log:
            child = subprocess.Popen(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "run.ps1"],
                                     cwd=ROOT, env=environment, stdout=log, stderr=subprocess.STDOUT,
                                     creationflags=subprocess.CREATE_NO_WINDOW)
            try:
                for _ in range(45):
                    if child.poll() is not None:
                        raise RuntimeError("The local launcher exited before the benchmark")
                    if request("/ops/healthz", 0)[1] == "200" and request("/", 0, context)[1] == "200":
                        break
                    time.sleep(0.5)
                else:
                    raise RuntimeError("The local stack failed its readiness check")
                process = psutil.Process(child.pid)
                site = measure(process, "/", 1, 1, 24, context)
                if site["errors"]:
                    raise RuntimeError(f"Public TLS baseline failed: {site['errors']}")
                rounds = []
                start_index = 1
                for level in LEVELS:
                    count = max(24, level * 4)
                    run = measure(process, "/ops/", level, start_index, count)
                    rounds.append(run)
                    print(f"{level} concurrent: {run['p95_ms']} ms p95, errors={run['errors']}", flush=True)
                    start_index += count
                    if run["errors"]:
                        break
                with closing(sqlite3.connect(db)) as conn:
                    sessions = conn.execute("SELECT COUNT(*) FROM sessions WHERE ip LIKE '198.18.%'").fetchone()[0]
            except Exception:
                log.seek(0)
                print(log.read(), file=sys.stderr)
                raise
            finally:
                if child.poll() is None:
                    subprocess.run(["taskkill.exe", "/PID", str(child.pid), "/T", "/F"], capture_output=True)
                    child.wait(timeout=10)

    output = {
        "revision": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
        "platform": platform.platform(), "logical_cpus": psutil.cpu_count(),
        "host_memory_mib": round(psutil.virtual_memory().total / MIB, 2),
        "public_tls_demo_homepage": site,
        "new_decoy_session_timeout_seconds": 5,
        "new_decoy_sessions_loopback": rounds,
        "recorded_new_sessions": sessions,
        "highest_error_free_tested_concurrency": max((r["concurrency"] for r in rounds if not r["errors"]), default=0),
        "scope": "Local single-host lab. Capacity trials send unique synthetic source IPs directly to the scoring backend. "
                 "The public TLS measurement covers the Orbital homepage. CPU and memory cover the launcher descendants. "
                 "The highest tested level is a measured bound, not a production capacity claim.",
    }
    artifact = ROOT / "perf" / "baseline.json"
    artifact.write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")
    print("Saved perf/baseline.json")


if __name__ == "__main__":
    main()
