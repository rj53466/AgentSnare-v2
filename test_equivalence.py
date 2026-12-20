"""Phase 2.6 equivalence: the split engine must score exactly like the pre-split monolith.
  1. inline engine (single process)  == golden recorded on the pre-split code
  2. the events that run emitted, replayed through a FRESH standalone engine/DB == golden
  3. the thin sensor (queue, no DB) + engine worker consuming its events == golden (states; responses
     may differ only where the sensor lags the engine's verdict, listed in SENSOR_LAG)
Run: python test_equivalence.py"""
import json
import os
import tempfile

from fastapi import FastAPI

from app import backend as be, events, store
from app.config import Config
from app.engine import Engine
from app.engine_service import Worker
from app.eventq import MemoryQueue
from app.main import create_honeypot_router
from app.sensor import create_sensor_app
from eval import equiv

GOLD = json.load(open(os.path.join(os.path.dirname(__file__), "eval", "golden", "equiv.json")))
STATE = [k for k in GOLD if k != "responses"]


def cfg_for(db):
    return Config(db_path=db, secret=equiv.SECRET, prefix=equiv.P, tarpit_s=0, jitter_s=0, rate_limit=10_000)


def same(got, label, keys, lag=()):
    """lag: IPs whose maze byte tally may differ (sensor serves the plain maze page until the engine's T3
    verdict reaches its policy cache, so those pages are shorter)."""
    got = json.loads(json.dumps(got, sort_keys=True))
    strip = lambda rows: [{k: v for k, v in r.items() if not (k == "bytes_served" and r["who"].split("#")[0] in lag)} for r in rows]
    for k in keys:
        if k == "sessions":
            assert strip(got[k]) == strip(GOLD[k]), f"{label}: sessions differ"
            continue
        assert got[k] == GOLD[k], f"{label}: {k} differs\n want {GOLD[k]}\n got  {got[k]}"
    print(f"ok   {label}")


# 1 + 2: inline run, recording every event it emitted
captured = []


def inline_app(db):
    cfg = cfg_for(db)
    b = be.LocalBackend(cfg)
    orig = b.observe

    async def rec(ev):
        captured.append(json.loads(events.dumps(ev)))  # through the wire format, like the queue
        return await orig(ev)

    b.observe = rec
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)
    app.include_router(create_honeypot_router(cfg, b))
    return app


same(equiv.run_corpus(inline_app), "inline engine == pre-split golden", list(GOLD))
assert all(events.validate(e) for e in captured) and len(captured) >= 50, len(captured)
tmp = tempfile.mkdtemp()


def replay_app(db):
    cfg = cfg_for(db)
    eng = Engine(store.connect(db), cfg)
    app = FastAPI()
    app.finish = lambda: [eng.observe(e) for e in captured]
    return app


r = equiv.run_corpus(replay_app, replay_only=True)
same(r, "recorded events replayed through a fresh engine == golden", STATE)

# 3: sensor (no DB) -> queue -> engine worker
SENSOR_LAG = {"198.18.1.6"}  # report/beacon replies use the T3 policy cache, which the engine has not pushed yet
# one partition = global publish order. With several partitions a replay can be scored before its owner's
# first event (different workers); that cross-partition race is documented in reports/phase-2.md.
q = MemoryQueue(partitions=1)


def sensor_app(db):
    cfg = cfg_for(db)
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)
    backend = be.QueueBackend(cfg, q, sensor_id="sensor-test")
    app.include_router(create_honeypot_router(cfg, backend))
    assert not hasattr(backend, "db"), "sensor must not own a database"

    def finish():
        w = Worker(cfg, q, [0], db=store.connect(db))
        while w.step(block_ms=0):
            pass
        assert w.stats["invalid"] == 0 and w.stats["errors"] == 0, w.stats

    app.finish = finish
    return app


r = equiv.run_corpus(sensor_app, replay_only=False)
same(r, "sensor -> queue -> engine worker == golden", STATE, lag=SENSOR_LAG)
resp = json.loads(json.dumps(r["responses"]))
lag = {ip for ip in GOLD["responses"] if resp.get(ip) != GOLD["responses"][ip]}
assert lag <= SENSOR_LAG, f"sensor responses differ beyond the documented lag: {lag}"
print("ok   sensor replies identical to the monolith except", sorted(lag) or "none")
print("equivalence ok")
