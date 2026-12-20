"""Engine service (Phase 2.4): consumes schema-v1 events from the queue and runs the scoring Engine.
Also serves the sensors' policy feed (GET /policy, ETag, token-gated) on a loopback/private port.

  python -m app.engine_service        env: AGENTSNARE_DB (sqlite path or postgresql://...), AGENTSNARE_QUEUE_URL,
  AGENTSNARE_ENGINE_PARTITIONS="0,1" (default all), AGENTSNARE_QUEUE_PARTITIONS=4, AGENTSNARE_ENGINE_PORT=8100,
  AGENTSNARE_ENGINE_HOST=127.0.0.1, AGENTSNARE_SECRET, AGENTSNARE_INGEST_TOKEN, AGENTSNARE_SIEM_LOG

Partition ownership: run one worker per partition set; each src_ip lives in exactly one partition, so one
worker sees all of an IP's events in order. Workers share the DB (secret_owners handles cross-partition replays).
"""
import hashlib
import hmac
import json
import os
import threading
import time

from app import events, store
from app.config import Config
from app.engine import Engine
from app.eventq import make_queue


class Worker:
    def __init__(self, cfg, queue, parts, consumer="engine-1", db=None, engine=None):
        self.cfg, self.queue, self.parts, self.consumer = cfg, queue, list(parts), consumer
        self.db = db or store.connect(cfg.db_path)
        self.engine = engine or Engine(self.db, cfg, shared_index=True)
        self.stats = {"processed": 0, "invalid": 0, "errors": 0, "last_ts": None}
        self.stop = threading.Event()

    def step(self, block_ms=1000, count=200):
        """Consume one batch. Returns number processed. Acks after scoring (at-least-once)."""
        batch = self.queue.consume(self.parts, consumer=self.consumer, count=count, block_ms=block_ms)
        by_part, db = {}, self.db
        if batch:
            db.execute("BEGIN")  # one commit per batch (not per statement); acks only after it lands
        for part, entry_id, raw in batch:
            try:
                ev = events.loads(raw)
            except ValueError as e:  # not a v1 event: dead-letter by acking, never retry forever
                self.stats["invalid"] += 1
                print(f"[engine] dropped invalid event: {e}")
                by_part.setdefault(part, []).append(entry_id)
                continue
            db.execute("SAVEPOINT ev")
            try:
                self.engine.observe(ev)
                db.execute("RELEASE ev")
                self.stats["processed"] += 1
                self.stats["last_ts"] = time.time()
            except Exception as e:  # engine bug / DB error: undo just this event, leave it un-acked for retry
                db.execute("ROLLBACK TO ev")
                db.execute("RELEASE ev")
                self.stats["errors"] += 1
                print(f"[engine] event failed, will retry: {e!r}")
                continue
            by_part.setdefault(part, []).append(entry_id)
        if batch:
            db.execute("COMMIT")
        for part, ids in by_part.items():
            self.queue.ack(part, ids)
        return len(batch)

    def run(self):
        ensure = getattr(self.queue, "ensure_groups", None)
        if ensure:
            ensure(self.parts)
        self.engine.startup()
        last_sweep = 0
        while not self.stop.is_set():
            try:
                self.step()
            except Exception as e:
                self.stats["errors"] += 1
                print(f"[engine] consume failed: {e!r}")
                time.sleep(1)
            if time.time() - last_sweep > float(os.environ.get("AGENTSNARE_INCIDENT_SWEEP_S", 60)):
                last_sweep = time.time()
                self.engine.sweep()


def create_policy_app(worker):
    from fastapi import FastAPI, Request
    from fastapi.responses import JSONResponse, Response

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    token = os.environ.get("AGENTSNARE_INGEST_TOKEN", "")

    def authed(request):
        given = request.headers.get("x-ingest-token", "")
        return bool(token) and hmac.compare_digest(token.encode(), given.encode())

    @app.get("/policy")
    def policy(request: Request):
        if not authed(request):
            return Response("Not Found", 404)
        with worker.engine.lock:
            pol = store.effective_policy(worker.db)
            pol.pop("rules")
            pol["flags"] = store.get_flag_overrides(worker.db)
        body = json.dumps(pol, sort_keys=True, default=str)
        etag = '"' + hashlib.sha256(body.encode()).hexdigest()[:16] + '"'
        if request.headers.get("if-none-match") == etag:
            return Response(status_code=304, headers={"ETag": etag})
        return Response(body, media_type="application/json", headers={"ETag": etag})

    @app.get("/healthz")
    def healthz():
        return {"ok": True, **worker.stats, "lag": worker.queue.lag()}

    return app


def main():
    import uvicorn
    cfg = Config()
    parts_n = int(os.environ.get("AGENTSNARE_QUEUE_PARTITIONS", 4))
    parts = [int(p) for p in os.environ.get("AGENTSNARE_ENGINE_PARTITIONS", ",".join(map(str, range(parts_n)))).split(",")]
    queue = make_queue(os.environ.get("AGENTSNARE_QUEUE_URL"), parts_n)
    worker = Worker(cfg, queue, parts, consumer=os.environ.get("AGENTSNARE_ENGINE_ID", f"engine-{os.getpid()}"))
    threading.Thread(target=worker.run, daemon=True, name="engine-consumer").start()
    uvicorn.run(create_policy_app(worker), host=os.environ.get("AGENTSNARE_ENGINE_HOST", "127.0.0.1"),
                port=int(os.environ.get("AGENTSNARE_ENGINE_PORT", 8100)), log_level="warning")


if __name__ == "__main__":
    main()
