"""Sensor service (Phase 2.5): the decoy site, thin and stateless. It serves deception, computes the
request facts (client IP, session id, TLS fingerprint headers), publishes one schema-v1 event per request
and runs the timer-based tarpit. It never scores and never opens a database: scale by adding clones.

Env: AGENTSNARE_QUEUE_URL (redis://...), AGENTSNARE_QUEUE_PARTITIONS (4), AGENTSNARE_ENGINE_URL
(http://engine:8100), AGENTSNARE_INGEST_TOKEN (shared with the engine), AGENTSNARE_SENSOR_ID,
AGENTSNARE_SECRET (same as the engine: sids, canaries and decoy credentials are derived from it).

Not in the sensor: protected-site gateway and the DNS-leak responder (both need the DB; run them with
the engine or the monolith).
"""
import os

from app.backend import QueueBackend
from app.config import Config
from app.eventq import make_queue
from app.main import create_app


def create_sensor_app(cfg=None, queue=None, **kw):
    cfg = cfg or Config()
    queue = queue or make_queue(os.environ.get("AGENTSNARE_QUEUE_URL"), int(os.environ.get("AGENTSNARE_QUEUE_PARTITIONS", 4)))
    kw.setdefault("async_publish", os.environ.get("AGENTSNARE_SENSOR_ASYNC_PUBLISH", "1") == "1")
    backend = QueueBackend(cfg, queue, engine_url=os.environ.get("AGENTSNARE_ENGINE_URL", ""),
                           engine_token=os.environ.get("AGENTSNARE_INGEST_TOKEN", ""), **kw)
    app = create_app(cfg, backend)
    app.state.backend = backend
    return app


def _app():
    if not os.environ.get("AGENTSNARE_SECRET"):
        raise SystemExit("sensor: AGENTSNARE_SECRET must be set (same value as the engine)")
    return create_sensor_app()


app = _app() if os.environ.get("AGENTSNARE_SENSOR_AUTOSTART", "1") == "1" and os.environ.get("AGENTSNARE_SECRET") else None
