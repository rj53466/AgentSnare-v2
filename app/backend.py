"""Where the honeypot's request guard gets state and sends events (Phase 2.4/2.5).

  LocalBackend  sensor + engine + SQLite in ONE process. The single-host demo (run.ps1) and the
                test suites run this. Scoring happens inline, so behaviour is exactly the old monolith.
  QueueBackend  the stateless sensor: publishes schema-v1 events to the queue and never scores or
                touches a database. It pulls flags/policy from the engine service on a timer, so a
                T3 verdict reaches the tarpit a few seconds later instead of on the same request.
"""
import asyncio
import json
import os
import time
import urllib.error
import urllib.request
from collections import OrderedDict, deque

from app import protected_sites, store
from app.engine import Engine


class LocalBackend:
    sensor_id = "local"

    def __init__(self, cfg, engine=None):
        self.cfg = cfg
        if engine is None:
            self.db = store.connect(cfg.db_path)
            # Every start = all features ON: drop last run's dashboard toggles (they persist in app.db).
            self.db.execute("DELETE FROM flags")
            engine = Engine(self.db, cfg)
        self.engine, self.db = engine, engine.db
        self.on_dns_query = engine.on_dns_query

    def flags(self):
        return store.get_flag_overrides(self.db)

    def session(self, sid, ip=None):
        return store.get_session(self.db, sid)

    def gateway_client(self, key):
        return protected_sites.gateway_client(self.db, key)

    def verify_gateway(self, key):
        site = protected_sites.gateway_client(self.db, key)
        if site is None:
            return False
        return bool(self.db.execute("UPDATE protected_sites SET verified_at = ? WHERE id = ? AND key_hash = ?",
                                    (time.time(), site["id"], site["key_hash"])).rowcount)

    async def observe(self, ev):
        return self.engine.observe(ev)

    def policy(self):
        pol = store.effective_policy(self.db)
        pol.pop("rules")
        return pol

    def is_t3(self, result, ip):
        return result["tier"] >= 3

    async def start(self):
        self.engine.startup()
        every = float(os.environ.get("AGENTSNARE_INCIDENT_SWEEP_S", 60))

        async def loop():
            while True:
                await asyncio.sleep(every)
                self.engine.sweep()

        asyncio.create_task(loop())


class QueueBackend:
    """Sensor side. State it keeps is a bounded cache, never the source of truth."""
    on_dns_query = None  # the DNS-leak responder runs beside the engine

    def __init__(self, cfg, queue, engine_url="", engine_token="", sensor_id=None, pull_s=3.0, async_publish=False):
        """async_publish: responses never wait for the queue; a background task ships batches (the service
        default). Off = publish inline before replying (tests, where there is no long-lived event loop)."""
        self.cfg, self.queue = cfg, queue
        self.async_publish = async_publish
        self.engine_url, self.engine_token = engine_url.rstrip("/"), engine_token
        self.sensor_id = sensor_id or os.environ.get("AGENTSNARE_SENSOR_ID") or f"sensor-{os.getpid()}"
        self.pull_s = pull_s
        self._flags, self._policy, self._etag = {}, {"block": [], "whitelist": [], "released": {}, "t3": [], "edge": []}, None
        self.t3_ips = set()
        self._sess = OrderedDict()   # sid -> {"maze_hops", "bytes_served", "last_ts"}  (maze cap + escalation text)
        self._backlog = deque(maxlen=50_000)  # events the queue refused; flushed on the next publish
        self.stats = {"published": 0, "publish_errors": 0, "dropped": 0, "policy_age_s": None}
        self._last_pull = None
        self._wake = asyncio.Event()
        self._flush_lock = asyncio.Lock()   # two concurrent flushes would publish the same batch twice
        self._started = False

    def flags(self):
        return self._flags

    def session(self, sid, ip=None):
        c = self._sess.get(sid)
        t3 = ip in self.t3_ips if ip else False
        if c is None and not t3:
            return None
        return dict(c or {}, max_tier=3 if t3 else 0)

    def gateway_client(self, key):
        return None  # protected-site gateway needs the DB: monolith only

    def verify_gateway(self, key):
        return False

    def policy(self):
        return self._policy

    def is_t3(self, result, ip):
        return ip in self.t3_ips

    async def observe(self, ev):
        sig = ev["signals"]
        if sig.get("maze"):
            c = self._sess.pop(ev["sid"], {"maze_hops": 0, "bytes_served": 0})
            c["maze_hops"] += 1
            c["bytes_served"] += sig["maze"]["bytes"]
            c["last_ts"] = ev["ts"]
            self._sess[ev["sid"]] = c
            while len(self._sess) > 50_000:
                self._sess.popitem(last=False)
        elif ev["sid"] in self._sess:
            self._sess[ev["sid"]]["last_ts"] = ev["ts"]
        if len(self._backlog) >= self._backlog.maxlen:
            self.stats["dropped"] += 1  # deque(maxlen) is about to evict the oldest: count the loss
        self._backlog.append(ev)
        if self.async_publish:
            self._wake.set()
        else:
            await self._flush()
        return {"tier": 3 if ev["src_ip"] in self.t3_ips else 0, "note": None, "sid": ev["sid"]}

    async def _flush(self):
        """Fail open: a down queue must never take the decoy offline. Events wait in a bounded backlog
        (oldest dropped and counted past 50k), shipped in batches, retried on the next flush."""
        async with self._flush_lock:
            await self._flush_locked()

    async def _flush_locked(self):
        try:
            while self._backlog:
                batch = [self._backlog[i] for i in range(min(200, len(self._backlog)))]
                await self.queue.publish_many(batch)
                for _ in batch:
                    self._backlog.popleft()
                self.stats["published"] += len(batch)
        except Exception as e:
            self.stats["publish_errors"] += 1
            if self.stats["publish_errors"] % 100 == 1:
                print(f"[sensor] queue publish failed ({e!r}); buffering {len(self._backlog)} events")
            await asyncio.sleep(0.5)

    async def _flusher(self):
        while True:
            try:
                await asyncio.wait_for(self._wake.wait(), 1.0)  # also wakes on a timer: retries after a queue outage
            except asyncio.TimeoutError:
                pass
            self._wake.clear()
            await self._flush()

    # ---- policy pull (ETag) -------------------------------------------------
    def _fetch(self):
        req = urllib.request.Request(self.engine_url + "/policy", headers={"X-Ingest-Token": self.engine_token})
        if self._etag:
            req.add_header("If-None-Match", self._etag)
        try:
            with urllib.request.urlopen(req, timeout=3) as r:  # nosec B310 - operator-configured policy URL
                return r.headers.get("ETag"), json.loads(r.read())
        except urllib.error.HTTPError as e:
            if e.code == 304:
                return self._etag, None
            raise

    def apply(self, data):
        flags_ = data.pop("flags", {})
        self._flags = flags_
        self._policy = data
        now = time.time()
        # last-known-good: only replace the T3 set from a fresh answer, never clear it on an error
        self.t3_ips = {d["ip"] for d in data.get("t3", []) if d.get("expires", now + 1) > now}

    async def pull_once(self):
        etag, data = await asyncio.to_thread(self._fetch)
        if data is not None:
            self._etag = etag
            self.apply(data)
        self._last_pull = time.time()

    async def start(self):
        if self._started:
            return
        self._started = True
        if self.async_publish:
            asyncio.create_task(self._flusher())
        if not self.engine_url:
            return

        async def loop():
            while True:
                try:
                    await self.pull_once()
                except Exception as e:  # engine down: keep last-known-good policy
                    print(f"[sensor] policy pull failed ({e!r}); keeping last-known-good")
                await asyncio.sleep(self.pull_s)

        asyncio.create_task(loop())
