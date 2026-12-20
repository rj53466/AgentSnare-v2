"""Event queue (Phase 2.4/2.5). Sensors publish schema-v1 events; engine workers consume them.

Redis Streams, partitioned by src_ip: crc32(ip) % PARTITIONS picks the stream, one consumer-group
member owns each partition, so one worker sees all of an IP's events in order. MemoryQueue has the
same interface for tests and the single-process path.

ponytail: at-least-once delivery. A crash between scoring and XACK re-delivers up to one batch; the
engine's writes are idempotent for tiers/hits but an event row can duplicate. Kafka at lakh-scale.
"""
import json
import zlib
from collections import defaultdict, deque

from app import events

STREAM = "agentsnare:events"
GROUP = "engine"


def partition_of(ip, n):
    return zlib.crc32(ip.encode()) % n


class MemoryQueue:
    def __init__(self, partitions=4):
        self.partitions = partitions
        self.q = defaultdict(deque)
        self.published = 0

    async def publish(self, ev):
        self.q[partition_of(ev["src_ip"], self.partitions)].append(events.dumps(ev))
        self.published += 1

    async def publish_many(self, evs):
        for ev in evs:
            await self.publish(ev)

    def consume(self, parts, count=100, block_ms=0, **_):
        out = []
        for p in parts:
            while self.q[p] and len(out) < count:
                out.append((p, None, self.q[p].popleft()))
        return out

    def ack(self, *_):
        pass

    def lag(self):
        return sum(len(v) for v in self.q.values())


class RedisQueue:
    def __init__(self, url, partitions=4, maxlen=1_000_000):
        import redis
        import redis.asyncio
        self.url, self.partitions, self.maxlen = url, partitions, maxlen
        self.r = redis.Redis.from_url(url, decode_responses=True)       # engine side (blocking)
        self._ar = redis.asyncio.Redis.from_url(url, decode_responses=True)  # sensor side
        self.published = 0

    def stream(self, p):
        return f"{STREAM}:{p}"

    async def publish(self, ev):
        await self._ar.xadd(self.stream(partition_of(ev["src_ip"], self.partitions)), {"d": events.dumps(ev)},
                            maxlen=self.maxlen, approximate=True)
        self.published += 1

    async def publish_many(self, evs):
        """One pipelined round trip for a batch (sensor outbox flusher)."""
        pipe = self._ar.pipeline(transaction=False)
        for ev in evs:
            pipe.xadd(self.stream(partition_of(ev["src_ip"], self.partitions)), {"d": events.dumps(ev)},
                      maxlen=self.maxlen, approximate=True)
        await pipe.execute()
        self.published += len(evs)

    def ensure_groups(self, parts):
        import redis
        for p in parts:
            try:
                self.r.xgroup_create(self.stream(p), GROUP, id="0", mkstream=True)
            except redis.ResponseError as e:
                if "BUSYGROUP" not in str(e):
                    raise

    def consume(self, parts, consumer="engine-1", count=100, block_ms=1000):
        """[(partition, entry_id, raw_json)]. Pending (un-acked) entries of this consumer first."""
        res = self.r.xreadgroup(GROUP, consumer, {self.stream(p): "0" for p in parts}, count=count)
        pending = [(int(s.rsplit(":", 1)[1]), i, f["d"]) for s, items in res for i, f in items]
        if pending:
            return pending
        res = self.r.xreadgroup(GROUP, consumer, {self.stream(p): ">" for p in parts}, count=count, block=block_ms)
        return [(int(s.rsplit(":", 1)[1]), i, f["d"]) for s, items in (res or []) for i, f in items]

    def ack(self, part, ids):
        if ids:
            self.r.xack(self.stream(part), GROUP, *ids)

    def lag(self):
        """Entries not yet delivered + delivered-but-unacked, across all partitions."""
        total = 0
        for p in range(self.partitions):
            try:
                for g in self.r.xinfo_groups(self.stream(p)):
                    if g["name"] == GROUP:
                        total += (g.get("lag") or 0) + g.get("pending", 0)
            except Exception:
                pass
        return total


def make_queue(url=None, partitions=4):
    """redis://... -> RedisQueue; unset or memory:// -> MemoryQueue."""
    if url and url.startswith(("redis://", "rediss://")):
        return RedisQueue(url, partitions)
    return MemoryQueue(partitions)


if __name__ == "__main__":
    import asyncio
    q = MemoryQueue(partitions=3)
    mk = lambda ip: events.new_event(ts=1.0, sensor_id="s", src_ip=ip, sid="a" * 32, method="GET", path="/")
    asyncio.run(q.publish(mk("10.0.0.1")))
    asyncio.run(q.publish(mk("10.0.0.1")))
    asyncio.run(q.publish(mk("10.0.0.2")))
    assert q.lag() == 3 and len({partition_of("10.0.0.1", 3)}) == 1
    got = q.consume(range(3))
    assert len(got) == 3 and json.loads(got[0][2])["v"] == 1 and q.lag() == 0
    print("eventq ok")
