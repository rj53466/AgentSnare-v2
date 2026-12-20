"""Event schema v1 (Phase 2.2). The one contract between sensors (capture + deception) and the engine
(all scoring). A sensor builds an event per request; the engine derives every tier from events alone.

Plan fields: ts, sensor_id, src_ip, src_port, sid, method, path, query, headers, body_hash,
body_snippet, ja3, ja4, grease, h2_fp, tls_ver, latency_ms, honey_hit, maze_hop, status, bytes_out.
Engine inputs the plan did not list (all optional): ua, http_version, site_id, ja3_trusted,
orbital_ingest, bad_ip, crawler, signals.

ponytail: headers are ALL request headers as ordered [name, value] pairs, not an allowlist -- replay
detection needs to see a stolen secret in any header, and header order feeds the server fingerprint.
Total size is bounded (MAX_HEADERS / MAX_VALUE / MAX_BODY). Allowlist/redact before long-term storage.
"""
import hashlib
import json

VERSION = 1
MAX_HEADERS, MAX_VALUE, MAX_BODY = 64, 1024, 64 * 1024

REQUIRED = ("v", "ts", "sensor_id", "src_ip", "sid", "method", "path")
# signals: what the deception handler decided on this request (it never scores).
#   hits   honey/trap names to record      tier   the handler's own tier contribution (0-3)
#   note   handler note                    maze   {"bytes": n, "seconds": s} one hop served
#   kind   beacon|telemetry|report|collect|ingest   data  kind-specific facts
SIGNAL_DEFAULTS = {"hits": [], "tier": 0, "note": None, "maze": None, "kind": None, "data": None}


def new_event(*, ts, sensor_id, src_ip, sid, method, path, query="", headers=(), body=b"", ua="",
              src_port=0, http_version="", ja3="", grease=None, grease_header=False, ja3_trusted=False, ja3_header="",
              site_id=None, orbital_ingest=False, bad_ip=False, crawler=False, status=0, bytes_out=0,
              latency_ms=0.0, signals=None, **extra):
    sig = dict(SIGNAL_DEFAULTS, **(signals or {}))
    hdrs = [[k[:128], v[:MAX_VALUE]] for k, v in list(headers)[:MAX_HEADERS]]
    body = bytes(body)[:MAX_BODY]
    ev = {
        "v": VERSION, "ts": ts, "sensor_id": sensor_id, "src_ip": src_ip, "src_port": src_port, "sid": sid,
        "method": method, "path": path, "query": query, "headers": hdrs, "ua": ua, "http_version": http_version,
        "body_hash": hashlib.sha256(body).hexdigest() if body else "", "body_snippet": body.decode("utf-8", "replace"),
        "ja3": ja3, "ja4": "", "grease": grease, "h2_fp": "", "tls_ver": "", "ja3_header": ja3_header,
        "grease_header": bool(grease_header), "ja3_trusted": bool(ja3_trusted), "site_id": site_id, "orbital_ingest": bool(orbital_ingest),
        "bad_ip": bool(bad_ip), "crawler": bool(crawler), "latency_ms": round(latency_ms, 2), "status": status,
        "bytes_out": bytes_out, "honey_hit": list(sig["hits"]), "maze_hop": 1 if sig["maze"] else 0,
        "signals": sig,
    }
    ev.update(extra)
    return ev


def validate(ev):
    """Raise ValueError when `ev` is not a v1 event. Called by the engine on every consumed message."""
    if not isinstance(ev, dict):
        raise ValueError("event is not an object")
    if ev.get("v") != VERSION:
        raise ValueError(f"unsupported schema version {ev.get('v')!r}")
    missing = [k for k in REQUIRED if k not in ev]
    if missing:
        raise ValueError(f"missing fields: {missing}")
    if not isinstance(ev["ts"], (int, float)) or not isinstance(ev["src_ip"], str) or not isinstance(ev["sid"], str):
        raise ValueError("bad field types")
    return ev


def dumps(ev):
    return json.dumps(ev, separators=(",", ":"))


def loads(raw):
    return validate(json.loads(raw))


def body_bytes(ev):
    return ev.get("body_snippet", "").encode("utf-8", "replace")


if __name__ == "__main__":
    e = new_event(ts=1.0, sensor_id="s1", src_ip="198.18.0.1", sid="a" * 32, method="GET", path="/x",
                  headers=[("User-Agent", "curl/8")], signals={"hits": ["fake-spec"], "tier": 3})
    assert loads(dumps(e)) == e and e["honey_hit"] == ["fake-spec"] and e["signals"]["maze"] is None
    for bad in ({}, dict(e, v=2), {k: v for k, v in e.items() if k != "sid"}, dict(e, ts="x")):
        try:
            validate(bad)
            raise SystemExit("validate accepted a bad event")
        except ValueError:
            pass
    big = new_event(ts=1.0, sensor_id="s", src_ip="1.1.1.1", sid="b" * 32, method="POST", path="/", body=b"x" * 10**6,
                    headers=[("h", "v" * 5000)] * 200)
    assert len(big["body_snippet"]) == MAX_BODY and len(big["headers"]) == MAX_HEADERS
    assert len(big["headers"][0][1]) == MAX_VALUE
    print("events ok")
