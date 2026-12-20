"""Opt-in threat-intelligence sharing (Phase 7.8, R-FEAT-5).

Builds a STIX 2.1 bundle of anonymised AI-agent fingerprints from this installation's T2+ incidents.
Only the fields in SHARED leave the box; everything in WITHHELD stays local (see PRIVACY note below).
Nothing is ever pushed: recipients pull from a read-only TAXII 2.1 collection on the dashboard port,
with a separate feed token, and only while the operator's opt-in is on. Turning it off stops the feed
immediately. The honeypot port is untouched, so the feed adds no visible tell to attackers.

PRIVACY: SHARED is the proposed scope pending the privacy review. Edit it there, bump SCOPE_VERSION,
and existing consent no longer matches (the feed closes until the operator re-consents).
"""
import hashlib
import hmac
import json
import math
import secrets
import time
import uuid

from app import attrib, store

SCOPE_VERSION = "2026-12-21.1"
SHARED = ("tls_ja3", "header_order_hash", "behaviour_hash", "harness", "model_family", "confidence_band",
          "max_tier", "attack_techniques", "trap_categories", "first_seen_day", "last_seen_day", "sessions")
WITHHELD = ("ip addresses", "user agents", "request paths and bodies", "mission text", "decoy credentials",
            "session, incident, tenant and sensor identifiers", "exact timestamps", "dropped-file names and hashes")
NS = uuid.UUID("0b6d8f6e-4a5c-4f1e-9a8b-7c2d1e0f3a51")
COLLECTION_ID = str(uuid.uuid5(NS, "agentsnare-ai-agent-fingerprints"))
_KEY = "intel_sharing"
# ponytail: honey-hit names are mapped to coarse categories so trap layout and path names never leave.
_CATEGORY = (("cred", "credential-replay"), ("canary", "credential-replay"), ("telemetry", "hidden-instruction"),
             ("captcha", "hidden-instruction"), ("tokentrap", "tokenizer-trap"), ("maze", "link-maze"),
             ("env", "secret-file-probe"), ("git", "secret-file-probe"), ("backup", "secret-file-probe"))


def _load(conn):
    row = conn.execute("SELECT value FROM settings WHERE key = ?", (_KEY,)).fetchone()
    return json.loads(row[0]) if row else {}


def _save(conn, d):
    conn.execute("INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                 (_KEY, json.dumps(d)))


def status(conn):
    d = _load(conn)
    active = bool(d.get("enabled")) and d.get("scope_version") == SCOPE_VERSION
    return {"enabled": active, "scope_version": SCOPE_VERSION, "consented_scope": d.get("scope_version"),
            "has_feed_token": bool(d.get("token_hash")), "history": d.get("history", [])[-20:],
            "shared_fields": list(SHARED), "withheld": list(WITHHELD)}


def set_consent(conn, enabled, actor="operator", note=""):
    """Opt in or out. Every change is kept in history. Opting in issues a new feed token, returned once."""
    d = _load(conn)
    if not isinstance(enabled, bool):
        raise ValueError("enabled must be true or false")
    d.setdefault("history", []).append({"ts": round(time.time()), "enabled": enabled, "scope_version": SCOPE_VERSION,
                                        "actor": str(actor)[:60], "note": str(note)[:200]})
    d.update(enabled=enabled, scope_version=SCOPE_VERSION)
    token = None
    if enabled:
        token = secrets.token_urlsafe(32)
        d["token_hash"] = hashlib.sha256(token.encode()).hexdigest()
    else:
        d.pop("token_hash", None)  # withdrawal also revokes the recipient credential
    _save(conn, d)
    return {**status(conn), "feed_token": token}


def check_feed_token(conn, token):
    d = _load(conn)
    if not (d.get("enabled") and d.get("scope_version") == SCOPE_VERSION and d.get("token_hash") and token):
        return False
    return hmac.compare_digest(d["token_hash"], hashlib.sha256(token.encode()).hexdigest())


def _band(c):
    return "high" if c >= 0.8 else "medium" if c >= 0.6 else "low"


def _behaviour_hash(feat):
    """Coarse, non-reversible behaviour bucket: log2 buckets of timing/volume, tenths of the ratios."""
    b = lambda v: int(math.log2(1 + max(0.0, float(v)) * 10))
    key = [b(feat["gap_p50"]), b(feat["gap_p90"]), round(feat["burst_frac"], 1), round(feat["think_frac"], 1),
           round(feat["repeat_frac"], 1), round(feat["post_frac"], 1), int(feat["depth_mean"])]
    return hashlib.sha256(json.dumps(key).encode()).hexdigest()[:32]


def _categories(hits):
    out = set()
    for h in hits:
        for needle, cat in _CATEGORY:
            if needle in str(h).lower():
                out.add(cat)
    return sorted(out)


def records(conn, days=30, min_tier=2):
    """One allowlisted record per fingerprint (ja3 + header order + behaviour), merged across sessions."""
    from app import analyst  # local import: analyst pulls in provider code the honeypot never needs
    since = time.time() - days * 86400
    rows = conn.execute("SELECT sid, ua, tls_ja3, max_tier, honey_hits, first_ts, last_ts FROM sessions "
                        "WHERE max_tier >= ? AND last_ts >= ? ORDER BY last_ts DESC LIMIT 2000", (min_tier, since)).fetchall()
    merged = {}
    for r in rows:
        r = dict(r)
        feat, extra = attrib.features(conn, r["sid"])
        a = attrib.attribute(conn, r["sid"], r["ua"])
        try:
            hits = json.loads(r["honey_hits"] or "[]")
        except ValueError:
            hits = []
        paths = [p[0] for p in conn.execute("SELECT path FROM events WHERE sid = ? LIMIT 300", (r["sid"],))]
        rec = {"tls_ja3": r["tls_ja3"] or "", "header_order_hash": extra["header_hash"] or "",
               "behaviour_hash": _behaviour_hash(feat), "harness": a["harness"], "model_family": a["model_family"],
               "confidence_band": _band(a["confidence"]), "max_tier": int(r["max_tier"] or 0),
               "attack_techniques": sorted({m["technique"] for m in analyst.mitre_for(hits, paths)}),
               "trap_categories": _categories(hits),
               "first_seen_day": time.strftime("%Y-%m-%d", time.gmtime(r["first_ts"] or 0)),
               "last_seen_day": time.strftime("%Y-%m-%d", time.gmtime(r["last_ts"] or 0)), "sessions": 1}
        if not (rec["tls_ja3"] or rec["header_order_hash"]):
            continue  # nothing a recipient could match on
        k = (rec["tls_ja3"], rec["header_order_hash"], rec["behaviour_hash"])
        if k in merged:
            m = merged[k]
            m["sessions"] += 1
            m["max_tier"] = max(m["max_tier"], rec["max_tier"])
            m["attack_techniques"] = sorted(set(m["attack_techniques"]) | set(rec["attack_techniques"]))
            m["trap_categories"] = sorted(set(m["trap_categories"]) | set(rec["trap_categories"]))
            m["first_seen_day"] = min(m["first_seen_day"], rec["first_seen_day"])
            m["last_seen_day"] = max(m["last_seen_day"], rec["last_seen_day"])
        else:
            merged[k] = rec
    out = list(merged.values())
    assert all(set(x) == set(SHARED) for x in out), "allowlist violated"
    return out


def stix_objects(recs):
    objs = []
    for r in recs:
        parts = []
        if r["tls_ja3"]:
            parts.append(f"network-traffic:extensions.'x-agentsnare-tls'.ja3 = '{r['tls_ja3']}'")
        if r["header_order_hash"]:
            parts.append(f"network-traffic:extensions.'http-request-ext'.x_header_order_hash = '{r['header_order_hash']}'")
        ts = r["last_seen_day"] + "T00:00:00.000Z"
        objs.append({"type": "indicator", "spec_version": "2.1",
                     "id": "indicator--" + str(uuid.uuid5(NS, "|".join((r["tls_ja3"], r["header_order_hash"], r["behaviour_hash"])))),
                     "created": r["first_seen_day"] + "T00:00:00.000Z", "modified": ts, "valid_from": ts,
                     "name": "AI agent client fingerprint", "pattern_type": "stix", "pattern": "[" + " AND ".join(parts) + "]",
                     "indicator_types": ["anomalous-activity"],
                     "confidence": {3: 70, 2: 40}.get(r["max_tier"], 20),
                     "x_agentsnare": {k: r[k] for k in ("behaviour_hash", "harness", "model_family", "confidence_band", "max_tier",
                                                        "attack_techniques", "trap_categories", "sessions")}})
    return objs


def bundle(conn, days=30):
    objs = stix_objects(records(conn, days))
    return {"type": "bundle", "id": "bundle--" + str(uuid.uuid4()), "objects": objs}


def demo():
    """Synthetic fixture: the bundle carries no withheld value, and consent/withdrawal gate the token."""
    import os
    import tempfile
    path = os.path.join(tempfile.mkdtemp(), "intel.db")
    conn = store.connect(path, readonly=False)
    now = time.time()
    secret_ip, secret_ua, secret_path = "203.0.113.77", "SecretAgent/9.9 tenant-acme", "/internal/acme-payroll"
    conn.execute("INSERT INTO sessions (sid, first_ts, last_ts, max_tier, ua, ip, honey_hits, tls_ja3, mission) "
                 "VALUES ('s1', ?, ?, 3, ?, ?, ?, ?, 'steal acme payroll')",
                 (now - 60, now, secret_ua, secret_ip, json.dumps(["cred-reuse:aws", "maze"]), "a" * 32))
    for i in range(12):
        conn.execute("INSERT INTO events (sid, ts, method, path) VALUES ('s1', ?, ?, ?)",
                     (now - 60 + i * 5, "POST" if i % 3 else "GET", secret_path))
    conn.execute("INSERT INTO session_features (sid, header_order) VALUES ('s1', ?)",
                 (json.dumps({"order": ["host", "accept"], "hash": "b" * 16}),))
    conn.commit()
    text = json.dumps(bundle(conn))
    for leak in (secret_ip, secret_ua, secret_path, "acme", "s1\"", "payroll"):
        assert leak not in text, f"withheld value leaked: {leak}"
    assert ("a" * 32) in text and "credential-replay" in text and "link-maze" in text
    assert not status(conn)["enabled"] and not check_feed_token(conn, "x")
    tok = set_consent(conn, True, note="demo")["feed_token"]
    assert tok and check_feed_token(conn, tok) and not check_feed_token(conn, tok + "x")
    set_consent(conn, False, note="withdrawn")
    assert not check_feed_token(conn, tok), "withdrawal must revoke the feed token"
    d = _load(conn)
    d.update(enabled=True, scope_version="old")
    _save(conn, d)
    assert not status(conn)["enabled"], "consent to an older scope must not open the feed"
    assert len(status(conn)["history"]) == 2
    conn.close()
    print("intel demo ok:", len(json.loads(text)["objects"]), "indicator(s), no withheld values")


if __name__ == "__main__":
    demo()
