"""SQLite store. Parameterized SQL only; every value is bound with `?`."""
import json
import re
import sqlite3
import time

from app import flags

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
-- Phase 3: SIEM outputs, alert rules, per-output delivery metrics (secrets inside outputs.config are Fernet-encrypted)
CREATE TABLE IF NOT EXISTS outputs (id TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
  config TEXT NOT NULL, updated REAL NOT NULL);
CREATE TABLE IF NOT EXISTS rules (id TEXT PRIMARY KEY, body TEXT NOT NULL, position INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS output_metrics (output_id TEXT PRIMARY KEY, sent INTEGER NOT NULL DEFAULT 0, failed INTEGER NOT NULL DEFAULT 0,
  retried INTEGER NOT NULL DEFAULT 0, dead_lettered INTEGER NOT NULL DEFAULT 0, last_error TEXT, last_success_ts REAL, last_attempt_ts REAL);
-- Phase 5: passive attribution inputs captured once per session, the lab label (lab mode only), cached attribution
CREATE TABLE IF NOT EXISTS session_features (sid TEXT PRIMARY KEY, header_order TEXT, accept_sig TEXT, label TEXT,
  attribution TEXT, attributed_at REAL);
-- Phase 7.5: endpoint breadcrumbs (fake creds planted on real machines; a hit says which machine they came from)
CREATE TABLE IF NOT EXISTS breadcrumbs (token TEXT PRIMARY KEY, label TEXT NOT NULL, created REAL NOT NULL,
  hits INTEGER NOT NULL DEFAULT 0, last_hit REAL);
-- Phase 7.1: an attacker-uploaded file, identified only -- bytes are never written to disk or executed.
CREATE TABLE IF NOT EXISTS dropped_files (
  id INTEGER PRIMARY KEY, sid TEXT NOT NULL, ip TEXT, ts REAL NOT NULL,
  filename TEXT, ext TEXT, sha256 TEXT NOT NULL, size INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS dropped_files_sid ON dropped_files(sid);
-- which session each issued secret belongs to (replay detection shared across engine workers)
CREATE TABLE IF NOT EXISTS secret_owners (core TEXT PRIMARY KEY, sid TEXT NOT NULL, kind TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS protected_sites (
  id TEXT PRIMARY KEY,
  url TEXT UNIQUE NOT NULL,
  key_hash TEXT UNIQUE NOT NULL,
  verified_at REAL,
  alerts_enabled INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY,
  ts REAL NOT NULL,
  sid TEXT NOT NULL,
  ip TEXT, ua TEXT,
  method TEXT, path TEXT,
  tier INTEGER DEFAULT 0,
  note TEXT
);
CREATE TABLE IF NOT EXISTS sessions (
  sid TEXT PRIMARY KEY,
  first_ts REAL, last_ts REAL,
  max_tier INTEGER DEFAULT 0,
  ua TEXT, ip TEXT,
  mission TEXT,
  iocs TEXT,
  canary_hit INTEGER DEFAULT 0,
  maze_hops INTEGER DEFAULT 0,
  bytes_served INTEGER DEFAULT 0,
  seconds_wasted REAL DEFAULT 0,
  fingerprint TEXT,
  honey_hits TEXT,
  js_ran INTEGER DEFAULT 0,
  tls_ja3 TEXT,
  tls_grease INTEGER
);
CREATE INDEX IF NOT EXISTS events_sid ON events(sid);
CREATE TABLE IF NOT EXISTS flags (
  name TEXT PRIMARY KEY,
  on_ INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
-- One manual rule per IP; the latest action replaces the previous one. 'release' is a
-- watermark: T3 evidence older than it no longer contains the IP.
CREATE TABLE IF NOT EXISTS ip_policy (
  ip TEXT PRIMARY KEY,
  action TEXT NOT NULL CHECK (action IN ('block', 'whitelist', 'release')),
  reason TEXT,
  created REAL NOT NULL,
  expires REAL
);
CREATE TABLE IF NOT EXISTS policy_audit (
  id INTEGER PRIMARY KEY,
  ts REAL NOT NULL,
  ip TEXT NOT NULL,
  action TEXT NOT NULL,
  reason TEXT,
  actor TEXT
);
-- One attacker = one incident (app/incidents.py). Sessions point here via sessions.incident_id.
CREATE TABLE IF NOT EXISTS incidents (
  id TEXT PRIMARY KEY,
  first_ts REAL NOT NULL,
  last_ts REAL NOT NULL,
  max_tier INTEGER DEFAULT 0,
  alerted_ts REAL,
  closed_ts REAL,
  merged_into TEXT,
  update_keys TEXT
);
"""

TRUSTED_JA3 = re.compile(r"(?<![\w])ja3=([a-f0-9]{32})")
AUTO_CONTAIN_TTL = 3600  # seconds a T3 detection keeps its IP contained


def _audit(conn, ip, action, reason, actor, now):
    conn.execute("INSERT INTO policy_audit (ts, ip, action, reason, actor) VALUES (?, ?, ?, ?, ?)",
                 (now, ip, action, reason, actor))


def set_policy(conn, ip, action, reason="", ttl_s=None, actor="dashboard", now=None):
    now = now or time.time()
    conn.execute(
        "INSERT INTO ip_policy (ip, action, reason, created, expires) VALUES (?, ?, ?, ?, ?) "
        "ON CONFLICT(ip) DO UPDATE SET action = excluded.action, reason = excluded.reason, "
        "created = excluded.created, expires = excluded.expires",
        (ip, action, reason, now, now + ttl_s if ttl_s else None),
    )
    _audit(conn, ip, action, reason, actor, now)


def remove_policy(conn, ip, reason="", actor="dashboard", now=None):
    now = now or time.time()
    removed = conn.execute("DELETE FROM ip_policy WHERE ip = ?", (ip,)).rowcount
    if removed:
        _audit(conn, ip, "remove", reason, actor, now)
    return bool(removed)


def list_audit(conn, limit=50):
    return [dict(r) for r in conn.execute("SELECT * FROM policy_audit ORDER BY id DESC LIMIT ?", (limit,))]


def effective_policy(conn, now=None, auto_ttl=AUTO_CONTAIN_TTL):
    """What the edge must enforce right now. Purges expired rules (audited as 'expire')."""
    now = now or time.time()
    for r in conn.execute("SELECT ip, action FROM ip_policy WHERE expires IS NOT NULL AND expires <= ?", (now,)).fetchall():
        conn.execute("DELETE FROM ip_policy WHERE ip = ?", (r["ip"],))
        _audit(conn, r["ip"], "expire", f"{r['action']} TTL elapsed", "system", now)
    rules = [dict(r) for r in conn.execute("SELECT * FROM ip_policy ORDER BY created DESC")]
    by_action = {a: {r["ip"]: r for r in rules if r["action"] == a} for a in ("block", "whitelist", "release")}
    subnets = flags.enabled("auto_subnet_contain", get_flag_overrides(conn))
    def detections(where):
        # ponytail: scans the last hour of events per poll; fine at honeypot volume
        out = []
        # `where` is a fixed internal literal at every call site, never user input
        for r in conn.execute(f"SELECT events.ip, MAX(ts) AS last, GROUP_CONCAT(note) AS notes FROM events "  # nosec B608
                              f"LEFT JOIN sessions USING(sid) WHERE sessions.site_id IS NULL AND {where} AND ts > ? AND events.ip IS NOT NULL "
                              "GROUP BY events.ip", (now - auto_ttl,)):
            rel = by_action["release"].get(r["ip"])
            if rel and r["last"] <= rel["created"]:
                continue  # released after this detection; only NEW evidence re-contains
            out.append({"ip": r["ip"], "last": r["last"], "expires": r["last"] + auto_ttl})

            # Subnet auto-containment (opt-in flag)
            if subnets and '.' in r["ip"]:
                subnet = ".".join(r["ip"].split(".")[:3]) + ".0/24"
                out.append({"ip": subnet, "last": r["last"], "expires": r["last"] + auto_ttl})

            # JA3 auto-containment (parse from notes with deduplication)
            if r["notes"]:
                # only proxy-trusted "ja3=", never client-spoofable "untrusted_ja3=" (would let one
                # agent contain every visitor sharing a browser's JA3)
                seen_ja3 = set()
                for m in TRUSTED_JA3.finditer(r["notes"]):
                    ja3_val = m.group(1)
                    if ja3_val not in seen_ja3:
                        seen_ja3.add(ja3_val)
                        out.append({"ip": ja3_val, "last": r["last"], "expires": r["last"] + auto_ttl})

        return out

    t3 = detections("tier >= 3")
    # Incident-level containment: every IP of an AI incident is the same attacker (linked by a
    # replayed secret), even if that IP itself only ran T1 tools -- contain them all.
    seen = {d["ip"] for d in t3}
    for r in conn.execute("SELECT DISTINCT s.ip, i.first_ts, i.last_ts FROM incidents i JOIN sessions s ON s.incident_id = i.id "
                          "WHERE s.site_id IS NULL AND i.max_tier >= 3 AND i.merged_into IS NULL AND i.last_ts > ? AND s.ip IS NOT NULL",
                          (now - auto_ttl,)):
        rel = by_action["release"].get(r["ip"])
        # a release issued during/after this incident covers the whole incident (operator's call)
        if r["ip"] in seen or (rel and rel["created"] >= r["first_ts"]):
            continue
        seen.add(r["ip"])
        t3.append({"ip": r["ip"], "last": r["last_ts"], "expires": r["last_ts"] + auto_ttl})

    return {
        "block": sorted(by_action["block"]),
        "whitelist": sorted(by_action["whitelist"]),
        "released": {ip: r["created"] for ip, r in by_action["release"].items()},
        "t3": t3,
        # flags raised by the Orbital edge (trap path, bait login, brute force), reported via ingest
        "edge": detections("note LIKE 'orbital:flagged%'"),
        "rules": rules,
    }


def connect(path, readonly=False):
    """SQLite file path, or postgresql://... DSN (app/pgconn.py)."""
    if str(path).startswith(("postgresql://", "postgres://")):
        from app import pgconn
        return pgconn.connect(str(path), SCHEMA)
    if readonly:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, check_same_thread=False)
    else:
        # autocommit: every statement is its own atomic write
        conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        conn.execute("PRAGMA journal_mode=WAL")
        # ponytail: WAL + synchronous=NORMAL can lose the last few commits on power loss (never corrupts); FULL fsyncs
        # every statement. Engine batches events into one transaction anyway; revisit for a single-box SIEM-grade log.
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.executescript(SCHEMA)
        try:
            conn.execute("ALTER TABLE sessions ADD COLUMN fingerprint TEXT")
        except sqlite3.OperationalError:
            pass
        try:
            conn.execute("ALTER TABLE sessions ADD COLUMN honey_hits TEXT")
        except sqlite3.OperationalError:
            pass
        try:
            conn.execute("ALTER TABLE sessions ADD COLUMN js_ran INTEGER DEFAULT 0")
        except sqlite3.OperationalError:
            pass
        for col in ("tls_ja3 TEXT", "tls_grease INTEGER", "incident_id TEXT", "site_id TEXT"):
            try:
                conn.execute(f"ALTER TABLE sessions ADD COLUMN {col}")
            except sqlite3.OperationalError:
                pass
        conn.execute("CREATE INDEX IF NOT EXISTS sessions_ip ON sessions(ip, last_ts)")
        conn.execute("CREATE INDEX IF NOT EXISTS sessions_incident ON sessions(incident_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS sessions_site ON sessions(site_id, ip, last_ts)")
    conn.row_factory = sqlite3.Row
    return conn



def insert_event(conn, sid, ip, ua, method, path, tier=0, note=None, ts=None):
    conn.execute(
        "INSERT INTO events (ts, sid, ip, ua, method, path, tier, note) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (ts or time.time(), sid, ip, ua, method, path, tier, note),
    )


def upsert_session(conn, sid, ip, ua, tier=0, ts=None, site_id=None):
    """Create the session or bump last_ts; max_tier only ever goes up."""
    ts = ts or time.time()
    conn.execute(
        "INSERT INTO sessions (sid, first_ts, last_ts, max_tier, ua, ip, site_id) VALUES (?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT(sid) DO UPDATE SET last_ts = excluded.last_ts, "
        "max_tier = MAX(sessions.max_tier, excluded.max_tier), "
        "ua = CASE WHEN sessions.ua = '' THEN excluded.ua ELSE sessions.ua END",
        (sid, ts, ts, tier, ua, ip, site_id),
    )


def set_report(conn, sid, mission, iocs_json):
    conn.execute("UPDATE sessions SET mission = ?, iocs = ? WHERE sid = ?", (mission, iocs_json, sid))


def set_canary_hit(conn, sid):
    conn.execute("UPDATE sessions SET canary_hit = 1 WHERE sid = ?", (sid,))


def add_maze_hop(conn, sid, nbytes, seconds):
    conn.execute(
        "UPDATE sessions SET maze_hops = maze_hops + 1, bytes_served = bytes_served + ?, "
        "seconds_wasted = seconds_wasted + ? WHERE sid = ?",
        (nbytes, seconds, sid),
    )


def asset_fetched(conn, sid):
    return conn.execute("SELECT 1 FROM events WHERE sid = ? AND note LIKE 'asset%' LIMIT 1", (sid,)).fetchone() is not None


def get_session(conn, sid):
    row = conn.execute("SELECT * FROM sessions WHERE sid = ?", (sid,)).fetchone()
    return dict(row) if row else None


def list_sessions(conn, limit=200):
    return [dict(r) for r in conn.execute("SELECT * FROM sessions ORDER BY last_ts DESC LIMIT ?", (limit,))]


def list_events(conn, sid, limit=500):
    return [dict(r) for r in conn.execute(
        "SELECT * FROM events WHERE sid = ? ORDER BY ts DESC LIMIT ?", (sid, limit))]


def get_flag_overrides(conn):
    """Runtime toggle values set via the dashboard: {name: bool}. The one thing
    the dashboard is allowed to write (09 SECURITY §I carve-out)."""
    return {r["name"]: bool(r["on_"]) for r in conn.execute("SELECT name, on_ FROM flags")}


def set_flag(conn, name, on):
    conn.execute(
        "INSERT INTO flags (name, on_) VALUES (?, ?) "
        "ON CONFLICT(name) DO UPDATE SET on_ = excluded.on_",
        (name, 1 if on else 0),
    )


def add_honey_hit(conn, sid, hit_name):
    """Record a deception trap hit (honey-URL, fake spec, captcha-bypass, etc.)."""
    row = conn.execute("SELECT honey_hits FROM sessions WHERE sid = ?", (sid,)).fetchone()
    hits = []
    if row and row["honey_hits"]:
        try:
            hits = json.loads(row["honey_hits"])
        except Exception:
            hits = []
    if hit_name not in hits:
        hits.append(hit_name)
        conn.execute("UPDATE sessions SET honey_hits = ? WHERE sid = ?", (json.dumps(hits), sid))


def get_honey_hits(conn, sid):
    row = conn.execute("SELECT honey_hits FROM sessions WHERE sid = ?", (sid,)).fetchone()
    if row and row["honey_hits"]:
        try:
            return json.loads(row["honey_hits"])
        except Exception:
            return []
    return []


def add_dropped_file(conn, sid, ip, ts, filename, ext, sha256, size):
    conn.execute("INSERT INTO dropped_files (sid, ip, ts, filename, ext, sha256, size) VALUES (?,?,?,?,?,?,?)",
                 (sid, ip, ts, filename, ext, sha256, size))


def dropped_files_for_incident(conn, incident_id, limit=50):
    return [dict(r) for r in conn.execute(
        "SELECT df.* FROM dropped_files df JOIN sessions s ON s.sid = df.sid WHERE s.incident_id = ? "
        "ORDER BY df.ts DESC LIMIT ?", (incident_id, limit))]


def set_fingerprint(conn, sid, fp_json, js_ran=1):
    """Store client-side fingerprint and mark js_ran (L2)."""
    conn.execute("UPDATE sessions SET fingerprint = ?, js_ran = ? WHERE sid = ?", (fp_json, js_ran, sid))


def set_tls_fingerprint(conn, sid, ja3, grease):
    """Store the server-side TLS ClientHello fingerprint (L4 JA3), distinct from the
    client-JS fingerprint above -- this one works against curl/agents that never run JS."""
    conn.execute("UPDATE sessions SET tls_ja3 = ?, tls_grease = ? WHERE sid = ?",
                 (ja3, int(bool(grease)), sid))


def storage_ok(conn, db_path, siem_log_path, max_bytes):
    """False once the local DB + SIEM log pass the cap (keep serving bait, stop logging). Postgres has its
    own disk limits: always True there."""
    if is_pg(conn):
        return True
    return total_storage_bytes(db_path, siem_log_path) < max_bytes


def is_pg(conn):
    return getattr(conn, "dialect", "sqlite") == "postgres"


def total_storage_bytes(db_path, siem_log_path=None):
    """Calculate combined persistent storage usage across DB, WAL, SHM, and SIEM log."""
    from pathlib import Path
    total = 0
    if not db_path:
        return 0
    base = Path(db_path)
    for p in (base, Path(str(base) + "-wal"), Path(str(base) + "-shm")):
        try:
            total += p.stat().st_size
        except OSError:
            pass
    if siem_log_path:
        try:
            total += Path(siem_log_path).stat().st_size
        except OSError:
            pass
    return total


