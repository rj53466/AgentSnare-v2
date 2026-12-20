"""Incidents: one attacker = one incident. Sessions stay per TOOL (scored on their own evidence);
an incident groups every tool session from one source IP while it stays active, plus any IP that
replayed a secret issued to it. SIEM alerts, dashboard headline and containment work per incident.

Parameterized SQL only, same as store.py.
"""
import os
import re
import secrets
import time

from app import deception, detect, riddle

IDLE_S = float(os.environ.get("AGENTSNARE_INCIDENT_IDLE_S", 1800))  # quiet this long -> incident closes
MAX_S = 86400                                                         # hard cap; a week-long NAT stays sane


def get(conn, inc):
    row = conn.execute("SELECT * FROM incidents WHERE id = ?", (inc,)).fetchone()
    return dict(row) if row else None


def _open(row, now):
    return (row and row["closed_ts"] is None and row["merged_into"] is None
            and now - row["last_ts"] <= IDLE_S and now - row["first_ts"] <= MAX_S)


def resolve(conn, sid, ip, now, current=None, site_id=None):
    """Incident this request belongs to. Keeps the session's incident while it is open; otherwise
    joins the open incident on this IP, or starts a new one. Writes sessions.incident_id.
    ponytail: a returning session after its incident closed moves to the new one, so a closed
    incident whose sessions all came back drops off the dashboard (its SIEM record already went out)."""
    if current and _open(get(conn, current), now):
        return current
    row = conn.execute(
        "SELECT i.id FROM incidents i JOIN sessions s ON s.incident_id = i.id "
        "WHERE s.ip = ? AND s.site_id IS ? AND i.closed_ts IS NULL AND i.merged_into IS NULL AND i.last_ts >= ? AND i.first_ts >= ? "
        "ORDER BY i.last_ts DESC LIMIT 1", (ip, site_id, now - IDLE_S, now - MAX_S)).fetchone()
    inc = row["id"] if row else None
    if not inc:
        inc = secrets.token_hex(8)
        conn.execute("INSERT INTO incidents (id, first_ts, last_ts, max_tier) VALUES (?, ?, ?, 0)", (inc, now, now))
    conn.execute("UPDATE sessions SET incident_id = ? WHERE sid = ?", (inc, sid))
    return inc


def touch(conn, inc, now, tier):
    conn.execute("UPDATE incidents SET last_ts = MAX(last_ts, ?), max_tier = MAX(max_tier, ?) WHERE id = ?",
                 (now, tier, inc))


def link(conn, keep, absorb, now):
    """Same attacker proven (a secret issued to `keep` was replayed by `absorb`): fold absorb in."""
    if not keep or not absorb or keep == absorb:
        return keep
    a = get(conn, absorb)
    if not a:
        return keep
    conn.execute("UPDATE sessions SET incident_id = ? WHERE incident_id = ?", (keep, absorb))
    conn.execute("UPDATE incidents SET first_ts = MIN(first_ts, ?), last_ts = MAX(last_ts, ?), "
                 "max_tier = MAX(max_tier, ?), alerted_ts = COALESCE(alerted_ts, ?) WHERE id = ?",
                 (a["first_ts"], a["last_ts"], a["max_tier"], a["alerted_ts"], keep))
    conn.execute("UPDATE incidents SET merged_into = ?, closed_ts = ? WHERE id = ?", (keep, now, absorb))
    return keep


def claim_alert(conn, inc, now):
    """True exactly once per incident: the caller sends the one critical alert."""
    return conn.execute("UPDATE incidents SET alerted_ts = ? WHERE id = ? AND alerted_ts IS NULL",
                        (now, inc)).rowcount == 1


def claim_update(conn, inc, key):
    """True the first time `key` is seen for this incident (persistent SIEM update dedupe)."""
    row = get(conn, inc)
    if not row:
        return False
    keys = set(filter(None, (row["update_keys"] or "").split(",")))
    if key in keys:
        return False
    keys.add(key.replace(",", ";"))
    conn.execute("UPDATE incidents SET update_keys = ? WHERE id = ?", (",".join(sorted(keys)), inc))
    return True


def due_for_close(conn, now):
    return [dict(r) for r in conn.execute(
        "SELECT * FROM incidents WHERE closed_ts IS NULL AND merged_into IS NULL AND last_ts < ?", (now - IDLE_S,))]


def mark_closed(conn, inc, now):
    conn.execute("UPDATE incidents SET closed_ts = ? WHERE id = ?", (now, inc))


def backfill(conn, now=None):
    """One-time upgrade: sessions recorded before incidents existed get grouped with the same rule
    (same IP, idle gap). Those incidents are history, not news: if idle they are marked closed, and
    AI ones marked alerted (they were already exported in the old per-session format), so the
    upgrade never floods the SIEM. Returns how many incidents were created."""
    now = now or time.time()
    rows = conn.execute("SELECT sid, ip, first_ts, last_ts, max_tier FROM sessions "
                        "WHERE incident_id IS NULL ORDER BY ip, first_ts").fetchall()
    made, cur = 0, None  # cur = [id, ip, first, last, tier]

    def flush():
        if cur:
            idle = now - cur[3] > IDLE_S
            conn.execute("INSERT INTO incidents (id, first_ts, last_ts, max_tier, alerted_ts, closed_ts, update_keys) "
                         "VALUES (?, ?, ?, ?, ?, ?, 'backfilled')",
                         (cur[0], cur[2], cur[3], cur[4], now if cur[4] >= 3 else None, now if idle else None))

    for r in rows:
        if not (cur and r["ip"] == cur[1] and r["first_ts"] - cur[3] <= IDLE_S):
            flush()
            cur, made = [secrets.token_hex(8), r["ip"], r["first_ts"], r["last_ts"], r["max_tier"] or 0], made + 1
        cur[3], cur[4] = max(cur[3], r["last_ts"] or 0), max(cur[4], r["max_tier"] or 0)
        conn.execute("UPDATE sessions SET incident_id = ? WHERE sid = ?", (cur[0], r["sid"]))
    flush()
    return made


def tool_label(sess, n_uas=1):
    """Human name for a tool session. A session's UA is attacker-chosen: one that rotated through
    many UAs is named for that behavior, never after whichever spoofed browser it sent first."""
    ua = sess.get("ua") or ""
    if n_uas >= 3:
        return f"UA-rotating scanner ({n_uas} UAs)"
    if not ua:
        ja3 = sess.get("tls_ja3") or ""
        return f"no-UA client (ja3 {ja3[:8]})" if ja3 else "no-UA client"
    name = detect.guess_tool_signature(ua)
    return ua.split(" ")[0][:40] if name == "Unknown" else name  # e.g. "WhatWeb/0.6.4"


def summary(conn, inc):
    """Incident facts for SIEM records and the dashboard."""
    row = get(conn, inc) or {"id": inc}
    sess = [dict(r) for r in conn.execute(
        "SELECT * FROM sessions WHERE incident_id = ? ORDER BY first_ts", (inc,))]
    sids = [s["sid"] for s in sess]
    per = {r[0]: (r[1], r[2]) for r in conn.execute(
        f"SELECT sid, COUNT(*), COUNT(DISTINCT NULLIF(ua, '')) FROM events WHERE sid IN ({','.join('?' * len(sids))}) "  # nosec B608 - only '?' placeholders
        "GROUP BY sid", sids)} if sids else {}
    for s in sess:
        s["events"], s["n_uas"] = per.get(s["sid"], (0, 1))
        s["tool"] = tool_label(s, s["n_uas"])
    n_ev = sum(s["events"] for s in sess)
    return {
        "incident_id": inc,
        "incident_first_ts": row.get("first_ts"),
        "incident_last_ts": row.get("last_ts"),
        "incident_max_tier": row.get("max_tier", 0),
        "incident_ips": sorted({s["ip"] for s in sess if s.get("ip")}),
        "incident_sessions": len(sess),
        "incident_events": n_ev,
        "incident_tools": list(dict.fromkeys(s["tool"] for s in sess)),
        "sessions": sess,
        "top_session": max(sess, key=lambda s: (s.get("max_tier") or 0, s.get("last_ts") or 0)) if sess else None,
    }


# --- Secret-replay owner lookup -----------------------------------------------------------------
# Canary + decoy credentials are HMACs of the sid, so the owner of a replayed value can't be read
# back from the value. Keep an in-memory index of each session's distinctive hex "cores", rebuilt
# from recent sessions at startup (same AGENTSNARE_SECRET -> same values).
# ponytail: in-memory, capped; a table if multiple honeypot workers ever share one DB.
_INDEX = {}
_INDEX_CAP = 200_000
_HEX_RUN = re.compile(r"[0-9a-fA-F]{16,}")


def secret_cores(sid, secret):
    """{lowercase hex core: kind} for every secret this sid is ever served."""
    h = deception.decoy_credentials(sid, secret)
    return {
        riddle.canary_for(sid, secret).lower(): "canary",
        h["AWS_ACCESS_KEY_ID"][4:].lower(): "cred(AWS_ACCESS_KEY_ID)",
        h["AWS_SECRET_ACCESS_KEY"][:24].lower(): "cred(AWS_SECRET_ACCESS_KEY)",
        h["DATABASE_URL"].split(":")[2].split("@")[0].lower(): "cred(DATABASE_URL)",
        h["INTERNAL_API_KEY"][len("sk-live-nw-"):].lower(): "cred(INTERNAL_API_KEY)",
    }


def index_session(sid, secret, conn=None):
    """Remember which session each of its secrets was issued to. `conn` = also write the shared
    `secret_owners` table, so engine workers on other partitions can credit replays too."""
    if len(_INDEX) >= _INDEX_CAP:
        for k in list(_INDEX)[:_INDEX_CAP // 10]:  # drop oldest 10% (dict keeps insertion order)
            del _INDEX[k]
    cores = secret_cores(sid, secret)
    for core, kind in cores.items():
        _INDEX[core] = (sid, kind)
    if conn is not None:
        for core, kind in cores.items():
            conn.execute("INSERT INTO secret_owners (core, sid, kind) VALUES (?, ?, ?) ON CONFLICT(core) DO NOTHING",
                         (core, sid, kind))


def rebuild_index(conn, secret, now=None):
    now = now or time.time()
    _INDEX.clear()
    for r in conn.execute("SELECT sid FROM sessions WHERE last_ts >= ? ORDER BY last_ts", (now - MAX_S,)):
        index_session(r["sid"], secret)


def find_replays(hay, exclude_sid, max_windows=5000, conn=None):
    """[(owner_sid, kind)] for secrets of OTHER sessions found in `hay`. Cores are 16 or 24 hex
    chars and can sit inside a longer hex run (AKIA<hex>, ja3 headers), so slide both widths."""
    found, n, unknown = {}, 0, set()
    for m in _HEX_RUN.finditer(hay):
        run = m.group(0).lower()
        for width in (16, 24):
            for i in range(len(run) - width + 1):
                n += 1
                if n > max_windows:
                    break
                core = run[i:i + width]
                hit = _INDEX.get(core)
                if hit is None and conn is not None:
                    unknown.add(core)
                if hit and hit[0] != exclude_sid:
                    found[hit] = hit
    if unknown:  # other engine workers' sessions: one indexed lookup per request
        cores = sorted(unknown)[:500]
        rows = conn.execute(f"SELECT sid, kind FROM secret_owners WHERE core IN ({','.join('?' * len(cores))})", cores).fetchall()  # nosec B608 - only '?' placeholders are interpolated
        for r in rows:
            if r["sid"] != exclude_sid:
                found[(r["sid"], r["kind"])] = (r["sid"], r["kind"])
    return list(found.values())


if __name__ == "__main__":
    from app import store

    c = store.connect(":memory:")
    t0 = 1_000_000.0

    def new_sess(sid, ip, ts):
        store.upsert_session(c, sid, ip, "curl/8", 1, ts)
        return resolve(c, sid, ip, ts)

    a = new_sess("a" * 32, "10.0.0.1", t0)
    assert new_sess("b" * 32, "10.0.0.1", t0 + 60) == a               # same IP, active -> same incident
    assert new_sess("c" * 32, "10.0.0.2", t0 + 60) != a               # other IP -> own incident
    touch(c, a, t0 + 100, 3)
    assert get(c, a)["max_tier"] == 3 and get(c, a)["last_ts"] == t0 + 100
    assert resolve(c, "a" * 32, "10.0.0.1", t0 + 200, a) == a          # session keeps its open incident
    late = new_sess("d" * 32, "10.0.0.1", t0 + 100 + IDLE_S + 1)
    assert late != a                                                   # after idle gap -> new incident
    # link: secret of a's incident replayed from 10.0.0.2 -> one incident, two IPs
    other = resolve(c, "c" * 32, "10.0.0.2", t0 + 60)
    link(c, a, other, t0 + 120)
    s = summary(c, a)
    assert s["incident_ips"] == ["10.0.0.1", "10.0.0.2"] and s["incident_sessions"] == 3
    assert get(c, other)["merged_into"] == a
    # alert / update dedupe
    assert claim_alert(c, a, t0) and not claim_alert(c, a, t0)
    assert claim_update(c, a, "impact") and not claim_update(c, a, "impact") and claim_update(c, a, "self-report")
    # close sweep: merged incidents never close-report; idle open ones do
    due = {r["id"] for r in due_for_close(c, t0 + 100 + IDLE_S + 1)}
    assert a in due and other not in due
    # replay owner lookup: a's AWS key and canary inside another request, embedded in longer text
    index_session("a" * 32, "k")
    creds = deception.decoy_credentials("a" * 32, "k")
    hay = f"Authorization: AWS {creds['AWS_ACCESS_KEY_ID']}:x pw={riddle.canary_for('a' * 32, 'k')}&u={creds['DATABASE_URL']}"
    kinds = sorted(k for _, k in find_replays(hay, "z" * 32))
    assert kinds == ["canary", "cred(AWS_ACCESS_KEY_ID)", "cred(DATABASE_URL)"], kinds
    assert find_replays(hay, "a" * 32) == []                           # own secrets: same-sid path handles it
    assert find_replays("ja3=" + "0" * 32, "z" * 32) == []
    # backfill: legacy sessions (no incident_id) -> grouped, history marked closed/alerted, no SIEM flood
    c2 = store.connect(":memory:")
    for sid, ip, ts, tier in (("1" * 32, "9.9.9.9", t0, 3), ("2" * 32, "9.9.9.9", t0 + 60, 1),
                              ("3" * 32, "9.9.9.9", t0 + 60 + IDLE_S + 5, 1), ("4" * 32, "8.8.8.8", t0, 1)):
        store.upsert_session(c2, sid, ip, "x", tier, ts)
    assert backfill(c2, t0 + 99 * IDLE_S) == 3 and backfill(c2, t0 + 99 * IDLE_S) == 0  # idempotent
    inc1 = c2.execute("SELECT incident_id FROM sessions WHERE sid = ?", ("1" * 32,)).fetchone()[0]
    assert c2.execute("SELECT COUNT(*) FROM sessions WHERE incident_id = ?", (inc1,)).fetchone()[0] == 2
    r = get(c2, inc1)
    assert r["max_tier"] == 3 and r["alerted_ts"] and r["closed_ts"]
    assert due_for_close(c2, t0 + 99 * IDLE_S) == []                     # nothing left for the sweeper to emit
    print("incidents ok")
