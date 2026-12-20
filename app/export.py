"""Evidence export (Phase 7.1/7.2): Sigma rule, STIX 2.1 bundle and CSV of an incident's indicators, plus the
session replay timeline and a self-contained HTML evidence file.

Everything an attacker controls (UA, paths) is escaped for its target format: YAML single-quoted scalars, STIX pattern
string escapes, CSV formula guard, HTML entity escaping. Decoy credentials appear only as masked prefixes.
"""
import csv
import html
import io
import json
import re
import time
import uuid

from app import analyst, deception, store

NS = uuid.UUID("6f1c0e0a-5d1e-4d7b-9a53-1f0a7c4b2e11")
_CTL = re.compile(r"[\x00-\x1f\x7f]")


def _clean(s, n=200):
    return _CTL.sub(" ", str(s or "")).strip()[:n]


def yq(s):
    """YAML single-quoted scalar (only escape is a doubled quote); control characters removed first."""
    return "'" + _clean(s).replace("'", "''") + "'"


def iocs(conn, inc, secret=""):
    """Indicators of one incident: IPs, JA3, user agents, honey/maze paths, masked decoy key prefixes."""
    f = analyst.incident_facts(conn, inc)
    rows = [dict(r) for r in conn.execute("SELECT sid, ip, ua, tls_ja3, first_ts, last_ts FROM sessions WHERE incident_id = ?", (inc,))]
    uas = list(dict.fromkeys(_clean(r["ua"], 160) for r in rows if r.get("ua")))
    ja3 = list(dict.fromkeys(r["tls_ja3"] for r in rows if r.get("tls_ja3")))
    paths = [p for p in f["sample_paths"] if re.search(r"/(maze|\.env|\.git|backup|internal|api/keys)", p)]
    decoys = []
    if secret:
        for r in rows[:5]:
            try:
                k = deception.decoy_credentials(r["sid"], secret)["AWS_ACCESS_KEY_ID"]
                decoys.append(k[:8] + "*" * 8)
            except Exception:
                pass
    dropped = store.dropped_files_for_incident(conn, inc)
    return {"incident_id": inc, "ips": f["ips"], "ja3": ja3, "user_agents": uas, "paths": paths, "decoy_prefixes": decoys,
            "tier": f["tier"], "mitre": f["mitre"], "first_ts": min((r["first_ts"] or 0 for r in rows), default=0),
            "last_ts": max((r["last_ts"] or 0 for r in rows), default=0), "attribution": f["attribution"], "dropped_files": dropped}


def sigma(ioc):
    """Web-server log rule (Sigma 'webserver' category) matching the observed source, client and decoy paths."""
    lines = [f"title: AgentSnare AI agent activity {_clean(ioc['incident_id'], 40)}",
             f"id: {uuid.uuid5(NS, str(ioc['incident_id']))}", "status: experimental",
             "description: Requests matching an AI agent contained by an AgentSnare honeypot. Source IPs may be shared or rotating; review before blocking.",
             f"date: {time.strftime('%Y-%m-%d', time.gmtime(ioc['last_ts'] or time.time()))}",
             "logsource:", "  category: webserver", "detection:"]
    conds = []
    for key, field, vals in (("ip", "c-ip", ioc["ips"]), ("ua", "cs-user-agent|contains", [u[:80] for u in ioc["user_agents"]]),
                             ("path", "cs-uri-stem|contains", ioc["paths"])):
        if vals:
            lines += [f"  sel_{key}:", f"    {field}:"] + [f"      - {yq(v)}" for v in vals[:20]]
            conds.append(f"sel_{key}")
    if not conds:
        lines += ["  sel_none:", "    c-ip: '0.0.0.0'"]
        conds = ["sel_none"]
    lines += [f"  condition: {' or '.join(conds)}", "falsepositives:", "  - Shared NAT or VPN egress addresses", "level: high"]
    if ioc["mitre"]:
        lines += ["tags:"] + [f"  - attack.{m['technique'].lower()}" for m in ioc["mitre"]]
    return "\n".join(lines) + "\n"


def yara(ioc):
    """One YARA rule per file an attacker dropped on a bait endpoint, matched by sha256 only -- no bytes
    are ever stored, so the rule carries no content condition, just the hash and identifying metadata."""
    rules = []
    for i, d in enumerate(ioc["dropped_files"][:50]):
        name = re.sub(r"[^A-Za-z0-9_]", "_", _clean(d["filename"], 60)) or "file"
        rules.append(
            f'rule agentsnare_dropped_{i}_{name}\n{{\n    meta:\n        incident = "{_clean(ioc["incident_id"], 60)}"\n'
            f'        filename = "{_clean(d["filename"], 200).replace(chr(34), "")}"\n        size = {int(d["size"])}\n'
            f'    condition:\n        hash.sha256(0, filesize) == "{_clean(d["sha256"], 64)}"\n}}')
    if not rules:
        rules = [f'rule agentsnare_no_dropped_files_{_clean(ioc["incident_id"], 40) or "x"}\n{{\n    meta:\n        note = "no files were dropped in this incident"\n    condition:\n        false\n}}']
    return "\n\n".join(rules) + "\n"


def _stix_str(s):
    return _CTL.sub(" ", str(s)).replace("\\", "\\\\").replace("'", "\\'")


def stix(ioc):
    """STIX 2.1 bundle: one Indicator per IP, user agent and masked decoy prefix."""
    now = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(ioc["last_ts"] or time.time()))
    objs = []
    pats = [(f"ipv4-addr:value = '{_stix_str(ip)}'" if ":" not in ip else f"ipv6-addr:value = '{_stix_str(ip)}'", f"Source {ip}") for ip in ioc["ips"]]
    pats += [(f"network-traffic:extensions.'http-request-ext'.request_header.'User-Agent' = '{_stix_str(u)}'", "Agent user-agent") for u in ioc["user_agents"][:10]]
    for pat, name in pats:
        objs.append({"type": "indicator", "spec_version": "2.1", "id": "indicator--" + str(uuid.uuid5(NS, f"{ioc['incident_id']}|{pat}")),
                     "created": now, "modified": now, "name": _clean(name, 100), "pattern": f"[{pat}]", "pattern_type": "stix",
                     "valid_from": now, "labels": ["malicious-activity"], "confidence": 60 if ioc["tier"] >= 3 else 30})
    return json.dumps({"type": "bundle", "id": "bundle--" + str(uuid.uuid5(NS, "b|" + str(ioc["incident_id"]))), "objects": objs}, indent=1)


def _csv_cell(v):
    v = _CTL.sub(" ", str(v))
    return "'" + v if v[:1] in "=+-@" else v  # spreadsheet formula guard


def csv_text(ioc):
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\n")
    w.writerow(["type", "value", "incident", "first_seen", "last_seen"])
    iso = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t)) if t else ""
    for typ, vals in (("ip", ioc["ips"]), ("ja3", ioc["ja3"]), ("user-agent", ioc["user_agents"]), ("path", ioc["paths"]), ("decoy-key-prefix", ioc["decoy_prefixes"])):
        for v in vals:
            w.writerow([typ, _csv_cell(v), _csv_cell(ioc["incident_id"]), iso(ioc["first_ts"]), iso(ioc["last_ts"])])
    return out.getvalue()


# ---------------------------------------------------------------------------------------------- replay
def replay(conn, sid, limit=2000):
    """Ordered timeline with offsets from the first request, so a player can honour real timing."""
    ev = [dict(r) for r in conn.execute("SELECT ts, method, path, tier, note, ip FROM events WHERE sid = ? ORDER BY ts LIMIT ?", (sid, limit))]
    t0 = ev[0]["ts"] if ev else 0
    steps = [{"t": round(e["ts"] - t0, 3), "method": _clean(e["method"], 10), "path": _clean(e["path"], 300), "tier": e["tier"], "note": _clean(e["note"], 120)} for e in ev]
    return {"sid": sid, "start_ts": t0, "duration_s": steps[-1]["t"] if steps else 0, "steps": steps}


def replay_html(r):
    """One self-contained evidence file (no external requests). All text is entity-escaped server-side; the script only
    reveals rows and sets textContent-free attributes, never builds HTML from data."""
    rows = "\n".join(f'<tr data-t="{s["t"]}" class="t{int(s["tier"] or 0)}"><td>{s["t"]:.2f}s</td><td>{html.escape(s["method"])}</td>'
                     f'<td>{html.escape(s["path"])}</td><td>T{int(s["tier"] or 0)}</td><td>{html.escape(s["note"])}</td></tr>' for s in r["steps"])
    return f"""<!doctype html><meta charset="utf-8"><title>Session replay {html.escape(r['sid'][:8])}</title>
<style>body{{font:14px system-ui;margin:2rem}}table{{border-collapse:collapse;width:100%}}td,th{{border-bottom:1px solid #ccc;padding:4px 8px;text-align:left}}
tr.hide{{display:none}}.t3{{background:#fde8e8}}.t2{{background:#fff4e0}}</style>
<h1>Session replay</h1><p>Session {html.escape(r['sid'])} &middot; {len(r['steps'])} requests &middot; {r['duration_s']:.1f}s &middot; captured {html.escape(time.strftime('%Y-%m-%d %H:%M:%SZ', time.gmtime(r['start_ts'] or 0)))}</p>
<p><button id="p">Play</button> speed <select id="s"><option>1</option><option>2</option><option>4</option><option>8</option><option>16</option></select>
<button id="r">Show all</button></p>
<table><thead><tr><th>Time</th><th>Method</th><th>Path</th><th>Tier</th><th>Note</th></tr></thead><tbody id="b">
{rows}
</tbody></table>
<script>
const rows=[...document.querySelectorAll('#b tr')];let timer=null;
function reset(){{rows.forEach(x=>x.classList.add('hide'))}}
function play(){{reset();const sp=+document.getElementById('s').value;const t0=performance.now();
clearInterval(timer);timer=setInterval(()=>{{const t=(performance.now()-t0)/1000*sp;let all=true;
rows.forEach(x=>{{if(+x.dataset.t<=t)x.classList.remove('hide');else all=false}});if(all)clearInterval(timer)}},50)}}
document.getElementById('p').onclick=play;
document.getElementById('r').onclick=()=>{{clearInterval(timer);rows.forEach(x=>x.classList.remove('hide'))}};
</script>"""


def demo():
    ioc = {"incident_id": "inc-1", "ips": ["203.0.113.7", "2001:db8::1"], "ja3": ["abc"],
           "user_agents": ["evil'UA\nx: y", "=cmd|' /C calc'!A0"], "paths": ["/maze/1", "/.env"], "decoy_prefixes": ["AKIAXXXX********"],
           "tier": 3, "mitre": [{"technique": "T1595", "name": "x"}], "first_ts": 1700000000.0, "last_ts": 1700000100.0, "attribution": {},
           "dropped_files": [{"filename": 'evil".php', "ext": "php", "sha256": "a" * 64, "size": 42}]}
    import yaml
    y = yaml.safe_load(sigma(ioc))
    assert y["logsource"]["category"] == "webserver" and y["detection"]["sel_ip"]["c-ip"] == ioc["ips"] and y["tags"] == ["attack.t1595"], y
    assert y["detection"]["sel_ua"]["cs-user-agent|contains"][0] == "evil'UA x: y", y  # quote + newline neutralised, not a new key
    assert y["detection"]["condition"] == "sel_ip or sel_ua or sel_path"
    b = json.loads(stix(ioc))
    assert b["type"] == "bundle" and all(o["pattern"].startswith("[") and o["spec_version"] == "2.1" for o in b["objects"]) and len(b["objects"]) == 4
    assert "\\'" in json.dumps(b) and not any("\n" in o["pattern"] for o in b["objects"])
    c = csv_text(ioc)
    assert "'=cmd" in c and "\n,\n" not in c and c.splitlines()[0] == "type,value,incident,first_seen,last_seen"
    y_text = yara(ioc)
    assert "a" * 64 in y_text and 'rule agentsnare_dropped_0_evil' in y_text and '"' not in y_text.split("filename = ")[1].split("\n")[0][1:-1]
    assert "false" in yara({**ioc, "dropped_files": []})
    r = {"sid": "s" * 32, "start_ts": 1.0, "duration_s": 2.0, "steps": [{"t": 0.0, "method": "GET", "path": "/<script>alert(1)</script>", "tier": 3, "note": '"><img src=x>'}]}
    h = replay_html(r)
    assert "<script>alert(1)" not in h and "&lt;script&gt;" in h and "<img src=x>" not in h and "http://" not in h.replace("http://www", "")
    print("export ok")


if __name__ == "__main__":
    demo()
