"""Phase 3 API check: outputs/rules CRUD, masking, real Test probe, preview. Auth is bypassed via dependency override."""
import os
import sys
import tempfile

d = tempfile.mkdtemp()
os.environ.update(AGENTSNARE_DB=os.path.join(d, "a.db"), AGENTSNARE_SECRET="api-test-secret")
sys.path.insert(0, "dashboard-react")
import server  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from test_outputs import http_server, Hits  # noqa: E402

server.app.dependency_overrides[server.verify_token] = lambda: True
c = TestClient(server.app)
hits = Hits()
srv, base = http_server(hits)
r = c.post("/api/settings/outputs", json={"name": "hec", "kind": "splunk-hec", "config": {"url": base + "/e", "token": "tok-abcdef-1234"}})
assert r.status_code == 200, r.text
oid = r.json()["id"]
g = c.get("/api/settings/outputs").json()
assert g["outputs"][0]["config"]["token"].endswith("1234") and "abcdef" not in str(g) and "splunk-hec" in g["kinds"]
t = c.post(f"/api/settings/outputs/{oid}/test").json()
assert t["ok"] and t["status"] == 200 and hits and hits[0][1]["Authorization"] == "Splunk tok-abcdef-1234", t
assert c.put(f"/api/settings/outputs/{oid}", json={"name": "hec2", "kind": "splunk-hec", "config": g["outputs"][0]["config"]}).status_code == 200
assert c.post(f"/api/settings/outputs/{oid}/test").json()["ok"]  # masked placeholder kept the real token
assert c.post("/api/settings/outputs", json={"name": "x", "kind": "nope", "config": {}}).status_code == 400
assert c.post("/api/settings/outputs", json={"name": "x", "kind": "syslog", "config": {"host": "h", "proto": "icmp"}}).status_code == 400
assert c.post("/api/settings/outputs/zzz/test").status_code == 404
rr = c.post("/api/settings/rules", json={"name": "T3", "when": {"tier_gte": 3}, "then": {"outputs": [oid]}})
assert rr.status_code == 200 and c.get("/api/settings/rules").json()["rules"][0]["name"] == "T3"
assert c.post("/api/settings/rules", json={"name": "bad", "when": {"nope": 1}}).status_code == 400
assert c.post("/api/settings/rules/preview", json={"name": "p", "when": {"tier_gte": 1}}).json()["matched"] == 0
assert c.delete(f"/api/settings/rules/{rr.json()['id']}").status_code == 200
assert c.delete(f"/api/settings/outputs/{oid}").status_code == 200 and c.delete(f"/api/settings/outputs/{oid}").status_code == 404
srv.shutdown()
print("outputs api ok")

# attribution endpoint
from app import store  # noqa: E402
db = store.connect(os.environ["AGENTSNARE_DB"])
db.execute("INSERT INTO sessions (sid, first_ts, last_ts, max_tier, ua, ip) VALUES (?,?,?,?,?,?)",
           ("z" * 32, __import__("time").time() - 5, __import__("time").time(), 3, "codex-cli/0.9", "198.18.0.5"))
db.close()
j = c.get("/api/attribution?days=1").json()
assert j["harness"] == {"codex": 1} and j["sessions"][0]["model_family"] == "gpt" and j["sessions"][0]["confidence"] <= 0.6, j
print("attribution api ok")

# analyst endpoints
a = c.get("/api/analyst/config").json()
assert a["provider"] == "none" and a["data_goes_to"].startswith("nowhere") and "api_key" not in a, a
assert c.put("/api/analyst/config", json={"provider": "anthropic", "api_key": "sk-ant-oat01-x"}).status_code == 400
assert c.post("/api/analyst/skip").json()["wizard_done"] is True
assert c.post("/api/analyst/ask", json={"question": "ai agents today"}).json()["source"] == "rules"
assert c.get("/api/analyst/patterns").status_code == 200
print("analyst api ok")

# Phase 7 exports
from app import incidents  # noqa: E402
db = store.connect(os.environ["AGENTSNARE_DB"])
t0 = __import__("time").time()
db.execute("INSERT INTO incidents (id, first_ts, last_ts, max_tier) VALUES ('incx', ?, ?, 3)", (t0 - 50, t0))
db.execute("UPDATE sessions SET incident_id = 'incx' WHERE sid = ?", ("z" * 32,))
for i, p in enumerate(["/.env", "/maze/3"]):
    db.execute("INSERT INTO events (ts, sid, ip, ua, method, path, tier) VALUES (?,?,?,?,?,?,?)", (t0 - 40 + i, "z" * 32, "198.18.0.5", "u", "GET", p, 3))
db.close()
import yaml, json as _j  # noqa: E402
r = c.get("/api/incidents/incx/export?format=sigma")
assert r.status_code == 200 and yaml.safe_load(r.text)["logsource"]["category"] == "webserver" and "attachment" in r.headers["content-disposition"]
assert _j.loads(c.get("/api/incidents/incx/export?format=stix").text)["type"] == "bundle"
assert c.get("/api/incidents/incx/export?format=csv").text.startswith("type,value")
assert c.get("/api/incidents/incx/export?format=zip").status_code == 400 and c.get("/api/incidents/nope/export").status_code == 404
rp = c.get("/api/sessions/" + "z" * 32 + "/replay").json()
assert len(rp["steps"]) == 2 and rp["steps"][1]["t"] == 1.0
h = c.get("/api/sessions/" + "z" * 32 + "/replay.html")
assert "default-src 'none'" in h.headers["content-security-policy"] and "/maze/3" in h.text
assert c.get("/api/sessions/nope/replay").status_code == 404
assert c.get("/api/report.pdf?days=1").content[:5] == b"%PDF-"
print("exports api ok")

z = c.post("/api/breadcrumbs/kit", json={"label": "pc-01", "sensor_host": "10.0.0.9"})
assert z.status_code == 200 and z.content[:2] == b"PK" and c.post("/api/breadcrumbs/kit", json={"label": "../x"}).status_code == 400
assert c.get("/api/breadcrumbs").json()["breadcrumbs"][0]["label"] == "pc-01"
print("breadcrumb api ok")

import io, zipfile  # noqa: E402
zf = zipfile.ZipFile(io.BytesIO(c.get("/api/incidents/incx/abuse-pack").content))
assert {"abuse-report.txt", "indicators.csv", "mission-text.txt"} <= set(zf.namelist()) and any(n.startswith("timeline-") for n in zf.namelist())
assert c.get("/api/incidents/nope/abuse-pack").status_code == 404
print("abuse pack ok")
