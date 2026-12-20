"""Phase 4: /api/honeytokens aggregates trap hits; /api/sensors lists local services; both need auth."""
import json, os, sys, tempfile, time
from fastapi.testclient import TestClient

d = tempfile.mkdtemp()
os.environ.update(AGENTSNARE_DB=os.path.join(d, "a.db"), AGENTSNARE_SIEM_LOG=os.path.join(d, "s.log"), AGENTSNARE_SECRET="s" * 32)
sys.path.insert(0, "dashboard-react")
import server
from app import store

db = store.connect(os.environ["AGENTSNARE_DB"])
now = time.time()
for i, (hh, canary) in enumerate([(["fake-env"], 0), (["fake-env", "honey-url"], 1)]):
    db.execute("INSERT INTO sessions (sid, first_ts, last_ts, max_tier, ip, honey_hits, canary_hit) VALUES (?,?,?,?,?,?,?)",
               (f"s{i}", now, now, 3, f"203.0.113.{i}", json.dumps(hh), canary))
db.commit()
server.ACTIVE_MFA_SESSIONS["t"] = time.time() + 900
auth = {"Authorization": "Bearer t"}
c = TestClient(server.app)
assert c.get("/api/honeytokens").status_code == 401 and c.get("/api/sensors").status_code == 401
t = {x["name"]: x for x in c.get("/api/honeytokens", headers=auth).json()["traps"]}
assert t["fake-env"]["hits"] == 2 and t["canary-reuse"]["hits"] == 1 and len(t["fake-env"]["ips"]) == 2, t
s = c.get("/api/sensors", headers=auth).json()["sensors"]
assert {x["name"] for x in s} >= {"Honeypot app", "Dashboard API"}
print("phase4 api ok")
