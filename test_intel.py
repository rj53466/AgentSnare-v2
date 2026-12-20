"""7.8 opt-in intel sharing: off by default, preview never leaks withheld fields, TAXII gated by consent + feed token."""
import json, os, sys, tempfile, time

tmp = tempfile.mkdtemp()
os.environ.update(AGENTSNARE_DB=os.path.join(tmp, "t.db"), AGENTSNARE_SECRET="s" * 32,
                  AGENTSNARE_AUTH_FILE=os.path.join(tmp, "a.json"), AGENTSNARE_MFA_KEY_FILE=os.path.join(tmp, "k"))
sys.path.insert(0, "dashboard-react")

from fastapi.testclient import TestClient
import server
from auth_mfa import ACTIVE_MFA_SESSIONS
from app import intel, store

ACTIVE_MFA_SESSIONS["tok"] = time.time() + 3600
c = TestClient(server.app)
A = {"Authorization": "Bearer tok"}

conn = store.connect(os.environ["AGENTSNARE_DB"])
now = time.time()
conn.execute("INSERT INTO sessions (sid, first_ts, last_ts, max_tier, ua, ip, honey_hits, tls_ja3) VALUES "
             "('s1', ?, ?, 3, 'Leaky/1.0 corp-xyz', '198.51.100.9', '[\"canary\"]', ?)", (now - 30, now, "c" * 32))
for i in range(6):
    conn.execute("INSERT INTO events (sid, ts, method, path) VALUES ('s1', ?, 'GET', '/private/corp-xyz')", (now - 30 + i * 4,))
conn.execute("INSERT INTO sessions (sid, first_ts, last_ts, max_tier, ua, ip, tls_ja3) VALUES "
             "('benign', ?, ?, 0, 'Mozilla', '192.0.2.1', ?)", (now - 30, now, "d" * 32))
conn.close()

# Dashboard API needs operator auth.
for path in ("/api/intel", "/api/intel/preview"):
    assert c.get(path).status_code == 401
assert c.put("/api/intel", json={"enabled": True}).status_code == 401

st = c.get("/api/intel", headers=A).json()
assert st["enabled"] is False and st["has_feed_token"] is False, "sharing must be off by default"

preview = c.get("/api/intel/preview", headers=A).text
for leak in ("198.51.100.9", "corp-xyz", "Leaky", "s1", "192.0.2.1"):
    assert leak not in preview, f"withheld value in preview: {leak}"
objs = json.loads(preview)["objects"]
assert len(objs) == 1 and "c" * 32 in objs[0]["pattern"], "only the T2+ session is shared"
assert "d" * 32 not in preview, "T0 visitor must not be shared"

# TAXII is invisible while off: plain 404, with or without a token.
for path in ("/taxii2/", "/taxii2/agentsnare/collections/"):
    assert c.get(path).status_code == 404 and c.get(path, headers={"Authorization": "Bearer x"}).status_code == 404
# Operator session token is not a feed credential.
assert c.get("/taxii2/", headers=A).status_code == 404

feed = c.put("/api/intel", headers=A, json={"enabled": True, "note": "test consent"}).json()["feed_token"]
assert feed and feed not in json.dumps(c.get("/api/intel", headers=A).json()), "feed token is shown only once"
F = {"Authorization": f"Bearer {feed}"}
assert c.get("/taxii2/", headers=F).json()["api_roots"] == ["/taxii2/agentsnare/"]
r = c.get(f"/taxii2/agentsnare/collections/{intel.COLLECTION_ID}/objects/", headers=F)
assert r.status_code == 200 and r.headers["content-type"].startswith("application/taxii+json")
assert len(r.json()["objects"]) == 1 and "198.51.100.9" not in r.text
assert c.get("/taxii2/agentsnare/collections/nope/objects/", headers=F).status_code == 404
assert c.get("/taxii2/", headers={"Authorization": f"Bearer {feed}x"}).status_code == 404

# Withdrawal closes the feed and revokes the token at once.
c.put("/api/intel", headers=A, json={"enabled": False, "note": "withdrawn"})
assert c.get("/taxii2/", headers=F).status_code == 404
st = c.get("/api/intel", headers=A).json()
assert st["enabled"] is False and [h["enabled"] for h in st["history"]] == [True, False]

intel.demo()
print("test_intel ok")
