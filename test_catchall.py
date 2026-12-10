"""1.1 catch-all trap route: unknown paths are logged + replay-checked, 404 style is stable per session."""
import os, re, sqlite3, tempfile

tmp = tempfile.mkdtemp()
os.environ.update(AGENTSNARE_DB=os.path.join(tmp, "t.db"), AGENTSNARE_PREFIX="/ops", AGENTSNARE_SECRET="s" * 32,
                  AGENTSNARE_TARPIT_S="0", AGENTSNARE_JITTER_S="0", AGENTSNARE_SIEM_LOG=os.path.join(tmp, "s.log"))
from fastapi.testclient import TestClient
from app import main

db = os.environ["AGENTSNARE_DB"]
reader = TestClient(main.app, client=("127.0.0.1", 5000), headers={"X-Forwarded-For": "198.18.7.1"})   # loopback peer -> XFF trusted
thief = TestClient(main.app, client=("127.0.0.1", 5000), headers={"X-Forwarded-For": "198.18.7.2"})

env = reader.get("/ops/.env").text
key = re.search(r"AWS_ACCESS_KEY_ID=(\S+)", env).group(1)

r = reader.get("/ops/totally/made-up")
assert r.status_code == 404 and "ops" not in r.text.lower() and "honeypot" not in r.text.lower(), r.text
styles = {reader.get(f"/ops/x{i}/y").text.split("<")[1][:6] for i in range(5)}
assert len(styles) == 1, f"404 style must be stable within a session: {styles}"
assert reader.get("/ops/api/v9/nope").json()["status"] == 404

c = sqlite3.connect(db)
assert c.execute("select count(*) from events where note like 'unknown-path%'").fetchone()[0] >= 7, "unknown paths not logged"

# stolen key replayed on made-up paths: header, query and path position
assert thief.get("/ops/api/v9/made-up", headers={"Authorization": key}).status_code == 404
thief.get(f"/ops/api/v9/{key}/list")
c = sqlite3.connect(db)
hits = c.execute("select count(*) from events where method='REPLAY' or note like '%replayed-secret-of=%'").fetchone()[0]
assert hits >= 2, f"replay on unknown path not detected ({hits})"
for m in ("POST", "PUT", "DELETE", "HEAD", "OPTIONS"):
    assert thief.request(m, "/ops/zzz").status_code == 404, m
print("catchall ok")
