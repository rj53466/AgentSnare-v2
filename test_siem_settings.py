"""1.4 server-side SIEM settings: encrypted at rest, real probe status, auth required."""
import http.server, json, os, sqlite3, sys, tempfile, threading, time

tmp = tempfile.mkdtemp()
os.environ.update(AGENTSNARE_DB=os.path.join(tmp, "t.db"), AGENTSNARE_SECRET="s" * 32,
                  AGENTSNARE_AUTH_FILE=os.path.join(tmp, "a.json"), AGENTSNARE_MFA_KEY_FILE=os.path.join(tmp, "k"))
os.environ.pop("SIEM_WEBHOOK", None)
sys.path.insert(0, "dashboard-react")
got, code = [], [200]


class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        got.append((self.headers.get("Authorization"), json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
        self.send_response(code[0]); self.end_headers()
    def log_message(self, *a): pass


srv = http.server.HTTPServer(("127.0.0.1", 0), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
url = f"http://127.0.0.1:{srv.server_port}/hec"

from fastapi.testclient import TestClient
import server
from auth_mfa import ACTIVE_MFA_SESSIONS
ACTIVE_MFA_SESSIONS["tok"] = time.time() + 3600
c = TestClient(server.app)
A = {"Authorization": "Bearer tok"}

assert c.get("/api/settings/siem").status_code == 401 and c.put("/api/settings/siem", json={}).status_code == 401
assert c.get("/api/settings/siem", headers=A).json()["source"] == "none"
assert c.put("/api/settings/siem", headers=A, json={"url": "ftp://x"}).status_code == 400
r = c.put("/api/settings/siem", headers=A, json={"url": url, "format": "splunk_hec", "enabled": True,
                                                 "auth_header": "Splunk SECRET-TOKEN-1"}).json()
assert r["has_auth"] and r["enabled"] and "SECRET-TOKEN-1" not in json.dumps(r)
assert "SECRET-TOKEN-1" not in json.dumps(c.get("/api/settings/siem", headers=A).json())
raw = sqlite3.connect(os.environ["AGENTSNARE_DB"]).execute("select value from settings").fetchone()[0]
assert "SECRET-TOKEN-1" not in raw, "auth header stored in clear"

t = c.post("/api/settings/siem/test", headers=A).json()
assert t["ok"] and t["status"] == 200, t
assert got[-1][0] == "Splunk SECRET-TOKEN-1" and got[-1][1]["event"]["event"] == "siem_test", got[-1]
code[0] = 403
t = c.post("/api/settings/siem/test", headers=A).json()
assert not t["ok"] and t["status"] == 403, t  # real status, not a fake success
srv.shutdown(); srv.server_close()
t = c.post("/api/settings/siem/test", headers=A).json()
assert not t["ok"] and t["status"] is None, t  # unreachable
print("siem settings ok")

# honeypot side: a DB-configured webhook receives the real T3 export
srv2 = http.server.HTTPServer(("127.0.0.1", 0), H)
threading.Thread(target=srv2.serve_forever, daemon=True).start()
got.clear(); code[0] = 200
os.environ.update(AGENTSNARE_PREFIX="/ops", AGENTSNARE_TARPIT_S="0", AGENTSNARE_JITTER_S="0",
                  AGENTSNARE_SIEM_LOG=os.path.join(tmp, "s.log"))
from app import main as hp, settings, store
conn = store.connect(os.environ["AGENTSNARE_DB"])
settings.put_siem(conn, hp.Config().secret, f"http://127.0.0.1:{srv2.server_port}/x", "json", True, "Bearer Z")
h = TestClient(hp.app, client=("127.0.0.1", 5000), headers={"X-Forwarded-For": "198.18.9.9"})
h.get("/ops/api/captcha/bypass?token=BYPASS-7702")
for i in range(9):
    h.get(f"/ops/maze/{i:08x}")
h.get("/ops/maze/000000ff")
for _ in range(50):
    if got: break
    time.sleep(0.1)
assert got and got[0][0] == "Bearer Z" and got[0][1]["event"] == "ai_agent_detected", got
print("honeypot webhook wiring ok")
