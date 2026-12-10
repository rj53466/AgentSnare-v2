"""1.6 cookie session + CSRF: httpOnly/SameSite=Strict cookie, CSRF on writes, Bearer still works, logout kills it."""
import os, sys, tempfile
import pyotp

tmp = tempfile.mkdtemp()
os.environ.update(AGENTSNARE_DB=os.path.join(tmp, "t.db"), AGENTSNARE_SECRET="s" * 32,
                  AGENTSNARE_AUTH_FILE=os.path.join(tmp, "a.json"), AGENTSNARE_MFA_KEY_FILE=os.path.join(tmp, "k"))
sys.path.insert(0, "dashboard-react")
from fastapi.testclient import TestClient
import server

c = TestClient(server.app, client=("127.0.0.1", 5000), base_url="http://127.0.0.1:8501")
su = c.post("/api/auth/mfa/setup", json={"username": "op", "password": "correct horse"}).json()
login = {"username": "op", "password": "correct horse", "totp_code": pyotp.TOTP(su["secret"]).now()}
r = c.post("/api/auth/mfa/login", json=login)
assert r.status_code == 200, r.text
sc = r.headers["set-cookie"].lower()
assert "as_session=" in sc and "httponly" in sc and "samesite=strict" in sc, sc
assert "secure" not in sc  # plain-http loopback; Secure is added automatically on https
csrf, bearer = r.json()["csrf"], r.json()["token"]

assert c.get("/api/settings/siem").status_code == 200                      # cookie alone reads
put = {"url": "", "format": "json", "enabled": False}
assert c.put("/api/settings/siem", json=put).status_code == 403            # write without CSRF
assert c.put("/api/settings/siem", json=put, headers={"X-CSRF-Token": "bad"}).status_code == 403
assert c.put("/api/settings/siem", json=put, headers={"X-CSRF-Token": csrf}).status_code == 200
assert c.get("/api/auth/mfa/session").json() == {"authenticated": True, "csrf": csrf}

b = TestClient(server.app)                                                  # no cookie, Bearer only
assert b.put("/api/settings/siem", json=put, headers={"Authorization": f"Bearer {bearer}"}).status_code == 200
assert b.get("/api/settings/siem").status_code == 401 and b.get("/api/auth/mfa/session").json() == {"authenticated": False}

assert c.post("/api/auth/mfa/logout").status_code == 200
assert c.get("/api/settings/siem").status_code == 401, "cookie session survived logout"
print("auth cookie ok")
