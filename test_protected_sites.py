"""The protected-site workflow isolates site activity and attributes alert delivery."""

import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time

from fastapi.testclient import TestClient


with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
    db = Path(folder) / "sites.db"
    log = Path(folder) / "siem.log"
    secret = "s" * 32
    os.environ.update(AGENTSNARE_DB=str(db), AGENTSNARE_SIEM_LOG=str(log), AGENTSNARE_SECRET=secret,
                      AGENTSNARE_PREFIX="/ops", AGENTSNARE_TARPIT_S="0", AGENTSNARE_JITTER_S="0",
                      AGENTSNARE_GATEWAY_UPSTREAM="http://127.0.0.1:8000")
    sys.path.insert(0, "dashboard-react")

    import server
    from app import main, riddle, store

    server.ACTIVE_MFA_SESSIONS["operator-session"] = time.time() + 900
    auth = {"Authorization": "Bearer operator-session"}

    def gateway(client, name):
        response = client.post("/api/protected-sites", headers=auth, json={"url": name})
        assert response.status_code == 201
        setup = response.json()
        key = re.search(r"X-Protected-Site-Key (\S+);", setup["nginx_config"]).group(1)
        assert "proxy_pass http://127.0.0.1:8000;" in setup["nginx_config"]
        return setup, {"X-Protected-Site-Key": key, "X-Forwarded-For": "198.18.3.1"}

    with TestClient(server.app) as dashboard, TestClient(main.app) as decoy:
        assert dashboard.get("/api/protected-sites").status_code == 401
        assert dashboard.post("/api/protected-sites", headers=auth, json={"url": "https://example.test/path"}).status_code == 400
        one, h1 = gateway(dashboard, "https://One.Example.test:443")
        two, h2 = gateway(dashboard, "http://192.0.2.2:8080")
        assert one["check_url"] == "https://one.example.test/ops/_gateway-check"
        assert two["check_url"] == "http://192.0.2.2:8080/ops/_gateway-check"
        assert dashboard.post("/api/protected-sites", headers=auth, json={"url": "one.example.test"}).status_code == 409
        assert decoy.get("/ops/_gateway-check").status_code == 404
        assert decoy.get("/ops/_gateway-check", headers=h1).status_code == 200
        assert decoy.get("/ops/_gateway-check", headers=h2).status_code == 200
        assert all(site["verified_at"] for site in dashboard.get("/api/protected-sites", headers=auth).json())
        assert h1["X-Protected-Site-Key"] not in dashboard.get("/api/protected-sites", headers=auth).text

        one_sid = decoy.get("/ops/", headers=h1).cookies.get("sid")
        decoy.cookies.clear()
        two_sid = decoy.get("/ops/", headers={**h2, "Cookie": f"sid={one_sid}"}).cookies.get("sid")
        assert one_sid and two_sid and one_sid != two_sid
        dashboard.put(f"/api/protected-sites/{two['id']}/rule", headers=auth, json={"alerts_enabled": False})

        for headers, sid in ((h1, one_sid), (h2, two_sid)):
            answer = riddle.riddle_for(sid, secret).answer
            decoy.get("/ops/beacon", headers={**headers, "Cookie": f"sid={sid}"}, params={"k": answer})

        sites = {site["id"]: site for site in dashboard.get("/api/protected-sites", headers=auth).json()}
        assert sites[one["id"]]["alerts"] == 1
        assert sites[two["id"]]["alerts"] == 0
        assert sites[two["id"]]["last_activity"]
        with store.connect(str(db)) as conn:
            s1, s2 = store.get_session(conn, one_sid), store.get_session(conn, two_sid)
            assert s1["site_id"] == one["id"] and s2["site_id"] == two["id"]
            assert s1["incident_id"] != s2["incident_id"]
            assert not any(row["ip"] == s1["ip"] for row in store.effective_policy(conn)["t3"])

    events = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line.startswith("{")]
    assert {event["protected_site"] for event in events} == {one["url"]}

print("Protected-site registration, gateway verification, isolation and alert rule passed")
