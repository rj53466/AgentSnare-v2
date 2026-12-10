"""Orbital telemetry and routed requests share a session without scoring old history."""

import hashlib
import hmac
import os
from pathlib import Path
import tempfile
import time

from fastapi.testclient import TestClient


with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
    db_path = str(Path(tmp) / "t.db")
    token = "test-ingest-token"
    secret = "s" * 32
    os.environ.update(
        AGENTSNARE_DB=db_path, AGENTSNARE_PREFIX="/ops", AGENTSNARE_SECRET=secret,
        AGENTSNARE_INGEST_TOKEN=token, AGENTSNARE_CLIENT_IP_HEADER="x-forwarded-for",
        AGENTSNARE_TRUSTED_JA3="1", AGENTSNARE_TARPIT_S="0", AGENTSNARE_JITTER_S="0",
    )
    from app import incidents, main, riddle, store

    ip = "198.18.8.1"
    ja3 = "a" * 32
    sid = riddle.sid_for_ip(f"{ip}|{ja3}", secret)
    proof = hmac.new(token.encode(), b"orbital-session-v1", hashlib.sha256).hexdigest()
    identity = {"X-Forwarded-For": ip, "X-JA3": ja3, "X-JA3-Grease": "1"}
    ingest_headers = {**identity, "X-Ingest-Token": token}
    routed_headers = {**identity, "X-Orbital-Session": proof, "Accept-Language": "en-US", "User-Agent": "First UA"}
    payload = {
        "kind": "flagged",
        "history": [{"at": int((time.time() - 5) * 1000), "method": "GET", "path": "/status?sample=discard"}],
    }
    with TestClient(main.app) as client:
        response = client.post("/ops/ingest", headers={**ingest_headers, "User-Agent": "First UA"}, json=payload)
        assert response.status_code == 200
        client.cookies.clear()
        response = client.post("/ops/ingest", headers={**ingest_headers, "User-Agent": "Rotated UA"},
                               json={"kind": "contained"})
        assert response.status_code == 200
        client.cookies.clear()
        response = client.get("/ops/api/v9/made-up", headers=routed_headers)
        assert response.status_code == 404 and response.cookies.get("sid") == sid
        client.cookies.clear()
        other = client.post("/ops/ingest", headers={**ingest_headers, "X-JA3": "b" * 32},
                            json={"kind": "login-ok"})
        assert other.cookies.get("sid") != sid

    connection = store.connect(db_path)
    events = store.list_events(connection, sid)
    assert [(event["path"], event["tier"]) for event in events if event["note"] == "orbital:preflag"] == [("/status", 0)]
    assert {event["ua"] for event in events if event["path"] == "/ops/ingest"} == {"First UA", "Rotated UA"}
    session = store.get_session(connection, sid)
    assert session["tls_ja3"] == ja3 and session["max_tier"] < 3
    summary = incidents.summary(connection, session["incident_id"])
    assert next(item for item in summary["sessions"] if item["sid"] == sid)["n_uas"] == 2
    connection.close()

print("Orbital ingest session and pre-flag timeline checks passed")
