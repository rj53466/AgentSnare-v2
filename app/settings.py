"""Server-side settings (1.4, R-SIEM-4). SIEM webhook config lives in the DB; the auth header is
encrypted at rest (Fernet, key derived from AGENTSNARE_SECRET). Env SIEM_WEBHOOK stays a fallback.
ponytail: AGENTSNARE_SECRET must be set persistently or stored auth becomes unreadable (shown as
decrypt_ok=false; re-enter it). Key rotation is not supported."""
import base64
import hashlib
import json
import os

from cryptography.fernet import Fernet, InvalidToken

FORMATS = ("json", "splunk_hec")  # Phase 3 adds the rest


def _fernet(secret):
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(("settings|" + secret).encode()).digest()))


def _load(conn):
    row = conn.execute("SELECT value FROM settings WHERE key = 'siem'").fetchone()
    return json.loads(row[0]) if row else {}


def get_siem(conn, secret):
    """Effective config: {url, auth_header, format, enabled, source, decrypt_ok}. DB wins over env."""
    d = _load(conn)
    if d.get("url"):
        auth, ok = "", True
        if d.get("auth"):
            try:
                auth = _fernet(secret).decrypt(d["auth"].encode()).decode()
            except InvalidToken:
                ok = False
        return {"url": d["url"], "auth_header": auth, "format": d.get("format", "json"),
                "enabled": bool(d.get("enabled")), "source": "db", "decrypt_ok": ok}
    env = os.environ.get("SIEM_WEBHOOK", "")
    return {"url": env, "auth_header": "", "format": "json", "enabled": False,
            "source": "env" if env else "none", "decrypt_ok": True}


def put_siem(conn, secret, url, fmt, enabled, auth_header=None):
    """auth_header: None keeps the stored value, "" clears it, anything else replaces it."""
    url = (url or "").strip()
    if url and not url.lower().startswith(("https://", "http://")):
        raise ValueError("url must start with http:// or https://")
    if fmt not in FORMATS:
        raise ValueError(f"format must be one of {FORMATS}")
    if auth_header is not None and ("\r" in auth_header or "\n" in auth_header or len(auth_header) > 2000):
        raise ValueError("invalid auth header")
    d = _load(conn)
    if auth_header is not None:
        d["auth"] = _fernet(secret).encrypt(auth_header.encode()).decode() if auth_header else ""
    d.update(url=url, format=fmt, enabled=bool(enabled and url))
    conn.execute("INSERT INTO settings(key, value) VALUES('siem', ?) "
                 "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (json.dumps(d),))


if __name__ == "__main__":
    import sqlite3
    c = sqlite3.connect(":memory:")
    c.execute("CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    assert get_siem(c, "k")["source"] in ("none", "env")
    put_siem(c, "k", "https://siem.test/hec", "splunk_hec", True, "Splunk abc123")
    g = get_siem(c, "k")
    assert g["auth_header"] == "Splunk abc123" and g["enabled"] and g["source"] == "db"
    assert "abc123" not in c.execute("SELECT value FROM settings").fetchone()[0], "auth stored in clear"
    put_siem(c, "k", "https://siem.test/hec", "json", True)  # auth kept
    assert get_siem(c, "k")["auth_header"] == "Splunk abc123"
    assert get_siem(c, "other-secret")["decrypt_ok"] is False
    put_siem(c, "k", "https://siem.test/hec", "json", True, "")  # cleared
    assert get_siem(c, "k")["auth_header"] == ""
    for bad in (("ftp://x", "json"), ("https://x", "xml")):
        try:
            put_siem(c, "k", *bad, True)
            raise SystemExit("accepted bad input")
        except ValueError:
            pass
    print("settings ok")
