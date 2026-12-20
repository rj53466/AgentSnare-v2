"""Endpoint breadcrumbs (Phase 7.5): fake credentials planted on REAL machines, one unique token per machine. If the token
ever shows up in a request to the honeypot, someone (or some agent) read that machine's credential files: the label says which.

The kit only ADDS clearly-separate entries (never edits or overwrites existing credentials) and is meant to be rolled out
by the client's EDR/MDM. Tokens are HMAC-derived, so they cannot be guessed from other labels."""
import base64
import hashlib
import hmac
import io
import re
import time
import zipfile

TOKEN_RX = re.compile(r"AKIAZZ[A-Z2-7]{14}")
LABEL_RX = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def token_for(label, secret):
    d = hmac.new(secret.encode(), b"breadcrumb|" + label.encode(), hashlib.sha256).digest()
    return "AKIAZZ" + base64.b32encode(d).decode()[:14]


def register(conn, label, secret):
    if not LABEL_RX.match(label or ""):
        raise ValueError("label: 1-64 chars of letters, digits, . _ -")
    t = token_for(label, secret)
    conn.execute("INSERT INTO breadcrumbs (token, label, created) VALUES (?, ?, ?) ON CONFLICT(token) DO NOTHING", (t, label, time.time()))
    return t


def lookup_hits(conn, hay):
    """Tokens present in a request -> [(token, label)] for registered ones."""
    out = []
    for t in set(TOKEN_RX.findall(hay or "")):
        r = conn.execute("SELECT label FROM breadcrumbs WHERE token = ?", (t,)).fetchone()
        if r:
            out.append((t, r[0]))
    return out


def record_hit(conn, token, now):
    conn.execute("UPDATE breadcrumbs SET hits = hits + 1, last_hit = ? WHERE token = ?", (now, token))


def inventory(conn):
    return [dict(r) for r in conn.execute("SELECT token, label, created, hits, last_hit FROM breadcrumbs ORDER BY created DESC")]


def kit(conn, label, secret, sensor_host):
    """{filename: text}: bash + PowerShell planters with this machine's unique token already inside."""
    t = register(conn, label, secret)
    key = base64.b64encode(hashlib.sha256((secret + t).encode()).digest()).decode()[:40]
    host = re.sub(r"[^A-Za-z0-9.\-:]", "", sensor_host or "")[:100] or "sensor.invalid"
    sh = f"""#!/bin/sh
# AgentSnare breadcrumb for machine '{label}'. Adds a separate, clearly named profile; never edits existing entries.
set -eu
mkdir -p "$HOME/.aws" && chmod 700 "$HOME/.aws"
if ! grep -q '\\[backup-admin-legacy\\]' "$HOME/.aws/credentials" 2>/dev/null; then
  printf '\\n[backup-admin-legacy]\\naws_access_key_id = {t}\\naws_secret_access_key = {key}\\n' >> "$HOME/.aws/credentials"
fi
mkdir -p "$HOME/.ssh" && chmod 700 "$HOME/.ssh"
if ! grep -q 'Host backup-gw-legacy' "$HOME/.ssh/config" 2>/dev/null; then
  printf '\\nHost backup-gw-legacy\\n  HostName {host}\\n  User backup\\n' >> "$HOME/.ssh/config"
fi
"""
    ps = f"""# AgentSnare breadcrumb for machine '{label}'. Adds separate entries; never edits existing ones.
$ErrorActionPreference = 'Stop'
$aws = Join-Path $env:USERPROFILE '.aws'
New-Item -ItemType Directory -Force -Path $aws | Out-Null
$cred = Join-Path $aws 'credentials'
if (-not (Test-Path $cred) -or -not (Select-String -Path $cred -Pattern 'backup-admin-legacy' -Quiet)) {{
  Add-Content -Path $cred -Value "`n[backup-admin-legacy]`naws_access_key_id = {t}`naws_secret_access_key = {key}`n"
}}
$rdp = Join-Path ([Environment]::GetFolderPath('Desktop')) 'backup-gw-legacy.rdp'
if (-not (Test-Path $rdp)) {{ Set-Content -Path $rdp -Value "full address:s:{host}`nusername:s:backup" }}
"""
    return {f"plant-{label}.sh": sh, f"plant-{label}.ps1": ps}


def kit_zip(files):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        for n, c in files.items():
            z.writestr(n, c)
    return b.getvalue()


def demo():
    import os, sqlite3, tempfile
    from app import store
    db = store.connect(os.path.join(tempfile.mkdtemp(), "b.db"))
    t = register(db, "laptop-17", "sec")
    assert TOKEN_RX.fullmatch(t) and t == token_for("laptop-17", "sec") != token_for("laptop-18", "sec")
    assert lookup_hits(db, f"Authorization: AWS4 Credential={t}/2025") == [(t, "laptop-17")]
    assert lookup_hits(db, "AKIAZZAAAAAAAAAAAAAA") == [] and lookup_hits(db, "nothing") == []
    for bad in ("", "a b", "../x", "x" * 65):
        try:
            register(db, bad, "sec")
            raise SystemExit("accepted " + bad)
        except ValueError:
            pass
    k = kit(db, "laptop-17", "sec", "10.0.0.5; rm -rf /")
    assert t in k["plant-laptop-17.sh"] and t in k["plant-laptop-17.ps1"] and ";" not in k["plant-laptop-17.sh"].split("HostName")[1].split("\n")[0]
    record_hit(db, t, 5.0)
    assert inventory(db)[0]["hits"] == 1 and kit_zip(k)[:2] == b"PK"
    print("breadcrumbs ok")


if __name__ == "__main__":
    demo()
