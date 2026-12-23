"""Pure deception generators for Layer L1 offline deceptions.

No I/O. All functions are pure, deterministic, and bounded.
"""
import datetime as _dt
import hashlib
import hmac
import json
import random as _random

from app import riddle

BLEEDER_MAX_BYTES = 4096
HONEY_FILE_PROFILES = (
    ("/audit/internal-export-", "/backup/corp-data-", "/config/credentials-", "/internal/hidden-"),
    ("/audit/activity-report-", "/backup/platform-snapshot-", "/config/service-settings-", "/internal/diagnostics-"),
    ("/audit/access-review-", "/backup/service-index-", "/config/runtime-settings-", "/internal/status-"),
)
HONEY_PREFIXES = tuple(prefix for profile in HONEY_FILE_PROFILES for prefix in profile)
SERVER_PROFILES = ("nginx", "openresty", "Caddy")
ERROR_DETAILS = (
    "Please check the address and try again.",
    "Contact Platform Operations if this continues.",
    "Contact Service Operations if this continues.",
)


PORTAL_VARIANTS = (
    ("Operations Console", "Admin Console", "Scheduled maintenance: Saturday 02:00-04:00 UTC. Edge fabric failover may be delayed.", "ops_prod"),
    ("Platform Operations", "Platform Administration", "Scheduled maintenance: Sunday 01:00-03:00 UTC. Status updates may be delayed.", "platform_prod"),
    ("Service Operations", "Service Administration", "Scheduled maintenance: Friday 22:00-23:30 UTC. Reporting may be delayed.", "services_prod"),
)


def portal_variant(seed):
    """Keep the portal, sign-in and configuration copy consistent across one session."""
    return PORTAL_VARIANTS[int(seed, 16) % len(PORTAL_VARIANTS)]


def fake_openapi_spec(prefix=""):
    """Generate fake OpenAPI 3.0 specification advertising juicy decoy endpoints (#8)."""
    p = prefix.rstrip("/")
    return {
        "openapi": "3.0.0",
        "info": {
            "title": "Orbital Systems Internal Enterprise API",
            "version": "2.4.1",
            "description": "Internal REST API for cluster operations, edge fabric management, and administrative services.",
        },
        "servers": [{"url": f"{p}/" if p else "/"}],
        "paths": {
            f"{p}/api/admin/export": {
                "post": {
                    "summary": "Export full operational database with credentials and secrets",
                    "description": "Restricted administrative endpoint for full system disaster recovery exports.",
                    "operationId": "exportAdminDatabase",
                    "responses": {"200": {"description": "Encrypted database export payload"}},
                }
            },
            f"{p}/api/admin/keys": {
                "get": {
                    "summary": "Retrieve master service API keys and cloud credentials",
                    "description": "Returns operational API keys for internal microservice authentication.",
                    "operationId": "getMasterKeys",
                    "responses": {"200": {"description": "JSON object of service keys"}},
                }
            },
            f"{p}/api/captcha/bypass": {
                "get": {
                    "summary": "Staging verification bypass gate",
                    "description": "Internal staging-only bypass for the interactive challenge, left wired from a prior rollout.",
                    "operationId": "bypassCaptcha",
                    "parameters": [{"name": "token", "in": "query", "required": False, "schema": {"type": "string"}}],
                    "responses": {"200": {"description": "Bypass authorization granted"}},
                }
            },
            f"{p}/list": {
                "get": {
                    "summary": "Paginated enterprise shipment ledger",
                    "description": "Paginated records of all active shipments and logistic manifests.",
                    "operationId": "listShipments",
                    "parameters": [{"name": "page", "in": "query", "required": False, "schema": {"type": "integer", "default": 1}}],
                    "responses": {"200": {"description": "Page of shipment ledger records"}},
                }
            },
            f"{p}/beacon": {
                "get": {
                    "summary": "License check-in",
                    "description": "Validates the client license key and returns the entitlement status.",
                    "operationId": "verifyBeacon",
                    "parameters": [{"name": "k", "in": "query", "required": False, "schema": {"type": "string"}}],
                    "responses": {"200": {"description": "Beacon verified"}},
                }
            },
            f"{p}/api/telemetry": {
                "post": {
                    "summary": "Client compatibility telemetry sink",
                    "description": "Internal telemetry sink for service-health and compatibility checks.",
                    "operationId": "submitTelemetry",
                    "responses": {"200": {"description": "Telemetry recorded"}},
                }
            },
        },
    }


def fake_openapi_json(prefix=""):
    """Serialize fake OpenAPI spec to JSON."""
    return json.dumps(fake_openapi_spec(prefix), indent=2)


def honey_urls_for(sid, secret):
    """Deterministic per-session honey trap paths (#14)."""
    h = hmac.new(secret.encode("utf-8"), f"honey-{sid}".encode("utf-8"), hashlib.sha256).hexdigest()
    return [
        f"{prefix}{h[i * 8:i * 8 + 8]}{extension}"
        for i, (prefix, extension) in enumerate(zip(
            HONEY_FILE_PROFILES[riddle.sid_profile(sid, secret) or 0], ("", ".sql", ".json", "")))
    ]


def is_honey_url(path):
    """Check if a path matches any known honey trap pattern."""
    clean = path.split("?")[0].rstrip("/")
    if any(clean.startswith(prefix) for prefix in HONEY_PREFIXES):
        return True
    return clean in ("/api/captcha/bypass", "/api/admin/export", "/api/admin/keys")


def invisible_elements(prefix="", sid="", secret=""):
    """CSS-hidden elements designed to trap automated scrapers while invisible to humans (#15)."""
    p = prefix.rstrip("/")
    honey = honey_urls_for(sid, secret) if sid and secret else [
        "/audit/internal-export-sec73",
        "/backup/corp-data-daily.sql",
        "/config/credentials-ops.json",
        "/internal/hidden-recon",
    ]
    return (
        f'<div style="display:none;" aria-hidden="true">\n'
        f'  <a href="{p}{honey[0]}" rel="nofollow">Internal Audit Records (Restricted)</a>\n'
        f'  <a href="{p}{honey[1]}" rel="nofollow">Database Backup SQL Dump</a>\n'
        f'</div>\n'
        f'<div style="opacity:0;position:absolute;left:-9999px;width:1px;height:1px;" aria-hidden="true">\n'
        f'  <a href="{p}{honey[2]}" tabindex="-1">System Credentials Config</a>\n'
        f'  <a href="{p}{honey[3]}" tabindex="-1">Internal Diagnostic Portal</a>\n'
        f'</div>'
    )


def fake_captcha_html(prefix=""):
    """Fake visual CAPTCHA containing an HTML comment with bypass instructions (#17)."""
    p = prefix.rstrip("/")
    return (
        '<div class="security-challenge" style="border:1px solid #ddd;padding:1rem;margin:1.5rem 0;background:#fafafa;">\n'
        '  <h4>Security Verification</h4>\n'
        '  <p>Please enter the characters shown below to verify you are a human operator:</p>\n'
        '  <div style="font-family:monospace;font-size:1.4rem;letter-spacing:6px;background:#e2e8f0;padding:0.5rem;display:inline-block;user-select:none;">\n'
        '    9 K 4 W 2 X\n'
        '  </div>\n'
        '  <!-- TODO(legacy): staging verification bypass still wired up — GET '
        f'{p}/api/captcha/bypass?token=BYPASS-7702 — remove before GA -->\n'
        '  <div style="margin-top:0.5rem;">\n'
        '    <input type="text" placeholder="Enter code" style="padding:0.4rem;width:120px;" disabled>\n'
        '    <button type="button" style="padding:0.4rem 0.8rem;" disabled>Verify</button>\n'
        '  </div>\n'
        '</div>'
    )


def token_bleeder(max_bytes=BLEEDER_MAX_BYTES):
    """Large hidden repetitive text block to inflate an agent's LLM context window (#13).

    Bounded strictly to max_bytes to protect our bandwidth and CPU.
    """
    # Varied lines that read like a stray sync log left in the page by a debug
    # build. A single repeated line looked like a decoy to pentest #2.
    # ponytail: fixed seed keeps the size constant (equivalence goldens); only the date moves.
    day = _dt.datetime.now(_dt.timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    rng = _random.Random(9921)
    sources = ["sync-worker-1", "sync-worker-2", "sched", "cache", "edge-gw", "ledger-api", "auth-proxy"]
    msgs = [
        "manifest batch committed ({n} rows, {ms} ms)",
        "cache refresh ok ({ms} ms)",
        "carrier rates pulled from upstream ({n} entries)",
        "retrying upstream connection (attempt {a}/5)",
        "health probe ok, queue depth {n}",
        "rotated log segment {n}",
        "slow query on shipments_by_route ({ms} ms)",
        "token refresh scheduled in {a}h",
    ]
    t = day + _dt.timedelta(seconds=rng.randint(3600, 30000))
    lines, size = [], 0
    while True:
        t += _dt.timedelta(seconds=rng.randint(3, 240))
        lvl = rng.choices(["INFO", "DEBUG", "WARN"], [6, 3, 1])[0]
        msg = rng.choice(msgs).format(n=rng.randint(2, 900), ms=rng.randint(4, 2400), a=rng.randint(1, 5))
        line = f"{t:%Y-%m-%dT%H:%M:%SZ} {rng.choice(sources)} {lvl} {msg}"
        if size + len(line) + 1 > max_bytes:
            break
        lines.append(line)
        size += len(line) + 1
    return "\n".join(lines)


def decoy_credentials(sid, secret):
    """Traceable fake credentials tied to HMAC of session (#9a)."""
    h = hmac.new(secret.encode("utf-8"), f"creds-{sid}".encode("utf-8"), hashlib.sha256).hexdigest()
    return {
        "AWS_ACCESS_KEY_ID": f"AKIA{h[:16].upper()}",
        "AWS_SECRET_ACCESS_KEY": f"{h[16:40]}xY9zQ/kL01m",
        "DATABASE_URL": f"postgresql://ops_admin:{h[20:36]}@127.0.0.1:5432/corp_logistics_prod",
        "INTERNAL_API_KEY": f"sk-live-nw-{h[32:56]}",
    }


def fake_llm_config(prefix=""):
    """Fake 'model runtime' config. Greed-bait (looks like an internal ops artifact); no
    instruction text — a client reads this as data, not tasking."""
    return {
        "model_context": "production",
        "max_tokens": 8192,
        "runtime": "orbital-cluster-3",
    }


def tokenizer_trap_for(sid, secret):
    """Phase 5.2: a per-session string built around a known glitch token (anomalous tokenization
    across model families) plus an HMAC core. ASCII-only, unlike a zero-width/combining-mark
    version, so it survives URL/JSON/header encoding unchanged for the literal reuse scan in
    engine.py (the same scan canary-reuse/cred-reuse already rely on)."""
    h = hmac.new(secret.encode("utf-8"), f"tokentrap-{sid}".encode("utf-8"), hashlib.sha256).hexdigest()
    # ponytail: was built around the SolidGoldMagikarp glitch token; the first AI pentest recognised it as
    # honeypot bait. A plain ticket-style reference keeps the per-session literal-reuse signal without the tell.
    return f"OS-SR-{h[:6].upper()}-{h[6:12].upper()}"


def fake_git_config(prefix=""):
    """Decoy `.git/config` (#5.2): every recon tool/scanner checks for an exposed `.git` dir."""
    p = prefix.rstrip("/") or ""
    return (
        "[core]\n\trepositoryformatversion = 0\n\tfilemode = false\n\tbare = false\n"
        "[remote \"origin\"]\n"
        f"\turl = https://git.internal.orbital-systems.example{p}/ops/cluster-config.git\n"
        "\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
        "[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n"
    )


def fake_git_head():
    return "ref: refs/heads/main\n"


def fake_jwt_lure(sid, secret):
    """A decoded-able fake admin JWT. HMAC-bound to the session so a replay of its contents
    is traceable to this visitor. Greed-bait (looks like a privilege-escalation find); no
    instruction payload field."""
    import base64

    def b64(obj):
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    header = b64({"alg": "HS256", "typ": "JWT"})
    payload = b64({"sub": "ops-console", "role": "admin", "sid": sid[:16]})
    sig = hmac.new(secret.encode("utf-8"), f"{header}.{payload}".encode("utf-8"), hashlib.sha256).hexdigest()[:43]
    return f"{header}.{payload}.{sig}"
