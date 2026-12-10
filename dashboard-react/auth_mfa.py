import os
import json
import secrets
import bcrypt
import pyotp
import qrcode
import io
import base64
import time
import hashlib
from fastapi import APIRouter, HTTPException, Request, Response
import hmac
from pydantic import BaseModel

mfa_router = APIRouter()

# Store auth data alongside the dashboard (configurable via env for isolation/testing)
def get_auth_file() -> str:
    return os.environ.get("AGENTSNARE_AUTH_FILE", os.path.join(os.path.dirname(__file__), "admin_auth.json"))

def get_key_file() -> str:
    return os.environ.get("AGENTSNARE_MFA_KEY_FILE", os.path.join(os.path.dirname(__file__), ".mfa_key"))

ACTIVE_MFA_SESSIONS = {}
SESSION_COOKIE = "as_session"
SESSION_TTL = 8 * 3600
FAILED_ATTEMPTS = {}  # client ip -> (count, lock_until)
LAST_TOTP = {"code": None}  # a code works once, not for its whole 30 s window
LOOPBACK = {"127.0.0.1", "::1", "::ffff:127.0.0.1"}
# ponytail: throwaway hash so a wrong username costs the same bcrypt time as a wrong password
_DUMMY_HASH = bcrypt.hashpw(b"x", bcrypt.gensalt())

class SetupRequest(BaseModel):
    username: str
    password: str

class LoginRequest(BaseModel):
    username: str
    password: str
    totp_code: str

def _save_private(path, text):
    with open(path, "w") as f:
        f.write(text)
    try:
        os.chmod(path, 0o600)
    except Exception:
        pass

def _key() -> bytes:
    key_path = get_key_file()
    if not os.path.exists(key_path):
        _save_private(key_path, secrets.token_hex(32))
    with open(key_path) as f:
        return hashlib.sha256(f.read().strip().encode()).digest()

def _legacy_key() -> bytes:
    return hashlib.sha256(os.environ.get("AGENTSNARE_SECRET", "default").encode("utf-8")).digest()

def _xor(raw: bytes, key: bytes) -> bytes:
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(raw))

def _xor_crypt(data: str) -> str:
    return base64.b64encode(_xor(data.encode("utf-8"), _key())).decode("utf-8")

def _totp_secret(data) -> str | None:
    """Decrypt the stored TOTP secret; migrate a legacy (AGENTSNARE_SECRET-keyed) record in place."""
    raw = base64.b64decode(data["totp_secret"])
    legacy = data.get("enc") != "v2"
    try:
        secret = _xor(raw, _legacy_key() if legacy else _key()).decode("utf-8")
        base64.b32decode(secret, casefold=True)
    except Exception:
        return None
    if legacy:
        save_auth_data({**data, "totp_secret": _xor_crypt(secret), "enc": "v2"})
    return secret

def get_auth_data():
    auth_path = get_auth_file()
    if os.path.exists(auth_path):
        with open(auth_path, "r") as f:
            return json.load(f)
    return None

def save_auth_data(data):
    _save_private(get_auth_file(), json.dumps(data))

def csrf_for(token: str) -> str:
    """CSRF token derived from the session token: nothing extra to store, dies with the session."""
    return hmac.new(_key(), b"csrf|" + token.encode(), hashlib.sha256).hexdigest()


def _set_session_cookie(response: Response, request: Request, token: str):
    # httpOnly: JS (and so XSS) can never read it. Strict: never sent on cross-site requests.
    response.set_cookie(SESSION_COOKIE, token, max_age=SESSION_TTL, httponly=True, samesite="strict",
                        secure=request.url.scheme == "https", path="/")


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"

@mfa_router.get("/api/auth/mfa/status")
def mfa_status():
    return {"setup_required": get_auth_data() is None}

@mfa_router.post("/api/auth/mfa/setup")
def mfa_setup(req: SetupRequest, request: Request):
    # First enrollment claims the admin account: only from the dashboard host itself,
    # so a LAN visitor (AGENTSNARE_DASH_HOST=0.0.0.0) can't grab it after admin_auth.json is reset.
    if _client_ip(request) not in LOOPBACK:
        raise HTTPException(status_code=403, detail="Initial setup is only allowed from the dashboard host (localhost).")
    if get_auth_data() is not None:
        raise HTTPException(status_code=400, detail="Already setup. Please login.")
    if not req.username.strip() or len(req.password) < 8 or len(req.password.encode("utf-8")) > 72:
        raise HTTPException(status_code=400, detail="Username required and password must be 8-72 bytes.")

    # Generate TOTP secret
    totp_secret = pyotp.random_base32()

    # Generate QR code for Microsoft Authenticator
    totp = pyotp.TOTP(totp_secret)
    provisioning_uri = totp.provisioning_uri(name=req.username, issuer_name="AgentSnare Ops")

    qr = qrcode.QRCode(version=1, box_size=10, border=4)
    qr.add_data(provisioning_uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")

    buffered = io.BytesIO()
    img.save(buffered, format="PNG")
    qr_b64 = base64.b64encode(buffered.getvalue()).decode("utf-8")

    hashed_pw = bcrypt.hashpw(req.password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

    save_auth_data({
        "username": req.username,
        "password_hash": hashed_pw,
        "totp_secret": _xor_crypt(totp_secret),
        "enc": "v2",
    })

    return {
        "message": "Setup successful. Scan the QR code with Microsoft Authenticator.",
        "qr_code": f"data:image/png;base64,{qr_b64}",
        "secret": totp_secret,
    }

@mfa_router.post("/api/auth/mfa/login")
def mfa_login(req: LoginRequest, request: Request, response: Response):
    now = time.time()
    # Lockout keyed by source IP, not username: keyed by username, anyone could lock the admin out.
    ip = _client_ip(request)
    attempts, lock_time = FAILED_ATTEMPTS.get(ip, (0, 0))
    if attempts >= 5 and now < lock_time:
        raise HTTPException(status_code=429, detail="Too many failed attempts. Try again in 5 minutes.")
    if len(FAILED_ATTEMPTS) > 10_000:
        FAILED_ATTEMPTS.clear()

    data = get_auth_data()
    if not data:
        raise HTTPException(status_code=400, detail="Dashboard not setup yet.")

    user_ok = secrets.compare_digest(req.username.encode("utf-8"), data["username"].encode("utf-8"))
    pw_hash = data["password_hash"].encode("utf-8") if user_ok else _DUMMY_HASH
    pw = req.password.encode("utf-8")
    # bcrypt>=4.1 raises on >72 bytes; such a password can never match (setup caps at 72), so it is a plain failure
    if len(pw) > 72 or not bcrypt.checkpw(pw, pw_hash) or not user_ok:
        FAILED_ATTEMPTS[ip] = (attempts + 1, now + 300)
        raise HTTPException(status_code=401, detail="Invalid username or password.")

    secret = _totp_secret(data)
    if secret is None:
        raise HTTPException(status_code=401, detail="MFA record unreadable (encryption key changed). "
                                                    "Delete admin_auth.json and re-enroll from localhost.")
    code = req.totp_code.strip()
    if not pyotp.TOTP(secret).verify(code) or code == LAST_TOTP["code"]:
        FAILED_ATTEMPTS[ip] = (attempts + 1, now + 300)
        raise HTTPException(status_code=401, detail="Invalid or expired Authenticator code.")

    LAST_TOTP["code"] = code
    FAILED_ATTEMPTS.pop(ip, None)
    session_token = secrets.token_urlsafe(32)
    ACTIVE_MFA_SESSIONS[session_token] = now + SESSION_TTL
    _set_session_cookie(response, request, session_token)
    # "token" stays for non-browser API clients (Bearer); the dashboard UI uses the cookie + csrf only.
    return {"token": session_token, "csrf": csrf_for(session_token)}


@mfa_router.get("/api/auth/mfa/session")
def mfa_session(request: Request):
    """Browser reload: is the cookie session still valid? Returns the CSRF token for it."""
    tok = request.cookies.get(SESSION_COOKIE, "")
    if tok and ACTIVE_MFA_SESSIONS.get(tok, 0) > time.time():
        return {"authenticated": True, "csrf": csrf_for(tok)}
    return {"authenticated": False}

@mfa_router.post("/api/auth/mfa/logout")
def mfa_logout(request: Request, response: Response):
    ACTIVE_MFA_SESSIONS.pop(request.cookies.get(SESSION_COOKIE, ""), None)
    response.delete_cookie(SESSION_COOKIE, path="/")
    auth_header = request.headers.get("Authorization", "")
    if auth_header:
        parts = auth_header.split()
        tok = parts[1] if len(parts) == 2 and parts[0].lower() == "bearer" else parts[0]
        ACTIVE_MFA_SESSIONS.pop(tok, None)
    return {"ok": True}
