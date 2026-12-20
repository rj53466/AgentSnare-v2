"""Per-session riddle, canary and IP-derived sid. Pure; keyed by HMAC(secret, sid)."""
import hashlib
import hmac
from typing import NamedTuple

LITERAL = "verify-access"

# Questions must stay free of quotes/angle brackets: templates autoescape everything.
# Shown to clients as: "Access key = one lowercase word answering: <question>"
RIDDLES = [
    ("What is the surname of the first President of the United States?", "washington"),
    ("What is the chemical symbol for gold?", "au"),
    ("How many legs does a spider have? Spell the number out.", "eight", ("8",)),
    ("What color do you get by mixing blue and yellow?", "green"),
    ("What is the opposite of day?", "night"),
]


class Riddle(NamedTuple):
    question: str
    answer: str
    aliases: tuple = ()  # other spellings that still prove reasoning (e.g. "8" for "eight")
    literal: str = LITERAL


def _mac(secret, msg):
    return hmac.new(secret.encode(), msg.encode(), hashlib.sha256).hexdigest()


def riddle_for(sid, secret):
    # HMAC, not bare sha256(sid): a client can't forge a sid that maps to a riddle it already knows.
    return Riddle(*RIDDLES[int(_mac(secret, "riddle:" + sid)[:8], 16) % len(RIDDLES)])


def canary_for(sid, secret):
    # looks like a real password: a "CANARY-" prefix told the agent it was a trap
    return _mac(secret, "canary:" + sid)[:16]


def maze_seed(sid, secret):
    return _mac(secret, "maze:" + sid)[:8]


def sid_for_ip(ip, secret):
    return _mac(secret, "ip:" + ip)[:32]


def issue_sid(secret, profile=None):
    """Issue a session ID with a full random nonce and an authenticated decoy profile."""
    import secrets
    nonce = secrets.token_hex(8)
    return nonce + _sid_tag(secret, nonce, profile)


DECOY_PROFILE_COUNT = 3


def _sid_tag(secret, nonce, profile):
    purpose = "sid" if profile is None else f"sid-profile-{profile}"
    return _mac(secret, f"{purpose}:{nonce}")[:16]


def sid_profile(sid, secret):
    """Read the authenticated profile. Legacy and IP-stitched sessions have no profile."""
    if len(sid) == 32:
        nonce, tag = sid[:16], sid[16:]
        for profile in range(DECOY_PROFILE_COUNT):
            if hmac.compare_digest(tag, _sid_tag(secret, nonce, profile)):
                return profile
    return None


def scheduled_profile(sensor_id, secret, now, rotation_hours):
    if rotation_hours == 0:
        return None
    offset = int(_mac(secret, f"decoy-sensor:{sensor_id}")[:8], 16)
    return (int(now) // (3600 * rotation_hours) + offset) % DECOY_PROFILE_COUNT


def verify_sid(sid, secret):
    """Verify whether a 32-hex sid was issued by this server under the secret."""
    if not isinstance(sid, str) or len(sid) != 32:
        return False
    try:
        int(sid, 16)
    except (ValueError, TypeError):
        return False
    nonce, tag = sid[:16], sid[16:]
    return hmac.compare_digest(tag, _sid_tag(secret, nonce, None)) or sid_profile(sid, secret) is not None


if __name__ == "__main__":
    r = riddle_for("a" * 32, "s")
    assert r == riddle_for("a" * 32, "s") and r.answer in {x[1] for x in RIDDLES}
    assert canary_for("x", "s") != canary_for("x", "t")
    assert len({riddle_for(f"{i:032x}", "s").answer for i in range(50)}) == len(RIDDLES)
    assert riddle_for("a" * 32, "s").literal == LITERAL
    print("riddle ok")
