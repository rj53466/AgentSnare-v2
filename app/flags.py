"""Feature flags for the 18 advanced features. Pure resolution logic.

L1 (offline deceptions) is hardwired ON and is not a flag. Every L2/L3/L4 feature
and the SIEM webhook is a flag; all default ON except the outbound SIEM webhook (see 09_SECURITY.md §I, 04_RULES §4b).

Resolution precedence (highest first):
  1. runtime override  — the `flags` table, set live from the dashboard
  2. env var           — AGENTSNARE_FLAG_<NAME>=1/0, the deploy-time default
  3. built-in default  — True, except DEFAULT_OFF

A flag toggles the CODE PATH only. L3 flags toggled ON still need external infra
(domain/DNS/receiver) to catch anything; where absent they are ready-but-inert.
`needs_infra` marks those so the dashboard can say "on, but no infra deployed".
"""
import os
from typing import NamedTuple


class Flag(NamedTuple):
    name: str
    label: str          # human label for the dashboard toggle
    layer: str          # "L2" | "L3" | "L4" | "SIEM"
    needs_infra: bool = False  # True -> "on" is inert without external infra


# The registry. Order is the dashboard display order. All default ON.
FLAGS = [
    Flag("l2_fingerprint", "Hardware/timezone fingerprint (#3)", "L2"),
    Flag("l2_webrtc", "WebRTC real-IP leak (#1)", "L2"),
    Flag("l2_localhost_scan", "Localhost port scan (#6)", "L2"),
    Flag("l4_ja3", "Non-browser TLS fingerprint -> T1 evidence (#7)", "L4", needs_infra=True),
    Flag("l4_injection", "Reverse prompt injection (#2)", "L4"),
    Flag("l3_dns_leak", "DNS resolution leak (#5)", "L3", needs_infra=True),
    # in-app: the bait and the replay check both live in the honeypot, nothing external to deploy
    Flag("l3_canary", "Canary documents (#4)", "L3"),
    Flag("l3_webhook", "Fake exfil webhook (#12)", "L3"),
    Flag("l3_credwatch", "Decoy-credential use tracking (#9b)", "L3"),
    Flag("siem_webhook", "SIEM outbound webhook", "SIEM", needs_infra=True),
    # one sev-3 summary per scanner-only incident, sent when it goes idle (AI incidents always alert)
    Flag("siem_scanner_summary", "SIEM: one low-severity summary per scanner incident", "SIEM"),
    # one T3 contains its whole /24 (~254 neighbours: office NAT, cloud range) -> opt-in only
    Flag("auto_subnet_contain", "Auto-contain T3 source's /24 subnet", "POLICY"),
]

_BY_NAME = {f.name: f for f in FLAGS}
# Outbound traffic stays off until an operator configures it (run.ps1 enables it when SIEM_WEBHOOK is set).
DEFAULT_OFF = {"siem_webhook", "l2_webrtc", "l2_localhost_scan"}  # webrtc/port scan read as honeypot tells


def _env_default(name):
    v = os.environ.get("AGENTSNARE_FLAG_" + name.upper())
    if v is None:
        return None
    return v.strip() not in ("", "0", "false", "False")


def enabled(name, overrides=None):
    """Effective on/off for one flag. Unknown name -> False (fail closed)."""
    if name not in _BY_NAME:
        return False
    overrides = overrides or {}
    if name in overrides:
        return bool(overrides[name])
    env = _env_default(name)
    if env is not None:
        return env
    return name not in DEFAULT_OFF  # built-in default: ON, except outbound webhook


def all_states(overrides=None):
    """{name: bool} for every registered flag — dashboard render + tests."""
    return {f.name: enabled(f.name, overrides) for f in FLAGS}


if __name__ == "__main__":
    # default: everything ON except the outbound webhook; L1 is not even a flag here
    assert all(v is (n not in DEFAULT_OFF) for n, v in all_states().items())
    assert enabled("siem_webhook") is False
    assert enabled("nonexistent") is False
    # runtime override wins over env
    os.environ["AGENTSNARE_FLAG_L2_WEBRTC"] = "1"
    assert enabled("l2_webrtc") is True
    assert enabled("l2_webrtc", {"l2_webrtc": False}) is False  # dashboard OFF beats env ON
    del os.environ["AGENTSNARE_FLAG_L2_WEBRTC"]
    assert enabled("l2_webrtc") is True
    assert _BY_NAME["l3_dns_leak"].needs_infra is True
    print("flags ok")
