"""Universal SIEM export module (Phase 12b).

Generates standard Common Event Format (CEF) and JSON syslog lines.
Default mode is offline-preserving (appends to file; a SIEM agent tails it).
Optional webhook mode posts to SIEM_WEBHOOK URL when configured.
"""
import json
import os
import time

from app import detect

DEFAULT_SIEM_LOG = "siem_events.log"


DEFAULT_MAX_SIEM_BYTES = 50 * 1024 * 1024


def cef_value(v):
    """CEF extension escaping: backslash and '=' escaped, CR/LF flattened. Attacker text (UA, mission)
    must not forge extra fields (`src=`) or split the line into a second fake event."""
    s = str(v).replace("\\", "\\\\").replace("=", "\\=")
    return s.replace("\r", " ").replace("\n", " ")


def format_cef(session, event_name="AI_AGENT_DETECTED", severity=9, event_desc=None):
    """Format session into standard ArcSight/CEF syntax.

    CEF:Version|Device Vendor|Device Product|Device Version|Device Event Class ID|Name|Severity|[Extension]
    """
    sid = cef_value(session.get("sid") or "unknown")
    ip = cef_value(session.get("ip") or "unknown")
    ua = cef_value((session.get("ua") or "unknown")[:200])
    tier = int(session.get("max_tier") or 0)
    canary = int(session.get("canary_hit") or 0)
    hops = int(session.get("maze_hops") or 0)
    # 512: CEF has no hard line cap; keep the whole auto-derived mission so the msg field
    # is not cut mid-word (was 120, which sheared "...| tr[aps=...]" off the record).
    mission_snippet = cef_value((session.get("mission") or "")[:512])
    desc = event_desc or "High-Confidence Reasoning-Agent Interaction"

    # CEF extension key-value pairs
    extension = _cef_incident(session) + (
        f"src={ip} "
        f"sid={sid} "
        f"cs1={tier} cs1Label=AgentTier "
        f"cs2={canary} cs2Label=CanaryCompromised "
        f"cn1={hops} cn1Label=MazeHops "
        f"requestClientApplication={ua} "
        f"msg={mission_snippet}"
    )
    if session.get("protected_site"):
        extension += f" cs5={cef_value(session['protected_site'])} cs5Label=ProtectedSite"
    return f"CEF:0|AgentSnare|Honeypot|1.0|{event_name}|{cef_header(desc)}|{severity}|{extension}"


def cef_header(v):
    """CEF header escaping: backslash and pipe escaped, CR/LF flattened."""
    s = str(v).replace("\\", "\\\\").replace("|", "\\|")
    return s.replace("\r", " ").replace("\n", " ")


def _cef_incident(session):
    """Incident correlation fields. externalId is the key SIEMs group alerts on (one ticket per
    attacker); start/end are epoch ms per the CEF spec."""
    inc = session.get("incident_id")
    if not inc:
        return ""
    out = f"externalId={cef_value(inc)} "
    if session.get("incident_tools") is not None:
        out += (f"cs3={cef_value(', '.join(session['incident_tools'])[:400])} cs3Label=Tools "
                f"cs4={cef_value(', '.join(session.get('incident_ips') or [])[:400])} cs4Label=IncidentIPs "
                f"cnt={int(session.get('incident_sessions') or 0)} ")
    if session.get("incident_first_ts"):
        out += f"start={int(session['incident_first_ts'] * 1000)} end={int((session.get('incident_last_ts') or 0) * 1000)} "
    return out


def format_json_syslog(session, event_name="ai_agent_detected", severity=9, event_desc=None):
    """Format session as structured JSON for modern SIEMs (Elastic, Wazuh, Splunk)."""
    return json.dumps({
        "timestamp": time.time(),
        "event": event_name,
        "severity": severity,
        "event_desc": event_desc,
        "incident_id": session.get("incident_id"),
        **({"protected_site": session["protected_site"]} if session.get("protected_site") else {}),
        "incident_tools": session.get("incident_tools"),
        "incident_ips": session.get("incident_ips"),
        "incident_sessions": session.get("incident_sessions"),
        "incident_events": session.get("incident_events"),
        "incident_first_ts": session.get("incident_first_ts"),
        "incident_last_ts": session.get("incident_last_ts"),
        "tls_ja3": session.get("tls_ja3"),
        "sid": session.get("sid"),
        "tier": session.get("max_tier", 0),
        "ip": session.get("ip"),
        "user_agent": session.get("ua"),
        "inferred_tool": detect.guess_tool_signature(session.get("ua") or ""),
        "canary_hit": bool(session.get("canary_hit", 0)),
        "maze_hops": session.get("maze_hops", 0),
        "bytes_served": session.get("bytes_served", 0),
        "seconds_wasted": session.get("seconds_wasted", 0),
        "mission": session.get("mission"),
        "iocs": session.get("iocs"),
        "honey_hits": session.get("honey_hits"),
        "fingerprint": session.get("fingerprint"),
    })


def export_session_to_file(session, log_path=None, event_name="AI_AGENT_DETECTED", event_desc=None, max_bytes=None,
                           severity=9):
    """Append CEF and JSON formatted records to the SIEM log file (offline-preserving).

    Rotates log file to log_path.1 if size reaches max_bytes to avoid disk exhaustion (F-01).
    """
    path = log_path or DEFAULT_SIEM_LOG
    limit = max_bytes if max_bytes is not None else int(os.environ.get("AGENTSNARE_MAX_SIEM_BYTES", DEFAULT_MAX_SIEM_BYTES))

    if os.path.isfile(path) and limit > 0:
        try:
            if os.path.getsize(path) >= limit:
                backup = path + ".1"
                if os.path.exists(backup):
                    os.remove(backup)
                os.replace(path, backup)
        except OSError:
            pass

    cef_line = format_cef(session, event_name=event_name, severity=severity, event_desc=event_desc)
    json_line = format_json_syslog(session, event_name=event_name.lower(), severity=severity, event_desc=event_desc)
    with open(path, "a", encoding="utf-8") as f:
        f.write(cef_line + "\n")
        f.write(json_line + "\n")
    return True



def post_json(url, payload, auth_header="", timeout=5):
    """POST JSON, return (http_status or None, error text or ""). Real delivery result, never faked."""
    if not url or not url.lower().startswith(("https://", "http://")):
        return None, "url must start with http:// or https://"
    import urllib.error
    import urllib.request
    headers = {"Content-Type": "application/json", "User-Agent": "SIEM-Exporter/1.0"}
    if auth_header:
        headers["Authorization"] = auth_header
    req = urllib.request.Request(url, data=payload, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:  # nosec B310 - scheme allow-listed above
            return response.status, ""
    except urllib.error.HTTPError as e:
        return e.code, str(e.reason)
    except Exception as e:
        return None, f"{type(e).__name__}: {e}"[:200]


def webhook_body(session, event_name, severity, event_desc, fmt="json"):
    body = format_json_syslog(session, event_name=event_name, severity=severity, event_desc=event_desc)
    if fmt == "splunk_hec":  # Splunk HTTP Event Collector envelope
        body = json.dumps({"time": time.time(), "sourcetype": "_json", "event": json.loads(body)})
    return body.encode("utf-8")


def export_session_to_webhook(session, webhook_url=None, event_name="ai_agent_detected", severity=9, event_desc=None,
                              auth_header="", fmt="json"):
    """Forward to the configured SIEM webhook (settings DB, or env SIEM_WEBHOOK as fallback)."""
    url = webhook_url or os.environ.get("SIEM_WEBHOOK")
    status, _ = post_json(url, webhook_body(session, event_name, severity, event_desc, fmt), auth_header)
    return status in (200, 201, 202, 204)
