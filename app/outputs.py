"""SIEM output stage (Phase 3.1/3.3). One normalised event -> any number of outputs, each a small plugin:

  syslog (UDP/TCP/TLS, RFC 5424 + CEF) | https-json | splunk-hec | elastic (_bulk, ECS) |
  ocsf (OCSF 1.3 Detection Finding, class 2004) | sentinel (Logs Ingestion API, OCSF rows) | webhook (json/teams/slack)

Delivery: bounded retry with exponential backoff + jitter on transient failures, a dead-letter file, and per-output
metrics rows (sent / failed / retried / dead-lettered / last error / last success) the dashboard reads.
Secrets (token, api_key, auth_header, client_secret) are encrypted at rest (Fernet from AGENTSNARE_SECRET, same scheme as
settings.py) and never returned by the API (`mask`).
Attacker-controlled text (UA, mission, paths) is escaped per format: CEF/header escaping, JSON encoding, Slack/Teams
markup stripping, RFC 5424 field sanitising.
"""
import json
import random
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections import namedtuple
from concurrent.futures import ThreadPoolExecutor

from app import detect, rules as rules_mod, settings, siem

VERSION = "2.0"
Result = namedtuple("Result", "ok status error")
SECRET_FIELDS = ("auth_header", "token", "api_key", "client_secret")
MASK = "••••"


def retryable(status):
    return status is None or status >= 500 or status == 429


# ---------------------------------------------------------------------------------------------- event
def honeytoken_types(hits):
    out = set()
    for h in hits or []:
        h = str(h)
        if h.startswith("canary"):
            out.add("canary")
        elif h.startswith("cred-reuse"):
            out.add("credential")
        elif h == "dns-leak":
            out.add("dns")
        elif h == "webhook-hit":
            out.add("webhook")
        elif h.startswith("url:"):
            out.add("honey_url")
        elif h.startswith("trap:"):
            out.add("trap_path")
        elif h == "agent-telemetry":
            out.add("self_report")
        elif h in ("fake-spec", "captcha-bypass", "fake-api-export", "fake-api-keys"):
            out.add("bait_endpoint")
    return sorted(out)


def _json_field(v, default):
    if isinstance(v, str):
        try:
            return json.loads(v)
        except ValueError:
            return default
    return v if v is not None else default


def build_event(row, event_name, severity, desc, sensor_id="local", ts=None):
    """The one event shape every output and rule sees (06_SPEC 'Event fields')."""
    tier = int(row.get("max_tier") or 0)
    hits = _json_field(row.get("honey_hits"), [])
    iocs = _json_field(row.get("iocs"), {})
    ips = row.get("incident_ips") or ([row["ip"]] if row.get("ip") else [])
    return {
        "event_type": event_name, "severity": int(severity), "ts": ts or time.time(), "description": desc or "",
        "incident_id": row.get("incident_id"), "sid": row.get("sid"), "src_ip": row.get("ip"), "src_ips": ips,
        "tier": tier, "verdict": "ai_agent" if tier >= 3 else ("bot" if tier >= 1 else "human"),
        "attribution": row.get("attribution"),  # ponytail: filled in by Phase 5 model/harness attribution
        "tools": row.get("incident_tools") or [detect.guess_tool_signature(row.get("ua") or "")],
        "user_agent": row.get("ua") or "", "mission": (row.get("mission") or "")[:2000],
        "iocs": {"ips": ips, "ja3": [row["tls_ja3"]] if row.get("tls_ja3") else [], "ja4": [],
                 "decoy_keys": [h for h in hits if str(h).startswith("cred-reuse")],
                 "honeytokens": hits, "extracted": iocs if isinstance(iocs, dict) else {}},
        "honeytoken_types": honeytoken_types(hits), "attack_purpose": row.get("attack_purpose") or "",
        "mitre": row.get("mitre") or [], "sensor_id": sensor_id, "product_version": VERSION,
        "canary_hit": bool(row.get("canary_hit")), "maze_hops": int(row.get("maze_hops") or 0),
        "incident": {"first_ts": row.get("incident_first_ts"), "last_ts": row.get("incident_last_ts"),
                     "sessions": row.get("incident_sessions"), "events": row.get("incident_events")},
        "protected_site": row.get("protected_site"), "tags": [],
    }


# ------------------------------------------------------------------------------------------- formatters
def _row_for_cef(ev, row):
    return dict(row) if row else {"sid": ev["sid"], "ip": ev["src_ip"], "ua": ev["user_agent"], "max_tier": ev["tier"],
                                   "mission": ev["mission"], "incident_id": ev["incident_id"]}


def to_cef(ev, row=None):
    return siem.format_cef(_row_for_cef(ev, row), ev["event_type"], ev["severity"], ev["description"])


def to_json(ev, row=None):
    return json.dumps(ev, sort_keys=True, default=str)


def _sev_id(sev):
    return 5 if sev >= 9 else 4 if sev >= 7 else 3 if sev >= 5 else 2 if sev >= 3 else 1


OCSF_SEV = {1: "Informational", 2: "Low", 3: "Medium", 4: "High", 5: "Critical"}


def to_ocsf(ev, row=None):
    """OCSF 1.3 Detection Finding (class 2004): severity -> severity_id, attribution -> confidence, IOCs -> observables."""
    ms = int(ev["ts"] * 1000)
    sev_id = _sev_id(ev["severity"])
    attr = ev.get("attribution") or {}
    obs = [{"name": "src_endpoint.ip", "type": "IP Address", "type_id": 2, "value": ip} for ip in ev["iocs"]["ips"] if ip]
    obs += [{"name": "tls.ja3", "type": "Fingerprint", "type_id": 30, "value": j} for j in ev["iocs"]["ja3"]]
    inc = ev.get("incident") or {}
    out = {
        "class_uid": 2004, "class_name": "Detection Finding", "category_uid": 2, "category_name": "Findings",
        "activity_id": 1, "activity_name": "Create", "type_uid": 200401, "type_name": "Detection Finding: Create",
        "time": ms, "severity_id": sev_id, "severity": OCSF_SEV[sev_id], "status_id": 1, "status": "New",
        "message": ev["description"],
        "metadata": {"version": "1.3.0", "uid": f"{ev.get('incident_id') or ev['sid']}:{ev['event_type']}:{ms}",
                     "product": {"name": "AgentSnare", "vendor_name": "AgentSnare", "version": ev["product_version"]}},
        "finding_info": {"uid": str(ev.get("incident_id") or ev["sid"]), "title": ev["event_type"], "desc": ev["description"],
                         "types": ["AI agent interaction"], "created_time": ms,
                         "first_seen_time": int((inc.get("first_ts") or ev["ts"]) * 1000),
                         "last_seen_time": int((inc.get("last_ts") or ev["ts"]) * 1000),
                         "analytic": {"name": "AgentSnare behavioural detection", "type_id": 2, "type": "Behavioral"},
                         "attacks": [{"technique": {"uid": m.get("technique"), "name": m.get("name", "")}}
                                     for m in ev["mitre"] if isinstance(m, dict) and m.get("technique")]},
        "evidences": [{"src_endpoint": {"ip": ev["src_ip"]}, "http_request": {"user_agent": ev["user_agent"]}}],
        "observables": obs,
        "unmapped": {"tier": ev["tier"], "verdict": ev["verdict"], "tools": ev["tools"], "mission": ev["mission"],
                     "attribution": attr or None, "honeytoken_types": ev["honeytoken_types"], "sensor_id": ev["sensor_id"],
                     "sid": ev["sid"]},
    }
    if attr.get("confidence") is not None:
        out["confidence_score"] = int(round(float(attr["confidence"]) * 100))
        out["confidence_id"] = 3 if out["confidence_score"] >= 70 else 2 if out["confidence_score"] >= 40 else 1
    return json.dumps(out, sort_keys=True)


def validate_ocsf(d):
    """Structural check used by tests: required Detection Finding fields and types."""
    d = json.loads(d) if isinstance(d, (str, bytes)) else d
    req = {"class_uid": int, "category_uid": int, "activity_id": int, "type_uid": int, "time": int, "severity_id": int,
           "metadata": dict, "finding_info": dict}
    for k, t in req.items():
        if not isinstance(d.get(k), t):
            raise ValueError(f"OCSF field {k} missing or wrong type")
    if d["class_uid"] != 2004 or d["type_uid"] != d["class_uid"] * 100 + d["activity_id"]:
        raise ValueError("OCSF class/type uid mismatch")
    if not 0 <= d["severity_id"] <= 6 or not d["finding_info"].get("uid") or not d["finding_info"].get("title"):
        raise ValueError("OCSF severity/finding_info invalid")
    for o in d.get("observables", []):
        if not (isinstance(o.get("type_id"), int) and isinstance(o.get("value"), str)):
            raise ValueError("OCSF observable invalid")
    return True


def to_hec(ev, row=None, source="agentsnare", host=None):
    return json.dumps({"time": round(ev["ts"], 3), "host": host or socket.gethostname(), "source": source,
                       "sourcetype": "agentsnare:incident", "event": ev}, sort_keys=True, default=str)


def _iso(ts):
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(ts)) + f".{int(ts % 1 * 1000):03d}Z"


def to_ecs(ev, row=None):
    """Elastic Common Schema document for _bulk."""
    return json.dumps({
        "@timestamp": _iso(ev["ts"]),
        "event": {"kind": "alert", "category": ["intrusion_detection"], "action": ev["event_type"].lower(),
                  "severity": ev["severity"], "id": str(ev.get("incident_id") or ev["sid"]), "dataset": "agentsnare.incident"},
        "source": {"ip": ev["src_ip"]}, "user_agent": {"original": ev["user_agent"]},
        "message": ev["description"], "tags": ["agentsnare", ev["verdict"]] + list(ev.get("tags") or []),
        "threat": {"framework": "MITRE ATT&CK",
                   "technique": {"id": [m["technique"] for m in ev["mitre"] if isinstance(m, dict) and m.get("technique")]}},
        "agentsnare": {k: ev[k] for k in ("tier", "verdict", "tools", "mission", "attribution", "honeytoken_types",
                                          "sensor_id", "iocs", "sid")},
    }, sort_keys=True, default=str)


def _plain(s, n=300):
    """Strip chat-markup / link syntax and control characters from attacker text before it goes into Slack or Teams."""
    s = "".join(c if c.isprintable() else " " for c in str(s))
    for ch in "<>&`*_~|[]":
        s = s.replace(ch, " ")
    return s.strip()[:n]


def to_slack(ev, row=None):
    head = f"{ev['event_type']} (severity {ev['severity']})"
    facts = (f"*Source:* {_plain(ev['src_ip'], 60)}   *Tier:* T{ev['tier']}   *Verdict:* {ev['verdict']}\n"
             f"*Tools:* {_plain(', '.join(ev['tools']), 200)}\n*Summary:* {_plain(ev['description'])}")
    return json.dumps({"text": head, "blocks": [
        {"type": "header", "text": {"type": "plain_text", "text": head[:150]}},
        {"type": "section", "text": {"type": "mrkdwn", "text": facts}},
        {"type": "context", "elements": [{"type": "mrkdwn", "text":
            f"incident {_plain(ev.get('incident_id') or ev['sid'], 40)} · sensor {_plain(ev['sensor_id'], 40)}"}]}]})


def to_teams(ev, row=None):
    facts = [("Source", ev["src_ip"]), ("Tier", f"T{ev['tier']}"), ("Verdict", ev["verdict"]),
             ("Tools", ", ".join(ev["tools"])), ("Incident", ev.get("incident_id") or ev["sid"])]
    return json.dumps({"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "content": {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4",
        "body": [{"type": "TextBlock", "weight": "Bolder", "size": "Medium",
                  "text": _plain(f"{ev['event_type']} (severity {ev['severity']})", 150)},
                 {"type": "TextBlock", "wrap": True, "text": _plain(ev["description"])},
                 {"type": "FactSet", "facts": [{"title": k, "value": _plain(v, 200)} for k, v in facts]}]}}]})


def _sd(s, n=48):
    """RFC 5424 header fields: printable ASCII, no spaces."""
    return "".join(c for c in str(s) if 33 <= ord(c) <= 126)[:n] or "-"


def to_syslog_5424(ev, cef, host=None, facility=16):
    """RFC 5424 frame: <PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG; MSG = the CEF record."""
    sev = ev["severity"]
    level = 2 if sev >= 9 else 3 if sev >= 7 else 4 if sev >= 5 else 5 if sev >= 3 else 6
    return f"<{facility * 8 + level}>1 {_iso(ev['ts'])} {_sd(host or socket.gethostname(), 255)} agentsnare - {_sd(ev['event_type'], 32)} - {cef}"


# ------------------------------------------------------------------------------------------- transports
def http_post(url, body, headers=None, timeout=8, ca_file=None, verify=True):
    """-> (status|None, excerpt). Real result, never faked. http:// allowed (lab / on-box collectors)."""
    if not url or not url.lower().startswith(("https://", "http://")):
        return None, "url must start with http:// or https://"
    req = urllib.request.Request(url, data=body, headers={"User-Agent": "AgentSnare-Output/2.0", **(headers or {})})
    ctx = None
    if url.lower().startswith("https://"):
        ctx = ssl.create_default_context(cafile=ca_file) if verify else ssl._create_unverified_context()  # nosec B323 - operator opt-out
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:  # nosec B310 - scheme allow-listed above
            return r.status, r.read(300).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read(300).decode("utf-8", "replace") or str(e.reason)
    except Exception as e:
        return None, f"{type(e).__name__}: {e}"[:200]


class Output:
    kind = ""
    required = ()

    def __init__(self, oid, name, cfg):
        self.id, self.name, self.cfg = oid, name, cfg

    @classmethod
    def validate(cls, cfg):
        cfg = dict(cfg or {})
        for k in cls.required:
            if not str(cfg.get(k, "")).strip():
                raise ValueError(f"{cls.kind}: {k} is required")
        for k in ("url", "endpoint", "token_url"):
            if cfg.get(k) and not str(cfg[k]).lower().startswith(("https://", "http://")):
                raise ValueError(f"{cls.kind}: {k} must start with http:// or https://")
        for k in SECRET_FIELDS:
            v = cfg.get(k)
            if v is not None and (not isinstance(v, str) or "\r" in v or "\n" in v or len(v) > 4000):
                raise ValueError(f"{cls.kind}: {k} is invalid")
        return cls._validate(cfg)

    @classmethod
    def _validate(cls, cfg):
        return cfg

    def send(self, ev, row=None):  # pragma: no cover - interface
        raise NotImplementedError


class SyslogOutput(Output):
    kind, required = "syslog", ("host",)

    @classmethod
    def _validate(cls, cfg):
        cfg["proto"] = str(cfg.get("proto") or "udp").lower()
        if cfg["proto"] not in ("udp", "tcp", "tls"):
            raise ValueError("syslog: proto must be udp, tcp or tls")
        cfg["port"] = int(cfg.get("port") or {"udp": 514, "tcp": 514, "tls": 6514}[cfg["proto"]])
        if not 0 < cfg["port"] < 65536:
            raise ValueError("syslog: port out of range")
        cfg["facility"] = int(cfg.get("facility", 16))
        if not 0 <= cfg["facility"] <= 23:
            raise ValueError("syslog: facility 0-23")
        return cfg

    def send(self, ev, row=None):
        c = self.cfg
        msg = to_syslog_5424(ev, to_cef(ev, row), c.get("hostname"), c["facility"]).encode("utf-8")
        try:
            if c["proto"] == "udp":
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.settimeout(5)
                    s.sendto(msg[:65000], (c["host"], c["port"]))
                return Result(True, None, "")
            framed = str(len(msg)).encode() + b" " + msg  # RFC 6587 octet counting
            with socket.create_connection((c["host"], c["port"]), timeout=5) as raw:
                if c["proto"] == "tls":
                    # CA pinning: when ca_file is set it is the only trust root
                    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT) if c.get("ca_file") else ssl.create_default_context()
                    if c.get("ca_file"):
                        ctx.load_verify_locations(c["ca_file"])
                    if c.get("verify", True) is False:
                        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
                    with ctx.wrap_socket(raw, server_hostname=c.get("server_name") or c["host"]) as s:
                        s.sendall(framed)
                        try:
                            s.unwrap()  # clean close_notify so the collector does not see a truncated stream
                        except (OSError, ssl.SSLError):
                            pass
                else:
                    raw.sendall(framed)
            return Result(True, None, "")
        except (OSError, ssl.SSLError) as e:
            return Result(False, None, f"{type(e).__name__}: {e}"[:200])


class _Http(Output):
    def _post(self, url, body, headers):
        c = self.cfg
        status, text = http_post(url, body, headers, ca_file=c.get("ca_file") or None, verify=c.get("verify", True) is not False)
        ok = status is not None and 200 <= status < 300
        return Result(ok, status, "" if ok else (text or "")[:200])

    def _headers(self, ctype="application/json"):
        h = {"Content-Type": ctype}
        h.update({k: str(v) for k, v in (self.cfg.get("headers") or {}).items()})
        return h


class HttpsJsonOutput(_Http):
    kind, required = "https-json", ("url",)

    def send(self, ev, row=None):
        h = self._headers()
        if self.cfg.get("auth_header"):
            h["Authorization"] = self.cfg["auth_header"]
        return self._post(self.cfg["url"], to_json(ev).encode(), h)


class SplunkHecOutput(_Http):
    kind, required = "splunk-hec", ("url", "token")

    def send(self, ev, row=None):
        h = self._headers()
        h["Authorization"] = "Splunk " + self.cfg["token"]
        return self._post(self.cfg["url"], to_hec(ev, host=self.cfg.get("host")).encode(), h)


class ElasticOutput(_Http):
    kind, required = "elastic", ("url", "api_key")

    def send(self, ev, row=None):
        url = self.cfg["url"].rstrip("/")
        url = url if url.endswith("_bulk") else url + "/_bulk"
        body = (json.dumps({"create": {"_index": self.cfg.get("index") or "agentsnare-incidents"}}) + "\n" + to_ecs(ev) + "\n").encode()
        h = self._headers("application/x-ndjson")
        h["Authorization"] = "ApiKey " + self.cfg["api_key"]
        return self._post(url, body, h)


class OcsfOutput(_Http):
    kind, required = "ocsf", ("url",)

    def send(self, ev, row=None):
        h = self._headers()
        if self.cfg.get("auth_header"):
            h["Authorization"] = self.cfg["auth_header"]
        return self._post(self.cfg["url"], to_ocsf(ev).encode(), h)


class SentinelOutput(_Http):
    """Microsoft Sentinel via the Logs Ingestion API (DCE + DCR). OCSF Detection Findings as the row payload."""
    kind, required = "sentinel", ("tenant_id", "client_id", "client_secret", "endpoint", "dcr_id", "stream")
    _tok = None

    def _token(self):
        c = self.cfg
        if self._tok and self._tok[1] > time.time() + 60:
            return self._tok[0], ""
        url = c.get("token_url") or f"https://login.microsoftonline.com/{urllib.parse.quote(c['tenant_id'])}/oauth2/v2.0/token"
        body = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": c["client_id"],
                                       "client_secret": c["client_secret"], "scope": "https://monitor.azure.com//.default"}).encode()
        status, text = http_post(url, body, {"Content-Type": "application/x-www-form-urlencoded"},
                                 verify=c.get("verify", True) is not False)
        if status != 200:
            return None, f"token request failed ({status}): {text[:120]}"
        try:
            j = json.loads(text)
            self._tok = (j["access_token"], time.time() + int(j.get("expires_in", 3600)))
        except (ValueError, KeyError):
            return None, "token response unreadable"
        return self._tok[0], ""

    def send(self, ev, row=None):
        tok, err = self._token()
        if not tok:
            return Result(False, None, err)
        c = self.cfg
        url = (f"{c['endpoint'].rstrip('/')}/dataCollectionRules/{urllib.parse.quote(c['dcr_id'])}/streams/"
               f"{urllib.parse.quote(c['stream'])}?api-version=2023-01-01")
        h = self._headers()
        h["Authorization"] = "Bearer " + tok
        return self._post(url, ("[" + to_ocsf(ev) + "]").encode(), h)


class WebhookOutput(_Http):
    kind, required = "webhook", ("url",)

    @classmethod
    def _validate(cls, cfg):
        cfg["format"] = str(cfg.get("format") or "json")
        if cfg["format"] not in ("json", "teams", "slack"):
            raise ValueError("webhook: format must be json, teams or slack")
        return cfg

    def send(self, ev, row=None):
        fmt = self.cfg["format"]
        if fmt == "teams":
            body = to_teams(ev)
        elif fmt == "slack":
            body = to_slack(ev)
        else:
            body = json.dumps({"event": ev["event_type"], "severity": ev["severity"], "incident": ev.get("incident_id"),
                               "src_ip": ev["src_ip"], "tier": ev["tier"], "summary": ev["description"][:300],
                               "tools": ev["tools"], "ts": ev["ts"]})
        h = self._headers()
        if self.cfg.get("auth_header"):
            h["Authorization"] = self.cfg["auth_header"]
        return self._post(self.cfg["url"], body.encode(), h)


# ponytail: no 'file' kind -- the file export is unconditional in Engine._emit, and an API-writable path would be an arbitrary-append primitive
KINDS = {c.kind: c for c in (SyslogOutput, HttpsJsonOutput, SplunkHecOutput, ElasticOutput, OcsfOutput,
                             SentinelOutput, WebhookOutput)}


def sample_event(sensor_id="test"):
    """Fixed-shape event for the Test button."""
    return build_event({"sid": "0" * 32, "ip": "198.18.0.1", "ua": "AgentSnare connectivity test", "max_tier": 3,
                        "mission": "Connectivity test from the AgentSnare dashboard", "incident_id": "test-" + uuid.uuid4().hex[:8],
                        "honey_hits": json.dumps(["canary-reuse"])},
                       "AGENTSNARE_TEST", 3, "Connectivity test: safe to ignore", sensor_id)


# --------------------------------------------------------------------------------------------- storage
def mask(cfg):
    """API view: secrets replaced by bullets + last 4, plus has_<secret> flags."""
    out = dict(cfg)
    for k in SECRET_FIELDS:
        if out.get(k):
            out["has_" + k] = True
            out[k] = MASK + out[k][-4:] if len(out[k]) > 8 else MASK
    return out


def _enc(cfg, secret):
    f = settings._fernet(secret)
    return {k: ("enc:" + f.encrypt(v.encode()).decode() if k in SECRET_FIELDS and v else v) for k, v in cfg.items()}


def _dec(cfg, secret):
    f = settings._fernet(secret)
    out = {}
    for k, v in cfg.items():
        if k in SECRET_FIELDS and isinstance(v, str) and v.startswith("enc:"):
            try:
                v = f.decrypt(v[4:].encode()).decode()
            except Exception:
                v = ""
        out[k] = v
    return out


def put_output(conn, secret, oid, name, kind, enabled, cfg):
    """Create/update. A secret left blank or as the masked placeholder keeps the stored value."""
    if kind not in KINDS:
        raise ValueError(f"unknown output kind {kind!r}")
    name = str(name or "").strip()
    if not name or len(name) > 80:
        raise ValueError("name required (max 80 chars)")
    old = {}
    if oid:
        row = conn.execute("SELECT config FROM outputs WHERE id = ?", (oid,)).fetchone()
        old = _dec(json.loads(row[0]), secret) if row else {}
    cfg = {k: v for k, v in dict(cfg or {}).items() if not k.startswith("has_")}
    for k in SECRET_FIELDS:
        if k in cfg or k in old:
            if not cfg.get(k) or str(cfg.get(k)).startswith(MASK):
                cfg[k] = old.get(k, "")
    cfg = KINDS[kind].validate(cfg)
    oid = oid or uuid.uuid4().hex[:12]
    conn.execute("INSERT INTO outputs (id, name, kind, enabled, config, updated) VALUES (?, ?, ?, ?, ?, ?) "
                 "ON CONFLICT(id) DO UPDATE SET name = excluded.name, kind = excluded.kind, enabled = excluded.enabled, "
                 "config = excluded.config, updated = excluded.updated",
                 (oid, name, kind, 1 if enabled else 0, json.dumps(_enc(cfg, secret)), time.time()))
    return oid


def delete_output(conn, oid):
    conn.execute("DELETE FROM output_metrics WHERE output_id = ?", (oid,))
    return bool(conn.execute("DELETE FROM outputs WHERE id = ?", (oid,)).rowcount)


def load_outputs(conn, secret, enabled_only=False):
    out = []
    for r in conn.execute("SELECT * FROM outputs ORDER BY updated").fetchall():
        if enabled_only and not r["enabled"]:
            continue
        out.append(KINDS[r["kind"]](r["id"], r["name"], _dec(json.loads(r["config"]), secret)))
    return out


EMPTY_METRICS = {"sent": 0, "failed": 0, "retried": 0, "dead_lettered": 0, "last_error": None,
                 "last_success_ts": None, "last_attempt_ts": None}


def list_outputs(conn, secret):
    """API view: masked config + metrics."""
    met = {r["output_id"]: dict(r) for r in conn.execute("SELECT * FROM output_metrics")}
    en = {r["id"]: bool(r["enabled"]) for r in conn.execute("SELECT id, enabled FROM outputs")}
    return [{"id": o.id, "name": o.name, "kind": o.kind, "enabled": en.get(o.id, True), "config": mask(o.cfg),
             "metrics": met.get(o.id) or dict(EMPTY_METRICS)} for o in load_outputs(conn, secret)]


def put_rule(conn, rule):
    r = rules_mod.validate_rule(rule)
    r["id"] = r.get("id") or uuid.uuid4().hex[:12]
    pos = conn.execute("SELECT COALESCE(MAX(position), 0) + 1 FROM rules").fetchone()[0]
    conn.execute("INSERT INTO rules (id, body, position) VALUES (?, ?, ?) ON CONFLICT(id) DO UPDATE SET body = excluded.body",
                 (r["id"], json.dumps(r), pos))
    return r["id"]


def delete_rule(conn, rid):
    return bool(conn.execute("DELETE FROM rules WHERE id = ?", (rid,)).rowcount)


def load_rules(conn):
    rows = [json.loads(r["body"]) for r in conn.execute("SELECT body FROM rules ORDER BY position")]
    return rows or [rules_mod.DEFAULT_RULE]  # no rules defined = everything to every enabled output


def preview_rule(conn, rule, hours=24):
    """'Test against last 24h': how many events from recent sessions would this rule have fired on?"""
    r = rules_mod.validate_rule(rule)
    hits = []
    for s in conn.execute("SELECT * FROM sessions WHERE last_ts > ? ORDER BY last_ts DESC LIMIT 5000",
                          (time.time() - hours * 3600,)):
        s = dict(s)
        tier = int(s.get("max_tier") or 0)
        if tier < 1:
            continue
        name, sev = ("AI_AGENT_DETECTED", 9) if tier >= 3 else ("AUTOMATED_SCAN", 3)
        if rules_mod.matches(r, build_event(s, name, sev, "preview", ts=s.get("last_ts"))):
            hits.append({"sid": s["sid"], "ip": s["ip"], "event_type": name, "tier": tier})
    return {"matched": len(hits), "examples": hits[:10], "window_hours": hours}


# ------------------------------------------------------------------------------------------ dispatcher
class Dispatcher:
    """Route a finished event through the rules to the outputs, off the scoring thread."""

    def __init__(self, conn, secret, deadletter_path="siem_deadletter.jsonl", workers=4,
                 backoff=(1.0, 2.0, 4.0, 8.0, 16.0), sleep=time.sleep, lock=None):
        self.conn, self.secret, self.backoff, self.sleep = conn, secret, backoff, sleep
        self.deadletter = deadletter_path
        self.pool = ThreadPoolExecutor(workers, thread_name_prefix="siem-out")
        self.throttle = rules_mod.Throttle()
        self.lock = lock or threading.RLock()  # engine passes its own lock: the DB connection is shared
        self._cache, self._cache_ts = ([], []), 0.0

    def _config(self):
        with self.lock:
            if time.time() - self._cache_ts > 3:
                self._cache = (load_outputs(self.conn, self.secret, enabled_only=True), load_rules(self.conn))
                self._cache_ts = time.time()
            return self._cache

    def refresh(self):
        self._cache_ts = 0.0

    def emit(self, row, event_name, severity, desc, sensor_id="local"):
        """Returns the delivery futures (tests wait on them; the engine ignores them)."""
        outs, rules = self._config()
        if not outs:
            return []
        ev = build_event(row, event_name, severity, desc, sensor_id)
        by_id = {o.id: o for o in outs}
        futs = []
        for rule, e in rules_mod.route(rules, ev, self.throttle):
            ids = list(by_id) if rule["then"]["outputs"] == "all" else [i for i in rule["then"]["outputs"] if i in by_id]
            futs += [self.pool.submit(self.deliver, by_id[i], e, row) for i in ids]
        return futs

    # fixed statements (no string-built SQL): column -> UPDATE
    _ADD = {"sent": "UPDATE output_metrics SET sent = sent + 1 WHERE output_id = ?",
            "failed": "UPDATE output_metrics SET failed = failed + 1 WHERE output_id = ?",
            "retried": "UPDATE output_metrics SET retried = retried + 1 WHERE output_id = ?",
            "dead_lettered": "UPDATE output_metrics SET dead_lettered = dead_lettered + 1 WHERE output_id = ?"}

    def _metric(self, oid, adds=(), last_error=False, last_success_ts=None, last_attempt_ts=None):
        """last_error: False = leave, None = clear, str = set."""
        with self.lock:
            self.conn.execute("INSERT INTO output_metrics (output_id) VALUES (?) ON CONFLICT(output_id) DO NOTHING", (oid,))
            for k in adds:
                self.conn.execute(self._ADD[k], (oid,))
            if last_error is not False:
                self.conn.execute("UPDATE output_metrics SET last_error = ? WHERE output_id = ?", (last_error, oid))
            if last_success_ts:
                self.conn.execute("UPDATE output_metrics SET last_success_ts = ? WHERE output_id = ?", (last_success_ts, oid))
            if last_attempt_ts:
                self.conn.execute("UPDATE output_metrics SET last_attempt_ts = ? WHERE output_id = ?", (last_attempt_ts, oid))

    def deliver(self, out, ev, row=None):
        """send with retry/backoff(+jitter) on transient failures; permanent (4xx) or exhausted -> dead letter."""
        last = Result(False, None, "no attempt")
        for attempt in range(len(self.backoff) + 1):
            try:
                last = out.send(ev, row)
            except Exception as e:  # a plugin bug must not take the engine down
                last = Result(False, None, f"{type(e).__name__}: {e}"[:200])
            self._metric(out.id, last_attempt_ts=time.time())
            if last.ok:
                self._metric(out.id, ("sent",), last_success_ts=time.time(), last_error=None)
                return last
            if not retryable(last.status) or attempt == len(self.backoff):
                break
            self._metric(out.id, ("retried",), last_error=last.error or f"HTTP {last.status}")
            self.sleep(self.backoff[attempt] * (0.5 + random.random()))
        self._metric(out.id, ("failed", "dead_lettered"), last_error=last.error or f"HTTP {last.status}")
        try:
            with open(self.deadletter, "a", encoding="utf-8") as f:
                f.write(json.dumps({"ts": time.time(), "output_id": out.id, "output": out.name, "status": last.status,
                                    "error": last.error, "event": ev}, default=str) + "\n")
        except OSError:
            pass
        return last
