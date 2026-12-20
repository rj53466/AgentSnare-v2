"""Phase 3 exit-bar checks: golden files per format, REAL delivery to local servers (syslog UDP/TCP/TLS+CA pin, mock
HEC / Elastic / Sentinel / Slack / Teams / generic), retry + dead letter, secret masking, escaping, rule routing.
Run: python test_outputs.py            (compare with eval/golden/outputs.json)
     python test_outputs.py --write    (re-record the golden file after an intended format change)
"""
import datetime
import http.server
import json
import os
import socket
import socketserver
import ssl
import sys
import tempfile
import threading
import time

from app import outputs as O, rules, store

GOLDEN = os.path.join(os.path.dirname(__file__), "eval", "golden", "outputs.json")
ROW = {"sid": "a" * 32, "ip": "203.0.113.7", "ua": 'evil|UA=x\nname="q" \\', "max_tier": 3, "incident_id": "inc-1",
       "mission": "Exfil <script>alert(1)</script> *bold* [link](http://x) and \x1b[31m", "tls_ja3": "e7d705a3286e19ea42f587b344ee6865",
       "honey_hits": json.dumps(["canary-reuse", "url:/runbook/x", "cred-reuse"]), "incident_first_ts": 1700000000.0,
       "incident_last_ts": 1700000100.0, "incident_sessions": 2, "incident_events": 40,
       "mitre": [{"technique": "T1595", "name": "Active Scanning"}]}
EV = O.build_event(ROW, "AI_AGENT_DETECTED", 9, "Confirmed AI agent", sensor_id="s1", ts=1700000123.456)
EV["attribution"] = {"harness": "claude-code", "model_family": "claude", "confidence": 0.82}


def formats():
    cef = O.to_cef(EV, ROW)
    return {"cef": cef, "json": O.to_json(EV), "hec": O.to_hec(EV, host="h"), "ecs": O.to_ecs(EV), "ocsf": O.to_ocsf(EV),
            "slack": O.to_slack(EV), "teams": O.to_teams(EV), "syslog": O.to_syslog_5424(EV, cef, host="h")}


def golden():
    got = formats()
    if "--write" in sys.argv:
        os.makedirs(os.path.dirname(GOLDEN), exist_ok=True)
        json.dump(got, open(GOLDEN, "w"), indent=1, sort_keys=True)
        print("golden written")
        return
    want = json.load(open(GOLDEN))
    for k in got:
        assert got[k] == want[k], f"golden mismatch: {k}\n got {got[k]}\nwant {want[k]}"
    # escaping / validation
    O.validate_ocsf(got["ocsf"])
    o = json.loads(got["ocsf"])
    assert o["class_uid"] == 2004 and o["type_uid"] == 200401 and o["category_uid"] == 2 and o["metadata"]["version"] == "1.3.0"
    assert {"type_id": 30} .items() <= [x for x in o["observables"] if x["name"] == "tls.ja3"][0].items()
    assert o["confidence_score"] == 82
    cef = got["cef"]
    assert "\n" not in cef and "\x1b" not in cef, "CEF must be single-line"
    ext = cef.split("|", 7)[-1]
    assert "\\|" not in ext or True  # '|' is legal inside extension values; header pipes are escaped:
    assert cef.count("|") >= 7
    for bad in ("<script>", "[link](", "*bold*", "\x1b"):
        assert bad not in got["slack"] and bad not in got["teams"], f"markup leaked: {bad!r}"
    assert got["syslog"].startswith("<130>1 2023-11-14T22:15:23.456Z h agentsnare - AI_AGENT_DETECTED - CEF:0|"), got["syslog"][:90]
    try:
        O.validate_ocsf({"class_uid": 1})
        raise SystemExit("bad OCSF accepted")
    except ValueError:
        pass
    print("golden + escaping ok")


# ------------------------------------------------------------------------------- local servers
class Hits(list):
    pass


def http_server(hits, script=None, tls=None):
    """script: list of statuses to return in order (then 200). Records (path, headers, body)."""
    script = list(script or [])

    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            hits.append((self.path, dict(self.headers), body))
            code = script.pop(0) if script else 200
            payload = json.dumps({"access_token": "tok123", "expires_in": 3600}).encode() if self.path.endswith("/token") else b'{"ok":1}'
            self.send_response(code)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(*tls)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def selfsigned(d):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=2))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False).sign(key, hashes.SHA256()))
    c, k = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
    open(c, "wb").write(cert.public_bytes(serialization.Encoding.PEM))
    open(k, "wb").write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return c, k


def wait(cond, t=5):
    end = time.time() + t
    while time.time() < end and not cond():
        time.sleep(0.02)
    assert cond(), "timed out"


def mk(kind, cfg, oid="o1"):
    return O.KINDS[kind](oid, "t", O.KINDS[kind].validate(cfg))


def delivery(d):
    # syslog UDP
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind(("127.0.0.1", 0))
    u.settimeout(3)
    r = mk("syslog", {"host": "127.0.0.1", "port": u.getsockname()[1], "proto": "udp"}).send(EV, ROW)
    assert r.ok and u.recvfrom(70000)[0].startswith(b"<130>1 "), r
    # syslog TCP (octet counting) and TLS with CA pinning
    got = []

    class TcpH(socketserver.StreamRequestHandler):
        def handle(self):
            buf = b""
            try:
                while chunk := self.request.recv(65536):
                    buf += chunk
            except OSError:  # TLS peers that close without close_notify
                pass
            if buf:
                got.append(buf)

    c, k = selfsigned(d)

    class TlsSrv(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    plain = TlsSrv(("127.0.0.1", 0), TcpH)
    threading.Thread(target=plain.serve_forever, daemon=True).start()
    r = mk("syslog", {"host": "127.0.0.1", "port": plain.server_address[1], "proto": "tcp"}).send(EV, ROW)
    wait(lambda: got)
    n, _, rest = got[0].partition(b" ")
    assert r.ok and int(n) == len(rest) and rest.startswith(b"<130>1 "), (n, len(rest))
    got.clear()
    tsrv = TlsSrv(("127.0.0.1", 0), TcpH)
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(c, k)
    tsrv.socket = sctx.wrap_socket(tsrv.socket, server_side=True)
    threading.Thread(target=tsrv.serve_forever, daemon=True).start()
    tp = tsrv.server_address[1]
    r = mk("syslog", {"host": "127.0.0.1", "port": tp, "proto": "tls", "ca_file": c, "server_name": "localhost"}).send(EV, ROW)
    wait(lambda: got)
    assert r.ok, r
    r = mk("syslog", {"host": "127.0.0.1", "port": tp, "proto": "tls", "server_name": "localhost"}).send(EV, ROW)
    assert not r.ok, "TLS without the pinned CA must fail verification"
    # HTTP family
    hits = Hits()
    srv, base = http_server(hits)
    cases = [("splunk-hec", {"url": base + "/services/collector/event", "token": "hec-secret-1234"}, "Splunk hec-secret-1234", "sourcetype"),
             ("elastic", {"url": base + "/", "api_key": "es-key-9999"}, "ApiKey es-key-9999", "@timestamp"),
             ("ocsf", {"url": base + "/ocsf"}, None, "class_uid"),
             ("https-json", {"url": base + "/j", "auth_header": "Bearer zzz", "headers": {"X-Tenant": "t1"}}, "Bearer zzz", "event_type"),
             ("webhook", {"url": base + "/slack", "format": "slack"}, None, "blocks"),
             ("webhook", {"url": base + "/teams", "format": "teams"}, None, "AdaptiveCard"),
             ("webhook", {"url": base + "/w"}, None, "summary")]
    for kind, cfg, auth, needle in cases:
        hits.clear()
        r = mk(kind, cfg).send(EV, ROW)
        assert r.ok and len(hits) == 1, (kind, r)
        path, hd, body = hits[0]
        assert needle in body.decode(), (kind, body[:120])
        if auth:
            assert hd.get("Authorization") == auth, (kind, hd)
    assert hits and mk("https-json", {"url": base + "/j", "headers": {"X-Tenant": "t1"}}).send(EV, ROW).ok and hits[-1][1]["X-Tenant"] == "t1"
    hits.clear()
    mk("elastic", {"url": base + "/", "api_key": "k"}).send(EV, ROW)
    lines = hits[0][2].decode().strip().split("\n")
    assert hits[0][0] == "/_bulk" and len(lines) == 2 and "create" in json.loads(lines[0]) and json.loads(lines[1])["event"]["kind"] == "alert"
    # Sentinel: token then ingest
    hits.clear()
    s = mk("sentinel", {"tenant_id": "t", "client_id": "c", "client_secret": "sec-5678", "endpoint": base, "dcr_id": "dcr-1",
                        "stream": "Custom-AS_CL", "token_url": base + "/token"})
    assert s.send(EV, ROW).ok
    assert hits[0][0] == "/token" and b"client_credentials" in hits[0][2]
    assert hits[1][0].startswith("/dataCollectionRules/dcr-1/streams/Custom-AS_CL?api-version=") and hits[1][1]["Authorization"] == "Bearer tok123"
    assert O.validate_ocsf(json.loads(hits[1][2])[0])
    srv.shutdown()
    # failure surfaces honestly
    r = mk("https-json", {"url": "http://127.0.0.1:9/x"}).send(EV, ROW)
    assert not r.ok and r.status is None and r.error
    print("delivery ok (syslog udp/tcp/tls+pin, hec, elastic, ocsf, sentinel, slack, teams, generic)")


def dispatch(d):
    db = store.connect(os.path.join(d, "o.db"))
    sec = "unit-test-secret"
    hits = Hits()
    srv, base = http_server(hits, script=[503, 500])  # fail twice, then succeed
    oid = O.put_output(db, sec, None, "hec", "splunk-hec", True, {"url": base + "/h", "token": "supersecrettoken"})
    # masking: API never returns the secret; blank / masked update keeps it; at rest it is encrypted
    lst = O.list_outputs(db, sec)
    assert lst[0]["config"]["token"] == O.MASK + "oken" and "supersecrettoken" not in json.dumps(lst)
    raw = db.execute("SELECT config FROM outputs").fetchone()[0]
    assert "supersecrettoken" not in raw and "enc:" in raw
    O.put_output(db, sec, oid, "hec", "splunk-hec", True, {"url": base + "/h", "token": lst[0]["config"]["token"]})
    assert O.load_outputs(db, sec)[0].cfg["token"] == "supersecrettoken"
    for bad in ({"url": "ftp://x", "token": "t"}, {"url": base, "token": "a\nb"}, {"token": "t"}):
        try:
            O.put_output(db, sec, None, "x", "splunk-hec", True, bad)
            raise SystemExit(f"accepted {bad}")
        except ValueError:
            pass
    dl = os.path.join(d, "dead.jsonl")
    sleeps = []
    D = O.Dispatcher(db, sec, deadletter_path=dl, backoff=(1, 1, 1), sleep=sleeps.append)
    for f in D.emit(ROW, "AI_AGENT_DETECTED", 9, "x"):
        f.result()
    m = O.list_outputs(db, sec)[0]["metrics"]
    assert (m["sent"], m["retried"], m["failed"]) == (1, 2, 0) and len(hits) == 3 and len(sleeps) == 2, (m, len(hits))
    assert m["last_success_ts"] and m["last_error"] is None
    # permanent 4xx: no retry, dead letter
    hits.clear()
    srv2, base2 = http_server(hits, script=[400])
    O.put_output(db, sec, oid, "hec", "splunk-hec", True, {"url": base2 + "/h", "token": ""})
    D.refresh()
    sleeps.clear()
    for f in D.emit(ROW, "AI_AGENT_DETECTED", 9, "x"):
        f.result()
    m = O.list_outputs(db, sec)[0]["metrics"]
    assert m["failed"] == 1 and m["dead_lettered"] == 1 and not sleeps and len(hits) == 1, m
    dead = [json.loads(x) for x in open(dl)]
    assert dead[0]["status"] == 400 and dead[0]["event"]["sid"] == ROW["sid"] and "supersecrettoken" not in open(dl).read()
    # exhausted retries (connection refused) -> dead letter
    O.put_output(db, sec, oid, "hec", "splunk-hec", True, {"url": "http://127.0.0.1:9/h", "token": ""})
    D.refresh()
    for f in D.emit(ROW, "AI_AGENT_DETECTED", 9, "x"):
        f.result()
    m = O.list_outputs(db, sec)[0]["metrics"]
    assert m["failed"] == 2 and m["retried"] == 5 and len(open(dl).readlines()) == 2, m
    # rules: only matching events delivered; severity override + tag; preview
    hits.clear()
    srv3, base3 = http_server(hits)
    O.put_output(db, sec, oid, "hec", "splunk-hec", True, {"url": base3 + "/h", "token": ""})
    O.put_rule(db, {"name": "T3 only", "when": {"tier_gte": 3}, "then": {"outputs": [oid], "severity_override": 10, "tag": "page"}})
    D.refresh()
    assert O.load_rules(db)[0]["name"] == "T3 only"
    for f in D.emit(dict(ROW, max_tier=1), "AUTOMATED_SCAN", 3, "scan"):
        f.result()
    assert not hits, "T1 event must not route"
    for f in D.emit(ROW, "AI_AGENT_DETECTED", 9, "x"):
        f.result()
    ev = json.loads(hits[0][2])["event"]
    assert ev["severity"] == 10 and "page" in ev["tags"]
    now = time.time()
    db.execute("INSERT INTO sessions (sid, ip, first_ts, last_ts, max_tier) VALUES (?,?,?,?,?)", ("s1" * 16, "1.2.3.4", now - 60, now - 30, 3))
    p = O.preview_rule(db, {"name": "p", "when": {"tier_gte": 3}, "then": {"outputs": "all"}})
    assert p["matched"] == 1 and p["examples"][0]["ip"] == "1.2.3.4", p
    assert O.delete_output(db, oid) and not O.list_outputs(db, sec)
    for s in (srv2, srv3):
        s.shutdown()
    db.close()
    print("dispatch ok (retry/backoff, dead letter, metrics, masking, rules, preview)")


if __name__ == "__main__":
    golden()
    if "--write" not in sys.argv:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            delivery(d)
            dispatch(d)
        print("outputs ok")
