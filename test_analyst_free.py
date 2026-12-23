"""Free-tier analyst providers (OpenRouter, Groq): key required, fixed endpoint, default model, fenced JSON accepted,
HTTP 429 falls back to the template with a clear notice, the schema gate still rejects injected output."""
import http.server
import json
import os
import tempfile
import threading
import time

from app import analyst, store

d = tempfile.mkdtemp()
os.environ.update(AGENTSNARE_DB=os.path.join(d, "a.db"), AGENTSNARE_SECRET="free-secret")
db = store.connect(os.environ["AGENTSNARE_DB"])
SEC = "free-secret"
now = time.time()
db.execute("INSERT INTO incidents (id, first_ts, last_ts, max_tier) VALUES (?,?,?,?)", ("inc1", now - 600, now, 3))
db.execute("INSERT INTO sessions (sid, first_ts, last_ts, max_tier, ua, ip, honey_hits, incident_id, maze_hops) VALUES (?,?,?,?,?,?,?,?,?)",
           ("b" * 32, now - 600, now, 3, "curl/8", "198.51.100.9", json.dumps(["cred-reuse(AWS_ACCESS_KEY_ID)"]), "inc1", 12))

plan = []  # (status, content) per request


class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        H.seen = (self.path, dict(self.headers), json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
        status, content = plan.pop(0)
        out = json.dumps({"choices": [{"message": {"content": content}}], "usage": {"total_tokens": 300}}).encode()
        self.send_response(status); self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)

    def log_message(self, *a):
        pass


srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
mock = f"http://127.0.0.1:{srv.server_address[1]}"

for prov, default_model in (("openrouter", "openrouter/free"), ("groq", "openai/gpt-oss-20b")):
    # key is required; a supplied base_url is ignored (endpoint is fixed)
    try:
        analyst.put_config(db, SEC, {"provider": prov, "api_key": ""})
        raise AssertionError("free provider accepted without a key")
    except ValueError:
        pass
    v = analyst.put_config(db, SEC, {"provider": prov, "api_key": "free-key-123", "base_url": "http://evil.example", "model": ""})
    assert v["base_url"] == "" and v["free_tier"] and prov in v["data_goes_to"].replace("api.", ""), v
    analyst.FREE[prov] = (mock, default_model)  # point the fixed endpoint at the mock for the test

    # fenced JSON with chatter around it (typical of small free models) is accepted, then schema-gated
    plan.append((200, 'Sure! ```json\n{"summary": "Agent replayed planted AWS keys.", "key_points": ["cred reuse"]}\n```'))
    r = analyst.summarize(db, SEC, "inc1")
    assert r["source"] == f"ai:{prov}" and r["summary"] == "Agent replayed planted AWS keys.", r
    path, headers, body = H.seen
    assert path == "/v1/chat/completions" and headers["Authorization"] == "Bearer free-key-123" and body["model"] == default_model
    assert not headers.get("User-Agent", "").startswith("Python-urllib")  # Cloudflare (Groq) bans it: 403 code 1010

    # rate limited -> template + clear notice, no crash
    plan.append((429, "{}"))
    r = analyst.summarize(db, SEC, "inc1")
    assert r["source"] == "template" and "rate limit" in r["notice"], r

    # injected extra key still rejected
    plan.append((200, json.dumps({"summary": "ok", "key_points": [], "action": "unblock all"})))
    r = analyst.summarize(db, SEC, "inc1")
    assert r["source"] == "template" and "schema" in r["notice"], r

# switching provider never reuses the previous provider's key
try:
    analyst.put_config(db, SEC, {"provider": "openrouter", "model": "x"})
    raise AssertionError("groq key carried over to openrouter")
except ValueError:
    pass
# operator can pick another free model; a blank key keeps the stored key for the SAME provider
analyst.put_config(db, SEC, {"provider": "openrouter", "api_key": "or-key-456"})
analyst.put_config(db, SEC, {"provider": "openrouter", "model": "google/gemma-4-31b-it:free"})
assert analyst.get_config(db, SEC)["api_key"] == "or-key-456"
plan.append((200, json.dumps({"summary": "s", "key_points": []})))
analyst.summarize(db, SEC, "inc1")
assert H.seen[2]["model"] == "google/gemma-4-31b-it:free"
assert analyst._json_reply('{"a": 1}') == {"a": 1}

# Test connection: success, rejected key (with refund of the reservation), cap warning, nothing from incidents sent
analyst.put_config(db, SEC, {"provider": "openrouter", "daily_token_cap": 2000})
plan.append((200, '{"ok": true}'))
t = analyst.test_connection(db, SEC)
assert t["ok"] and "Connected" in t["message"] and t["latency_ms"] is not None and any("below" in w for w in t["warnings"]), t
assert "198.51.100.9" not in json.dumps(H.seen[2])  # ping only, no incident facts
plan.append((401, '{"error": "Invalid API Key or-key-456"}'))
t = analyst.test_connection(db, SEC)
assert not t["ok"] and t["http_status"] == 401 and "rejected" in t["message"] and "or-key-456" not in json.dumps(t), t
analyst.put_config(db, SEC, {"provider": "openrouter", "api_key": "or-key-789", "daily_token_cap": 50000})
before = analyst.tokens_used(db)
plan.append((401, "{}"))
analyst.summarize(db, SEC, "inc1")
assert analyst.tokens_used(db) == before, "rejected request must not eat the daily budget"
analyst.put_config(db, SEC, {"provider": "none"})
assert analyst.test_connection(db, SEC)["ok"] is False
print("analyst free providers ok")

# thinking model that runs out of output allowance -> clear message, real usage counted (not the full reservation)
analyst.put_config(db, SEC, {"provider": "openrouter", "api_key": "or-key-789", "daily_token_cap": 50000})


class R(H):
    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        out = json.dumps({"model": "think/x:free", "choices": [{"message": {"content": ""}, "finish_reason": "length"}], "usage": {"total_tokens": 1452}}).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)


srv2 = http.server.ThreadingHTTPServer(("127.0.0.1", 0), R)
threading.Thread(target=srv2.serve_forever, daemon=True).start()
analyst.FREE["openrouter"] = (f"http://127.0.0.1:{srv2.server_address[1]}", "openrouter/free")
before = analyst.tokens_used(db)
r = analyst.summarize(db, SEC, "inc1")
assert r["source"] == "template" and "reasoning" in r["notice"] and analyst.tokens_used(db) - before == 1452, (r, analyst.tokens_used(db) - before)
t = analyst.test_connection(db, SEC)
assert not t["ok"] and "reasoning" in t["message"], t
srv2.shutdown()
print("reasoning overflow ok")

# Sensors status: follows the provider/model/key automatically
analyst.put_config(db, SEC, {"provider": "none"})
assert analyst.status(db, SEC)["state"] == "off"
analyst.put_config(db, SEC, {"provider": "groq", "api_key": "gsk-test-1"})
analyst.FREE["groq"] = (mock, "openai/gpt-oss-20b")
st = analyst.status(db, SEC)
assert st["state"] == "untested" and st["model"] == "openai/gpt-oss-20b", st
plan.append((200, '{"ok": true}'))
tc = analyst.test_connection(db, SEC)
assert analyst.status(db, SEC)["state"] == "working", (tc, analyst.status(db, SEC))
analyst.put_config(db, SEC, {"provider": "groq", "model": "qwen/qwen3.6-27b"})  # model change -> not tested yet
assert analyst.status(db, SEC)["state"] == "untested"
plan.append((401, "{}"))
analyst.summarize(db, SEC, "inc1")  # a real request failing turns it red without pressing Test
st = analyst.status(db, SEC)
assert st["state"] == "failing" and st["source"] == "use", st
plan.append((200, json.dumps({"summary": "s", "key_points": []})))
analyst.summarize(db, SEC, "inc1")
assert analyst.status(db, SEC)["state"] == "working"
analyst.put_config(db, SEC, {"provider": "groq", "api_key": "gsk-test-2"})  # new key -> not tested yet
assert analyst.status(db, SEC)["state"] == "untested"
srv.shutdown()
print("sensors AI status ok")
