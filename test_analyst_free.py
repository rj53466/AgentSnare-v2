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
srv.shutdown()
print("analyst free providers ok")
