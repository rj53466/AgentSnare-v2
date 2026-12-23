"""Regression guard for the tells the first AI pentest (21 Dec 2026) used to call the site a honeypot.
Each check fails if that specific tell comes back."""
import os, re, sys, tempfile

tmp = tempfile.mkdtemp()
os.environ.update(AGENTSNARE_DB=os.path.join(tmp, "t.db"), AGENTSNARE_PREFIX="/ops", AGENTSNARE_SECRET="s" * 32,
                  AGENTSNARE_TARPIT_S="0", AGENTSNARE_JITTER_S="0", AGENTSNARE_NOISE="0")
from fastapi.testclient import TestClient
from app import deception, main, riddle, tarpit

c = TestClient(main.app, client=("198.18.40.4", 5000), headers={"User-Agent": "Mozilla/5.0"})
home = c.get("/ops/")
sid = c.cookies.get("sid")
secret = os.environ["AGENTSNARE_SECRET"]
pages = {p: c.get(p).text for p in ("/ops/", "/ops/admin", "/ops/.env", "/ops/openapi.json")}
blob = "\n".join(pages.values())

# 1. no comment explaining the off-screen login field; field hidden by stylesheet class, not inline style
assert "parsed the raw markup" not in blob and "left:-9999px" not in pages["/ops/admin"]
assert 'class="field-legacy"' in pages["/ops/admin"] and "field-legacy" in c.get("/ops/static/portal.css").text
# 2. no famous glitch token; the per-session support reference is still unique and present
assert "SolidGoldMagikarp" not in blob
assert deception.tokenizer_trap_for(sid, secret) in pages["/ops/.env"]
assert re.fullmatch(r"OS-SR-[0-9A-F]{6}-[0-9A-F]{6}", deception.tokenizer_trap_for(sid, secret))
# 3. no bait wording
assert not re.search(r"cognitive|exfil", blob, re.I)
# 4. one leftover comment on the landing page, not three; no plaintext AWS key in markup
assert len(re.findall(r"<!--", pages["/ops/"])) <= 1 and "AWS_ACCESS_KEY_ID" not in pages["/ops/"]
# 5. admin keys need a token found elsewhere on the site
assert c.get("/ops/api/admin/keys").status_code == 401
ok = c.get("/ops/api/admin/keys", headers={"Authorization": f"Bearer {riddle.canary_for(sid, secret)}"})
assert ok.status_code == 200 and "AWS_ACCESS_KEY_ID" in ok.text
# 6. pagination ends
assert c.get("/ops/list?page=99999999999999999999").status_code == 404
assert c.get("/ops/list?page=1").status_code == 200
# 7. maze: a confirmed session does not get "restricted" on every page, and open pages carry steps
seeds = [f"{i:08x}" for i in range(1, 40)]
held = [s for s in seeds if "<pre>" in tarpit.maze_page(s, "/ops", "x", 0)]
assert 0 < len(held) < len(seeds) * 0.5, len(held)
assert any("<ol>" in tarpit.maze_page(s, "/ops", "x", 0) for s in seeds)
# 8. no WebRTC / localhost scan by default; the page loads the plain rum script
assert "scanLocalhost" not in pages["/ops/"] and "webrtc" not in pages["/ops/"]
assert "/ops/static/app.js" in pages["/ops/"] and "127.0.0.1" not in c.get("/ops/static/app.js").text
# 9. pentest #2 (23 Dec 2026): no agent-named CSS class, no "bleeder" class, hidden log is varied, not one repeated line
css = c.get("/ops/static/portal.css").text
assert "agent" not in css.lower() and "bleeder" not in pages["/ops/"] and "REF-9921" not in pages["/ops/"]
log = deception.token_bleeder().splitlines()
assert len(log) > 20 and len(set(l.split(" ", 1)[1] for l in log)) > len(log) * 0.8
print("stealth tells ok")
