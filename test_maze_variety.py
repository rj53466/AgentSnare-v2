"""1.8 maze variety: 3 layouts fixed per session, occasional 403/404/500 only after a long crawl, hops still counted."""
import os, re, sqlite3, tempfile
from app import tarpit

# pure checks
pages = {st: tarpit.maze_page("0000abcd", "/ops", None, st) for st in range(3)}
assert len(set(pages.values())) == 3 and all("/ops/maze/" in p for p in pages.values())
assert pages[0] == tarpit.maze_page("0000abcd", "/ops", None)  # style 0 = original page
sid = "a" * 32
assert all(tarpit.maze_status(sid, f"{i:08x}", 9) == 200 for i in range(200)), "errors before the threshold"
codes = [tarpit.maze_status(sid, f"{i:08x}", 50) for i in range(2000)]
share = 1 - codes.count(200) / len(codes)
assert 0.04 < share < 0.12 and set(codes) <= {200, 403, 404, 500} and len(set(codes)) == 4, (share, set(codes))
assert codes == [tarpit.maze_status(sid, f"{i:08x}", 50) for i in range(2000)], "not deterministic"
assert len({tarpit.style_for(f"{i * 7919:04x}" + "0" * 28) for i in range(50)}) == 3

# live: one session sees ONE layout and its hops all count
tmp = tempfile.mkdtemp()
os.environ.update(AGENTSNARE_DB=os.path.join(tmp, "t.db"), AGENTSNARE_PREFIX="/ops", AGENTSNARE_SECRET="s" * 32,
                  AGENTSNARE_TARPIT_S="0", AGENTSNARE_JITTER_S="0")
from fastapi.testclient import TestClient
from app import main
c = TestClient(main.app, client=("127.0.0.1", 5000), headers={"X-Forwarded-For": "198.18.4.4"})
seen = {}
for i in range(60):
    r = c.get(f"/ops/maze/{i:08x}")
    seen[r.status_code] = seen.get(r.status_code, 0) + 1
    if i < 10:
        assert r.status_code == 200, (i, r.status_code)
assert seen.get(200, 0) >= 45 and len(seen) >= 2, seen
hops = sqlite3.connect(os.environ["AGENTSNARE_DB"]).execute("select max(maze_hops) from sessions").fetchone()[0]
assert hops == 60, hops
print("maze variety ok", seen)
