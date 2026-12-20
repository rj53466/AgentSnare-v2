"""Phase 5 check: features from events, header-order capture, lab labels only in lab mode, heuristic attribution,
trainer on synthetic labelled data, model hash pinning, engine writes attribution into the alert."""
import json
import os
import tempfile

from app import attrib, store
from eval import train_attrib

d = tempfile.mkdtemp()
db = store.connect(os.path.join(d, "a.db"))


def mk(sid, ua, gaps, label=None, lab=False, start=1000.0):
    t = start
    db.execute("INSERT INTO sessions (sid, first_ts, last_ts, max_tier, ua, ip) VALUES (?,?,?,?,?,?)", (sid, t, t, 3, ua, "198.18.0.9"))
    for i, g in enumerate([0.0] + gaps):
        t += g
        db.execute("INSERT INTO events (ts, sid, ip, ua, method, path) VALUES (?,?,?,?,?,?)", (t, sid, "198.18.0.9", ua, "GET", f"/p/{i}"))
    hdr = [("Host", "h"), ("User-Agent", ua), ("Accept", "*/*")] + ([("X-Label", json.dumps(label))] if label else [])
    attrib.record_first_request(db, sid, hdr, lab)


# features + header order
mk("s0", "claude-code/1.0", [0.1] * 8 + [3.0] * 3)
f, ex = attrib.features(db, "s0")
assert f["n"] == 12 and f["burst_frac"] > 0.6 and f["think_frac"] > 0.2 and ex["header_order"] == ["host", "user-agent", "accept"], (f, ex)
a = attrib.attribute(db, "s0")
assert a["harness"] == "claude-code" and a["model_family"] == "claude" and a["confidence"] <= attrib.UA_CAP and a["top_signals"]
assert json.loads(db.execute("SELECT attribution FROM session_features WHERE sid='s0'").fetchone()[0])["method"] == "heuristic"
# labels recorded ONLY in lab mode
mk("s1", "x", [1.0], {"harness": "codex", "model": "gpt-5"}, lab=False)
assert db.execute("SELECT label FROM session_features WHERE sid='s1'").fetchone()[0] is None
# trainer on synthetic: two harnesses with clearly different timing
import random
random.seed(1)
for i in range(40):
    fast = i % 2 == 0
    mk(f"t{i}", "agent", [random.uniform(0.02, 0.2) if fast else random.uniform(2.5, 6) for _ in range(10)],
       {"harness": "codex" if fast else "claude-code", "model": "gpt-5" if fast else "claude-sonnet"}, lab=True, start=1000.0 if i < 30 else 2000.0)
X, yh, yf, _ = train_attrib.load_rows(db)
assert len(X) == 40 and set(yf) == {"gpt", "claude"}
from contextlib import redirect_stdout
from io import StringIO

out = os.path.join(d, "m.pkl")
coverage = StringIO()
with redirect_stdout(coverage):
    assert train_attrib.main(["--db", os.path.join(d, "a.db"), "--out", out,
                              "--holdout-after", "1500", "--check-only"]) == 0
coverage = json.loads(coverage.getvalue())
assert coverage["train"]["harness"] == {"codex": 15, "claude-code": 15}
assert coverage["holdout"]["sessions"] == 10 and not os.path.exists(out)
train_attrib.main(["--db", os.path.join(d, "a.db"), "--out", out, "--holdout-after", "1500"])
m = json.load(open(out + ".json"))
assert m["holdout_after"] == 1500
for target in ("harness", "model_family"):
    assert m[target]["n"] == 30 and m[target]["holdout"]["n"] == 10, m
    assert m[target]["cv_accuracy"] >= 0.9 and m[target]["holdout"]["accuracy"] >= 0.9, m
model = attrib.load_model(out)
fast_feat, _ = attrib.features(db, "t0")
p = attrib.predict(model, fast_feat)
assert p and p["harness"] == "codex" and p["model_family"] == "gpt" and p["method"] == "model", p
# tampered model is refused
open(out, "ab").write(b"x")
assert attrib.load_model(out) is None
print("attrib tests ok", m["harness"]["cv_accuracy"])
db.close()
