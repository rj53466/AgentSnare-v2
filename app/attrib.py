"""Model / harness attribution (Phase 5). Passive and explainable: output is a probability with the signals that drove it,
never a certainty. Engine-side only (sensors stay stateless).

  attribution = {"harness", "model_family", "confidence": 0..1, "top_signals": [plain-language strings], "method"}

Two paths:
  * heuristic (always available): UA-signature + header-order + timing profile. UA is spoofable, so confidence is capped (0.6)
    and "unknown" is the honest answer when nothing matches.
  * trained model (optional): scikit-learn HistGradientBoosting trained from lab-labelled sessions (eval/train_attrib.py),
    loaded from AGENTSNARE_ATTRIB_MODEL only if its .sha256 sidecar matches (pickle = code, so it is operator-trained,
    integrity-checked, never fetched). The model replaces the heuristic only when it is confident (>= model's threshold).
Attribution never changes the tier: it is reported next to it (SIEM `attribution`, dashboard).
"""
import hashlib
import json
import os
import pickle  # nosec B403 - operator-trained model, sha256-pinned before load
import statistics
import time

from app import detect

HARNESS_BY_TOOL = {"Claude Code": ("claude-code", "claude"), "Codex": ("codex", "gpt"), "Cursor": ("cursor", "unknown"),
                   "OpenCode": ("opencode", "unknown"), "Gemini CLI": ("gemini-cli", "gemini"), "Aider": ("aider", "unknown"),
                   "ChatGPT": ("custom", "gpt")}
GENERIC_CLIENTS = {"Python requests", "Python urllib", "Python httpx", "Python aiohttp", "Node.js HTTP client", "Go HTTP client", "cURL", "Wget"}
FEATURES = ["n", "gap_p50", "gap_p90", "burst_frac", "think_frac", "distinct_paths", "repeat_frac", "post_frac", "depth_mean", "header_count"]
UA_CAP = 0.6  # a User-Agent is a claim, not evidence
UNKNOWN = {"harness": "unknown", "model_family": "unknown", "confidence": 0.0, "top_signals": [], "method": "none"}


def header_signature(headers):
    """Ordered header NAMES of the first request (values excluded): libraries emit a stable order."""
    names = [k.lower() for k, _ in headers][:24]
    return {"order": names, "hash": hashlib.sha256(",".join(names).encode()).hexdigest()[:16]}


def record_first_request(conn, sid, headers, label_mode=False):
    """Called once per session. Stores header order; in LAB mode only, the X-Label header (true harness/model) for training."""
    if conn.execute("SELECT 1 FROM session_features WHERE sid = ?", (sid,)).fetchone():
        return
    sig = header_signature(headers)
    label = None
    if label_mode:
        raw = next((v for k, v in headers if k.lower() == "x-label"), None)
        if raw:
            try:
                lab = json.loads(raw[:500])
                label = json.dumps({k: str(lab.get(k, ""))[:60] for k in ("harness", "model", "version", "prompt_style")})
            except ValueError:
                label = None
    accept = next((v for k, v in headers if k.lower() == "accept"), "")[:80]
    conn.execute("INSERT INTO session_features (sid, header_order, accept_sig, label) VALUES (?, ?, ?, ?) ON CONFLICT(sid) DO NOTHING",
                 (sid, json.dumps(sig), accept, label))


def features(conn, sid):
    """Numeric feature dict (FEATURES) + descriptive extras, from the events table and session_features."""
    ev = [dict(r) for r in conn.execute("SELECT ts, method, path FROM events WHERE sid = ? ORDER BY ts LIMIT 2000", (sid,))]
    sf = conn.execute("SELECT header_order, accept_sig FROM session_features WHERE sid = ?", (sid,)).fetchone()
    order = json.loads(sf["header_order"]) if sf and sf["header_order"] else {"order": [], "hash": ""}
    gaps = [b["ts"] - a["ts"] for a, b in zip(ev, ev[1:]) if b["ts"] >= a["ts"]]
    paths = [e["path"] for e in ev]
    q = lambda p: sorted(gaps)[min(len(gaps) - 1, int(p * len(gaps)))] if gaps else 0.0
    f = {"n": len(ev), "gap_p50": round(statistics.median(gaps), 3) if gaps else 0.0, "gap_p90": round(q(0.9), 3),
         "burst_frac": round(sum(g < 0.3 for g in gaps) / len(gaps), 3) if gaps else 0.0,
         "think_frac": round(sum(g > 2.0 for g in gaps) / len(gaps), 3) if gaps else 0.0,
         "distinct_paths": len(set(paths)), "repeat_frac": round(1 - len(set(paths)) / len(paths), 3) if paths else 0.0,
         "post_frac": round(sum(e["method"] == "POST" for e in ev) / len(ev), 3) if ev else 0.0,
         "depth_mean": round(statistics.mean(p.count("/") for p in paths), 2) if paths else 0.0,
         "header_count": len(order["order"])}
    return f, {"header_hash": order["hash"], "header_order": order["order"], "accept": sf["accept_sig"] if sf else ""}


def heuristic(feat, extra, ua):
    """Explainable rules. Returns UNKNOWN-shaped dict when nothing is distinctive."""
    tool = detect.guess_tool_signature(ua)
    sig = []
    if tool in HARNESS_BY_TOOL:
        harness, fam = HARNESS_BY_TOOL[tool]
        sig.append(f"User-Agent names {tool} (a claim, easy to fake)")
        conf = UA_CAP
    elif tool in GENERIC_CLIENTS:
        harness, fam, conf = "custom", "unknown", 0.3
        sig.append(f"Generic HTTP client ({tool}): an agent built on a library, harness unknown")
    else:
        return dict(UNKNOWN)
    if feat["n"] >= 6:
        if feat["burst_frac"] > 0.6:
            sig.append("Requests come in rapid bursts (tool-call batching, machine speed)")
        if feat["think_frac"] > 0.2:
            sig.append("Pauses of several seconds between steps (model thinking time)")
            conf = min(UA_CAP, conf + 0.05)
    return {"harness": harness, "model_family": fam, "confidence": round(conf, 2), "top_signals": sig[:5], "method": "heuristic"}


# ------------------------------------------------------------------ optional trained model
def load_model(path=None):
    path = path or os.environ.get("AGENTSNARE_ATTRIB_MODEL")
    if not path or not os.path.exists(path) or not os.path.exists(path + ".sha256"):
        return None
    raw = open(path, "rb").read()
    if hashlib.sha256(raw).hexdigest() != open(path + ".sha256").read().split()[0]:
        print("[agentsnare] attribution model hash mismatch: ignoring model")
        return None
    return pickle.loads(raw)  # nosec B301 - hash-pinned above


def _vec(feat, names=FEATURES):
    return [[float(feat[k]) for k in names]]


def predict(model, feat):
    """model = {"features", "harness": clf, "family": clf, "threshold", "version"}. -> attribution or None when unsure."""
    x = _vec(feat, model["features"])
    out, probs = {}, []
    for head, key in (("harness", "harness"), ("model_family", "family")):
        clf = model[key]
        p = clf.predict_proba(x)[0]
        i = int(p.argmax())
        out[head], probs = str(clf.classes_[i]), probs + [float(p[i])]
    conf = round(min(probs), 2)
    if conf < model.get("threshold", 0.6):
        return None
    return {**out, "confidence": conf, "top_signals": [f"Trained model {model.get('version', '?')} on timing and request-shape features"],
            "method": "model"}


_MODEL = {"loaded": False, "m": None}


def attribute(conn, sid, ua=None, force=False):
    """Compute (and cache in session_features) the attribution for a session."""
    row = conn.execute("SELECT attribution, attributed_at FROM session_features WHERE sid = ?", (sid,)).fetchone()
    if row and row["attribution"] and not force and time.time() - (row["attributed_at"] or 0) < 30:
        return json.loads(row["attribution"])
    if ua is None:
        s = conn.execute("SELECT ua FROM sessions WHERE sid = ?", (sid,)).fetchone()
        ua = s["ua"] if s else ""
    feat, extra = features(conn, sid)
    if not _MODEL["loaded"]:
        _MODEL.update(loaded=True, m=load_model())
    res = (predict(_MODEL["m"], feat) if _MODEL["m"] else None) or heuristic(feat, extra, ua)
    conn.execute("INSERT INTO session_features (sid, attribution, attributed_at) VALUES (?, ?, ?) "
                 "ON CONFLICT(sid) DO UPDATE SET attribution = excluded.attribution, attributed_at = excluded.attributed_at",
                 (sid, json.dumps(res), time.time()))
    return res


def demo():
    f = {"n": 20, "gap_p50": 0.1, "gap_p90": 3.0, "burst_frac": 0.7, "think_frac": 0.25, "distinct_paths": 15, "repeat_frac": 0.2,
         "post_frac": 0.0, "depth_mean": 2.0, "header_count": 6}
    a = heuristic(f, {}, "claude-code/1.0 (cli)")
    assert (a["harness"], a["model_family"]) == ("claude-code", "claude") and a["confidence"] <= UA_CAP and len(a["top_signals"]) == 3, a
    assert heuristic(f, {}, "Mozilla/5.0 Chrome/120")["harness"] == "unknown"  # a browser UA says nothing about an agent
    assert heuristic(f, {}, "python-requests/2.31")["confidence"] < 0.5
    h = header_signature([("Host", "x"), ("User-Agent", "u"), ("Accept", "*/*")])
    assert h["order"] == ["host", "user-agent", "accept"] and len(h["hash"]) == 16
    print("attrib ok")


if __name__ == "__main__":
    demo()
