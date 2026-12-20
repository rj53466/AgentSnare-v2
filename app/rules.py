"""Alert rules (Phase 3.2). A rule routes an event to outputs when ALL its `when` conditions hold
(a list value means "any of"), optionally overriding severity / adding a tag, throttled per incident, IP or rule.

  rule = {"id", "name", "enabled", "when": {...}, "then": {"outputs": [ids] | "all", "severity_override": n, "tag": s},
          "throttle": {"per": "incident"|"ip"|"rule", "window_s": n}}
  when keys: event_type[], tier_gte, confidence_gte, harness[], honeytoken_type[], severity_gte, src_cidr[], sensor_id[]
"""
import ipaddress
import time

WHEN_KEYS = {"event_type": list, "tier_gte": int, "confidence_gte": (int, float), "harness": list,
             "honeytoken_type": list, "severity_gte": int, "src_cidr": list, "sensor_id": list}
THROTTLE_PER = ("incident", "ip", "rule")
DEFAULT_RULE = {"id": "default-ai", "name": "Confirmed AI incidents -> every enabled output", "enabled": True,
                "when": {"severity_gte": 3}, "then": {"outputs": "all"}, "throttle": None}


def validate_rule(r):
    """Return a normalised copy or raise ValueError."""
    if not isinstance(r, dict):
        raise ValueError("rule must be an object")
    when, then, thr = r.get("when") or {}, r.get("then") or {}, r.get("throttle")
    if not isinstance(when, dict) or not isinstance(then, dict):
        raise ValueError("when/then must be objects")
    for k, v in when.items():
        if k not in WHEN_KEYS:
            raise ValueError(f"unknown condition {k!r}")
        if not isinstance(v, WHEN_KEYS[k]) or isinstance(v, bool):
            raise ValueError(f"condition {k!r} has the wrong type")
        if k == "src_cidr":
            for c in v:
                ipaddress.ip_network(str(c), strict=False)  # ValueError on garbage
    outs = then.get("outputs", "all")
    if outs != "all" and not (isinstance(outs, list) and all(isinstance(o, str) for o in outs)):
        raise ValueError("then.outputs must be 'all' or a list of output ids")
    so = then.get("severity_override")
    if so is not None and (not isinstance(so, int) or not 0 <= so <= 10):
        raise ValueError("severity_override must be 0-10")
    if thr is not None:
        if thr.get("per") not in THROTTLE_PER or not isinstance(thr.get("window_s"), int) or thr["window_s"] <= 0:
            raise ValueError("throttle needs per in incident|ip|rule and window_s > 0")
    name = str(r.get("name") or "").strip()
    if not name or len(name) > 120:
        raise ValueError("name required (max 120 chars)")
    return {"id": str(r.get("id") or ""), "name": name, "enabled": bool(r.get("enabled", True)), "when": when,
            "then": {"outputs": outs, **({"severity_override": so} if so is not None else {}),
                     **({"tag": str(then["tag"])[:60]} if then.get("tag") else {})},
            "throttle": thr}


def matches(rule, ev):
    w = rule.get("when") or {}
    conf = (ev.get("attribution") or {}).get("confidence")
    harness = (ev.get("attribution") or {}).get("harness")
    checks = (
        ("event_type" not in w or ev["event_type"] in w["event_type"]),
        ("tier_gte" not in w or ev["tier"] >= w["tier_gte"]),
        ("severity_gte" not in w or ev["severity"] >= w["severity_gte"]),
        ("confidence_gte" not in w or (conf is not None and conf >= w["confidence_gte"])),
        ("harness" not in w or harness in w["harness"]),
        ("honeytoken_type" not in w or bool(set(w["honeytoken_type"]) & set(ev.get("honeytoken_types") or []))),
        ("sensor_id" not in w or ev.get("sensor_id") in w["sensor_id"]),
        ("src_cidr" not in w or _ip_in(ev.get("src_ip"), w["src_cidr"])),
    )
    return all(checks)


def _ip_in(ip, cidrs):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in ipaddress.ip_network(c, strict=False) for c in cidrs)


class Throttle:
    """In-memory (process-local) last-fired table. ponytail: resets on restart, so one extra alert after a
    restart is possible; the per-incident SIEM dedupe in incidents.py is the durable guard."""

    def __init__(self, cap=50_000):
        self.last, self.cap = {}, cap

    def allow(self, rule, ev, now=None):
        thr = rule.get("throttle")
        if not thr:
            return True
        now = now or time.time()
        key = (rule["id"], {"incident": ev.get("incident_id") or ev.get("sid"), "ip": ev.get("src_ip"), "rule": ""}[thr["per"]])
        if now - self.last.get(key, -1e18) < thr["window_s"]:
            return False
        if len(self.last) >= self.cap:
            self.last.clear()
        self.last[key] = now
        return True


def route(rules, ev, throttle, now=None):
    """[(rule, event_for_that_rule)] for every enabled, matching, un-throttled rule."""
    out = []
    for r in rules:
        if r.get("enabled", True) and matches(r, ev) and throttle.allow(r, ev, now):
            e = dict(ev)
            if r["then"].get("severity_override") is not None:
                e["severity"] = r["then"]["severity_override"]
            if r["then"].get("tag"):
                e["tags"] = list(ev.get("tags") or []) + [r["then"]["tag"]]
            out.append((r, e))
    return out


if __name__ == "__main__":
    base = {"event_type": "AI_AGENT_DETECTED", "severity": 9, "tier": 3, "src_ip": "198.18.1.5", "sid": "s", "incident_id": "i1",
            "sensor_id": "s1", "honeytoken_types": ["canary", "credential"],
            "attribution": {"harness": "claude-code", "confidence": 0.9}}
    cases = [({"event_type": ["AI_AGENT_DETECTED", "X"]}, True), ({"event_type": ["INCIDENT_UPDATE"]}, False),
             ({"tier_gte": 3}, True), ({"tier_gte": 4}, False), ({"severity_gte": 9}, True), ({"severity_gte": 10}, False),
             ({"confidence_gte": 0.9}, True), ({"confidence_gte": 0.95}, False), ({"harness": ["codex", "claude-code"]}, True),
             ({"harness": ["codex"]}, False), ({"honeytoken_type": ["dns"]}, False), ({"honeytoken_type": ["dns", "canary"]}, True),
             ({"src_cidr": ["198.18.0.0/16"]}, True), ({"src_cidr": ["10.0.0.0/8"]}, False), ({"sensor_id": ["s1"]}, True),
             ({"sensor_id": ["s2"]}, False), ({"tier_gte": 3, "harness": ["codex"]}, False), ({}, True)]
    for when, want in cases:
        assert matches({"when": when}, base) is want, when
    assert not matches({"when": {"confidence_gte": 0.1}}, dict(base, attribution=None))      # no attribution: never matches
    for bad in ({"name": "x", "when": {"bogus": 1}}, {"name": "x", "when": {"tier_gte": "3"}}, {"name": "", "when": {}},
                {"name": "x", "when": {"src_cidr": ["nope"]}}, {"name": "x", "then": {"outputs": "some"}},
                {"name": "x", "throttle": {"per": "ip", "window_s": 0}}, {"name": "x", "then": {"severity_override": 11}}):
        try:
            validate_rule(bad)
            raise SystemExit(f"accepted {bad}")
        except ValueError:
            pass
    r = validate_rule({"id": "r", "name": "t", "when": {"tier_gte": 3}, "then": {"outputs": ["a"], "severity_override": 4, "tag": "vip"},
                       "throttle": {"per": "incident", "window_s": 60}})
    th = Throttle()
    (rr, e), = route([r], base, th, now=1000)
    assert e["severity"] == 4 and e["tags"] == ["vip"] and base["severity"] == 9
    assert route([r], base, th, now=1030) == [] and route([r], dict(base, incident_id="i2"), th, now=1030)   # per incident
    assert route([r], base, th, now=1061)                                                                    # window over
    assert route([dict(r, enabled=False)], base, Throttle(), now=1) == []
    print("rules ok")
