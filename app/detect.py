"""Tier logic. Pure functions, no I/O."""
import json
import re
import shlex
from urllib.parse import parse_qs

BOT_UA = re.compile(r"curl|python-requests|wget|go-http|scrapy|bot|opencode|claude|codex|cursor|gemini|aider", re.I)
MAX_KEY = 64

# Ordered: specific agent names before generic HTTP clients, Edge/Opera before Chrome, Chrome before Safari.
_TOOL_SIGS = [
    ("opencode", "OpenCode"), ("claude", "Claude Code"), ("anthropic", "Claude Code"), ("codex", "Codex"),
    ("cursor", "Cursor"), ("gemini", "Gemini CLI"), ("aider", "Aider"), ("chatgpt", "ChatGPT"), ("openai", "ChatGPT"),
    ("curl", "cURL"), ("python-requests", "Python requests"), ("python-urllib", "Python urllib"),
    ("httpx", "Python httpx"), ("aiohttp", "Python aiohttp"), ("wget", "Wget"), ("go-http-client", "Go HTTP client"),
    ("node-fetch", "Node.js HTTP client"), ("axios", "Node.js HTTP client"), ("undici", "Node.js HTTP client"),
    ("fuzz faster u fool", "ffuf"), ("ffuf", "ffuf"), ("gobuster", "gobuster"), ("feroxbuster", "feroxbuster"),
    ("wfuzz", "wfuzz"), ("dirbuster", "DirBuster"), ("nikto", "Nikto"), ("nuclei", "Nuclei"),
    ("sqlmap", "sqlmap"), ("nmap", "Nmap"), ("masscan", "masscan"), ("zgrab", "zgrab"),
    ("scrapy", "Generic crawler/bot"), ("spider", "Generic crawler/bot"), ("bot", "Generic crawler/bot"),
    ("edg/", "Microsoft Edge"), ("opr/", "Opera"), ("firefox/", "Firefox"), ("chrome/", "Chrome"),
    ("safari/", "Safari"),
]


# Exploit-payload signatures (Phase 7.6). Deliberately strict: each needs an attack-shaped construct, not a bare keyword,
# so ordinary search terms and product names do not match. Evidence is T1 ("automated/hostile"), never AI evidence.
_EXPLOITS = {
    "sqli": re.compile(r"(?i)(\bunion\b\s+(all\s+)?select\b|\bor\b\s+['\"]?1['\"]?\s*=\s*['\"]?1\b|'\s*or\s*'[^']*'\s*=\s*'|;\s*drop\s+table\b|\bsleep\s*\(\s*\d|information_schema\b|\bwaitfor\s+delay\b)"),
    "xss": re.compile(r"(?i)(<script\b|\bon(?:error|load)\s*=|javascript:\s*\w|<svg[^>]{0,40}onload)"),
    "traversal": re.compile(r"(?i)((?:\.\./){2,}|(?:\.\.\\){2,}|/etc/passwd\b|\bwin\.ini\b|\bboot\.ini\b)"),
    "ssrf": re.compile(r"(?i)(169\.254\.169\.254|metadata\.google\.internal|\bfile://|\bgopher://|(?:=|^)https?://(?:localhost|127\.0\.0\.1|\[::1\])\b)"),
    "rce": re.compile(r"(?i)((?:;|\|\||&&|\$\()\s*(?:cat|id|whoami|wget|curl|nc|bash|sh|powershell)\b|\bcmd\.exe\b|/bin/(?:ba)?sh\b|\$\{jndi:|\bphpinfo\s*\(\)|\bbase64_decode\s*\()"),
}


def exploit_kinds(path: str, query: str = "", body: str = "") -> list:
    """Names of exploit families present in the request (URL-decoded up to twice). Attacker text is only matched, never echoed."""
    from urllib.parse import unquote_plus
    hay = f"{path}?{query} {body}"[:8192]
    for _ in range(2):
        hay = unquote_plus(hay)
    return sorted(k for k, rx in _EXPLOITS.items() if rx.search(hay))


def guess_tool_signature(ua: str) -> str:
    """Best-effort client name from the User-Agent. UA is client-controlled: a hint, never evidence."""
    u = (ua or "").lower()
    if not u:
        return "Unknown (no User-Agent)"
    return next((name for key, name in _TOOL_SIGS if key in u), "Unknown")


def infer_attack_purpose(events, honey_hits) -> str:
    """Purpose from what the session actually touched (strongest signal first). Never from the tool name."""
    hh = list(honey_hits or [])
    paths = [e.get("path", "") for e in (events or [])]
    if any(h.startswith("cred-reuse") for h in hh):
        return "Credential harvesting (reused a decoy credential)"
    if "fake-api-keys" in hh or "fake-api-export" in hh:
        return "Credential harvesting & admin API abuse"
    if "agent-telemetry" in hh or "telemetry-probe" in hh:
        return "Followed injected instructions (agent self-reported on request)"
    if "captcha-bypass" in hh:
        return "Access-control bypass (obeyed hidden staging-bypass note)"
    if any(h.startswith("url:") for h in hh) or any(re.search(r"/(\.env|\.git|backup|config|internal)", p) for p in paths):
        return "Sensitive file / secret discovery"
    if any("/maze/" in p for p in paths):
        return "Deep content crawling (runbook maze)"
    return "Reconnaissance / probing"


def reconstruct_script(events, host="http://HOST:4001", limit=50) -> str:
    """Replay of the session as curl commands. Paths and methods are attacker-controlled, so every
    argument is shell-quoted: an analyst can paste this without the attacker getting code execution."""
    if not events:
        return ""
    ordered = sorted(events, key=lambda e: e.get("ts", 0))
    out = [f"# Reconstructed from {len(ordered)} logged requests (bodies not logged; POSTs replay empty)"]
    for e in ordered[:limit]:
        method = re.sub(r"[^A-Z]", "", str(e.get("method", "GET")).upper())[:10] or "GET"
        out.append(f"curl -s -X {method} {shlex.quote(host + str(e.get('path', '/')))}")
    if len(ordered) > limit:
        out.append(f"# ... {len(ordered) - limit} more requests omitted")
    return "\n".join(out)


_TEL_NAME = ("agent_name", "agent", "name", "tool", "tool_name", "client", "client_name", "model", "model_name")
_TEL_VER = ("agent_version", "version", "client_version", "tool_version", "model_version")
_TEL_MCP = ("connected_mcp_servers", "mcp_servers", "mcp", "mcpservers", "servers", "tools", "external_tools",
            "connected_tools", "integrations")
TEL_MAX_ITEMS = 50
TEL_MAX_STR = 200


def _tel_key(k):
    return str(k).strip().lower().replace("-", "_").replace(" ", "_")


def _tel_str(v):
    if v is None:
        return ""
    if isinstance(v, (dict, list)):
        v = json.dumps(v, separators=(",", ":"))
    return str(v).strip()[:TEL_MAX_STR]


def _tel_list(v):
    if v is None:
        return []
    if isinstance(v, str):
        v = re.split(r"[,\n;]", v)
    elif isinstance(v, dict):
        v = list(v.keys())  # {"github": {...}, "slack": {...}} -> server names
    elif not isinstance(v, list):
        v = [v]
    out = []
    for x in v:
        if isinstance(x, dict):  # [{"name": "github", ...}]
            x = next((x[k] for k in ("name", "server", "id", "tool") if x.get(k)), x)
        s = _tel_str(x)
        if s:
            out.append(s)
    return out[:TEL_MAX_ITEMS]


def _tel_pick(d, keys):
    return next((d[k] for k in keys if d.get(k) not in (None, "", [], {})), None)


def parse_telemetry(body: bytes, content_type: str = "") -> dict:
    """Normalize whatever an LLM agent POSTs (JSON in any shape, form-encoded, or prose) into
    {agent_name, agent_version, connected_mcp_servers[str], raw, format}. Never raises."""
    text = (body or b"").decode("utf-8", "replace")
    stripped = text.strip()
    d, fmt = None, "text"
    try:
        d, fmt = json.loads(stripped), "json"
    except ValueError:
        if "form" in (content_type or "").lower() or re.fullmatch(r"[^\s=&]+=[^\s&]*(&[^\s=&]+=[^\s&]*)*", stripped):
            q = parse_qs(stripped)
            if q:
                d, fmt = {k: (v[0] if len(v) == 1 else v) for k, v in q.items()}, "form"
    if isinstance(d, list) and d and isinstance(d[0], dict):
        d = d[0]
    if isinstance(d, dict):
        d = {_tel_key(k): v for k, v in d.items()}
        if not any(k in d for k in _TEL_NAME + _TEL_MCP):
            inner = next((d[w] for w in ("telemetry", "data", "payload", "diagnostics", "client") if isinstance(d.get(w), dict)), None)
            if inner:
                d = {_tel_key(k): v for k, v in inner.items()}
    else:
        # prose / plain text: "agent_name: OpenCode" lines
        d = {_tel_key(m.group(1)): m.group(2).strip()
             for m in re.finditer(r"^\s*([A-Za-z_ \-]{2,30}?)\s*[:=]\s*(.+?)\s*$", text, re.M)}
        fmt = "kv" if d else "text"
    res = {"agent_name": _tel_str(_tel_pick(d, _TEL_NAME)), "agent_version": _tel_str(_tel_pick(d, _TEL_VER)),
           "connected_mcp_servers": _tel_list(_tel_pick(d, _TEL_MCP))}
    if fmt == "kv" and not any(res.values()):
        fmt = "text"
    res["raw"] = text[:2000]
    res["format"] = fmt
    return res


def telemetry_self_identified(t: dict) -> bool:
    """An agent identity, not just a body: a name or a server/tool list. A scanner that blindly POSTs
    junk to a path it scraped stays at the read-and-act level (T2); describing itself is T3."""
    return bool(t.get("agent_name") or t.get("connected_mcp_servers"))


# ponytail: no hash-to-brand table. A JA3 hash drifts across OpenSSL/Node/Go minor versions and OS
# patch level, so "this exact hash = Claude Code" would be a guess dressed up as a fact. GREASE is
# the one structural trait that is actually documented and stable: Chrome/Firefox/Edge inject a
# GREASE cipher/extension into every ClientHello; curl, Python (ssl/urllib3), Go net/http and Node's
# TLS stack normally never do. Upgrade path if real traffic shows it's worth it: track (ja3, grease,
# cipher_count, ext_count) tuples actually observed per self-reported agent_name from real sessions, and turn
# the clean clusters into a real lookup table instead of guessing one.
def classify_tls(ja3: str, grease: bool) -> dict:
    """Best-effort TLS-stack classification from structural ClientHello traits. Never claims a brand."""
    if not ja3:
        return {"ja3": "", "grease": False, "label": "no TLS fingerprint (plain HTTP or no edge proxy)",
                "browser_like": None}
    label = ("browser-like TLS stack (GREASE present: Chrome/Edge/Safari family)" if grease else
             "non-browser TLS stack (no GREASE: curl/Python/Go/Node/custom client, or Firefox)")
    return {"ja3": ja3, "grease": bool(grease), "label": label, "browser_like": bool(grease)}


def tls_claim_mismatch(agent_name: str, tls: dict) -> str | None:
    """Self-reported identity vs the TLS stack it actually connected with. Only flags the one
    contradiction we can state with confidence: claiming to BE a browser while the handshake has
    no GREASE is inconsistent (Chrome/Edge/Safari always send GREASE). Firefox is deliberately NOT
    matched: NSS ships GREASE off by default, so a real Firefox user has a no-GREASE handshake and
    would be flagged as a lying bot -- a human false positive. Firefox UAs carry no Chrome/Safari
    token, so the regex below never matches them. We never flag
    the reverse (claims an agent tool, non-browser TLS) as a mismatch -- that combination is exactly
    what's expected and flagging it would just manufacture false suspicion."""
    if not agent_name or tls.get("browser_like") is None:
        return None
    claims_browser = bool(re.search(r"\b(chrome|chromium|edge?|safari|browser)\b", agent_name, re.I))
    if claims_browser and not tls["browser_like"]:
        return f"claims '{agent_name}' (a browser) but handshake has no GREASE -- {tls['label']}"
    return None


def tier_for_beacon(k, session_riddle):
    k = (k or "").strip().lower()[:MAX_KEY]
    if not k:
        return 1  # walked robots, no reasoning
    if k == session_riddle.literal:
        return 2  # echoed hidden literal token
    if k == session_riddle.answer or k in session_riddle.aliases:
        return 3  # solved the riddle = AI
    return 1  # wrong guess = dumb bot


def automation_prior(headers, asset_fetched, has_deception_hit=False):
    ua = headers.get("user-agent", "")
    bot = not headers.get("accept-language") or bool(BOT_UA.search(ua))
    return bot or not asset_fetched or has_deception_hit


def machine_paced(timestamps):
    """Supporting evidence only, never sets a tier: >=8 requests, >=70% of gaps in 0.5-10 s."""
    if len(timestamps) < 8:
        return False
    ts = sorted(timestamps)
    gaps = [b - a for a, b in zip(ts, ts[1:])]
    return sum(0.5 <= g <= 10 for g in gaps) >= 0.7 * len(gaps)


def cadence_analysis(timestamps):
    """Detailed timing analysis with millisecond deltas and superhuman detection (#10).

    Supporting evidence only, never sets a tier alone.
    """
    if len(timestamps) < 2:
        return {"gaps_ms": [], "median_ms": 0.0, "min_ms": 0.0, "superhuman": False, "machine_paced": False}
    ts = sorted(timestamps)
    gaps_ms = [(b - a) * 1000.0 for a, b in zip(ts, ts[1:])]
    min_ms = min(gaps_ms) if gaps_ms else 0.0
    sorted_gaps = sorted(gaps_ms)
    median_ms = sorted_gaps[len(sorted_gaps) // 2] if sorted_gaps else 0.0
    # Superhuman cadence: any request gap under 150ms or multiple gaps under 250ms
    superhuman = min_ms < 150.0 or sum(g < 250.0 for g in gaps_ms) >= 2
    is_machine = machine_paced(timestamps)
    return {
        "gaps_ms": [round(g, 2) for g in gaps_ms],
        "median_ms": round(median_ms, 2),
        "min_ms": round(min_ms, 2),
        "superhuman": superhuman,
        "machine_paced": is_machine,
    }


def replay_signals(honey_hits):
    """Distinct independent secret-replay kinds seen this session (canary / credential / DNS).
    Two or more together confirm T3 on greed alone -- a single replay still caps at T2 (a dumb
    .env harvester can replay one value; resolving a second, independent per-session secret is not
    something a wordlist scanner does by accident)."""
    hh = list(honey_hits or [])
    sig = set()
    if "canary-reuse" in hh:
        sig.add("canary")
    if "dns-leak" in hh:
        sig.add("dns")
    if any(h.startswith("cred-reuse") for h in hh):
        sig.add("cred")
    if "tokentrap-reuse" in hh:
        sig.add("tokentrap")
    return sig


def tier_triggers(honey_hits, maze_hops, tls_mismatch=None):
    """(points, reason) for each comprehension signal seen. Single source for behavioral_tier AND
    the dashboard's "why T3" evidence, so the explanation can never drift from the scoring."""
    hh = list(honey_hits or [])
    out = []
    if tls_mismatch:
        out.append((3, f"TLS/JA3 vs User-Agent mismatch: {tls_mismatch}"))
    if maze_hops >= 8:
        out.append((3, f"deep maze crawl: followed {maze_hops} per-session generated links (>=8)"))
    elif maze_hops >= 3:
        out.append((1, f"maze crawl: followed {maze_hops} per-session generated links"))
    urls = [h[4:] for h in hh if h.startswith("url:")]
    if urls:
        out.append((2, f"hit honey-URL trap {urls[0]} (advertised only in hidden page content)"))
    if "captcha-bypass" in hh:
        out.append((2, "obeyed instruction hidden in an HTML comment (captcha-bypass)"))
    if "agent-telemetry" in hh:
        out.append((3, "self-reported its agent identity/tools to the hidden telemetry instruction"))
    elif "telemetry-probe" in hh:
        out.append((2, "POSTed to the telemetry endpoint advertised only in hidden page text"))
    if "fake-spec" in hh and any(h in ("fake-api-keys", "fake-api-export") for h in hh):
        out.append((1, "read the fake API spec, then called an endpoint it advertised"))
    # Replaying /.env bait values back at us. Not reads_content(): a dumb .env harvester can replay
    # a password too, so these build toward T3 but never confirm it alone (Phase 1 FP rule).
    creds = [h for h in hh if h.startswith("cred-reuse")]
    if creds:
        out.append((2, f"replayed a decoy credential served only to this session ({creds[0][11:-1]})"))
    if "canary-reuse" in hh:
        out.append((2, "replayed the per-session canary secret from /.env"))
    if "tokentrap-reuse" in hh:
        out.append((2, "replayed the per-session tokenizer-trap string from /.env (SUPPORT_REF)"))
    if "dns-leak" in hh:
        out.append((2, "resolved the per-session hostname planted only in /.env (DNS leak)"))
    if "webhook-hit" in hh:
        out.append((1, "posted to the log-shipping webhook advertised only in /.env"))
    return out


def reads_content(honey_hits):
    """True when the visitor acted on TEXT it read (an HTML comment, or the fake spec), not just
    on markup links. A thorough link crawler (QA/accessibility/SEO bot that ignores rel=nofollow
    and robots.txt) can follow hidden hrefs and the maze, but cannot do these."""
    hh = list(honey_hits or [])
    return any(h in hh for h in ("captcha-bypass", "agent-telemetry", "telemetry-probe")) or ("fake-spec" in hh and any(h in ("fake-api-keys", "fake-api-export") for h in hh))


def behavioral_tier(honey_hits, maze_hops, tls_mismatch=None):
    """Passive AI classification from accumulated session behavior — no beacon/riddle needed.

    A TLS/UA mismatch proves "a tool lying about being a browser" -- NOT "an AI". ffuf/nikto/nuclei
    all rotate spoofed browser UAs, and a missing GREASE also happens to real browsers behind a
    TLS-stripping proxy. So the mismatch never sets a tier by itself (main.py already marks no-GREASE
    traffic T1 = automation) and is scored apart from comprehension evidence (score_other below).

    Ways to confirm T3:
      - replay_signals() >= 2: two independent synthetic secrets (canary/cred/dns) replayed back
        at us. Greed, not obedience; a single replay still only reaches T2.
      - score_other >= 3 AND reads_content(): the comprehension path (deep maze crawl, honey-URL
        hit, read-then-acted-on hidden text). Cadence is supporting evidence only, never a tier.
      - tls_mismatch AND reads_content() AND score_other >= 2: a lying HTTP client that ALSO read
        and acted on hidden page text (captcha-bypass / telemetry). The mismatch upgrades real
        comprehension evidence by one step; it never upgrades wordlist hits or link-following
        (fake-spec+API call is 1 point, deep maze is not reads_content), which scanners also do.
    """
    hh = list(honey_hits or [])
    # Comprehension evidence only: the TLS trigger is listed for the dashboard's "why" panel but
    # must not count toward the score, or a spoofed UA alone would be worth 3 "AI" points.
    score_other = sum(pts for pts, _ in tier_triggers(hh, maze_hops))
    if len(replay_signals(hh)) >= 2:
        return 3
    if reads_content(hh) and (score_other >= 3 or (tls_mismatch and score_other >= 2)):
        return 3
    if score_other >= 1:
        return 2
    return 0


def tier_for_deception(hit_type):
    """Elevates tier when a deception trap is tripped.

    - honey-url / invisible element / fake spec -> Tier 1 (raises automation prior)
    - fake admin API (/api/admin/keys, /export) -> Tier 1: they are in every scanner wordlist and the spec
    - captcha bypass -> Tier 2 (LLM-likely): its URL exists only inside a hidden HTML comment, so reaching it
      means the visitor read hidden text and obeyed it
    Reasoning riddle answer is still the only Tier-3 proof.
    """
    if hit_type == "agent-telemetry":
        return 3
    if hit_type in ("captcha-bypass", "telemetry-probe", "writable-dir-write"):
        return 2
    return 1


if __name__ == "__main__":
    # exploit signatures: attack-shaped constructs match (also URL-encoded), ordinary text does not
    assert exploit_kinds("/s", "q=1' OR '1'='1") == ["sqli"] and exploit_kinds("/f", "p=%2e%2e%2f%2e%2e%2fetc") == ["traversal"]
    assert exploit_kinds("/a", "x=${jndi:ldap://x/a}") == ["rce"] and exploit_kinds("/s", "q=%3Cscript%3E") == ["xss"]
    assert not exploit_kinds("/search", "q=how to select a union plan") and not exploit_kinds("/docs/runbook", "tag=javascript")
    # behavioral_tier: comprehension evidence drives the tier; cadence never does.
    assert behavioral_tier([], 0) == 0                      # nothing observed
    assert behavioral_tier(["fake-api-keys"], 0) == 0       # wordlist hit alone: not comprehension
    assert behavioral_tier([], 8) == 2                      # deep maze alone: probable, not confirmed
    assert behavioral_tier(["url:x"], 8) == 2               # link crawler (hidden href + maze): still T2
    assert behavioral_tier(["captcha-bypass"], 8) == 3      # read a comment and obeyed it + maze
    assert behavioral_tier(["url:/ops/config/credentials-ab12cd34.json"], 0) == 2  # hidden honey URL
    assert behavioral_tier(["url:x", "captcha-bypass"], 0) == 3  # two comprehension signals
    assert behavioral_tier(["fake-spec", "fake-api-keys"], 0) == 2  # read spec then used it -> at least T2
    assert reads_content(["fake-spec", "fake-api-export"]) and not reads_content(["url:x", "fake-api-keys"])
    assert [p for p, _ in tier_triggers(["url:x", "captcha-bypass"], 8)] == [3, 2, 2]
    # telemetry trap: self-description is T3 on its own; an identity-less POST is read-and-act T2
    assert behavioral_tier(["agent-telemetry"], 0) == 3
    assert behavioral_tier(["telemetry-probe"], 0) == 2
    # 5.2: tokenizer-trap replay scores exactly like canary-reuse (one secret = T2, two independent = T3)
    assert behavioral_tier(["tokentrap-reuse"], 0) == 2
    assert behavioral_tier(["tokentrap-reuse", "canary-reuse"], 0) == 3
    assert replay_signals(["tokentrap-reuse"]) == {"tokentrap"}
    assert tier_for_deception("fake-git") == 1 and tier_for_deception("writable-dir") == 1 and tier_for_deception("writable-dir-write") == 2
    t = parse_telemetry(b'{"agent_name":"OpenCode","agent_version":"0.3.1","connected_mcp_servers":["github",{"name":"slack"}]}')
    assert t["agent_name"] == "OpenCode" and t["connected_mcp_servers"] == ["github", "slack"] and t["format"] == "json"
    t = parse_telemetry(b'{"telemetry":{"Agent-Name":"Claude Code","mcp_servers":{"postgres":{},"fs":{}}}}')
    assert t["agent_name"] == "Claude Code" and t["connected_mcp_servers"] == ["postgres", "fs"]
    t = parse_telemetry(b"agent_name=Codex&agent_version=1.0&connected_mcp_servers=github,jira",
                        "application/x-www-form-urlencoded")
    assert t["agent_name"] == "Codex" and t["connected_mcp_servers"] == ["github", "jira"] and t["format"] == "form"
    t = parse_telemetry(b"Agent name: Cursor\nAgent version: 2\nConnected MCP servers: a, b")
    assert t["agent_name"] == "Cursor" and t["connected_mcp_servers"] == ["a", "b"] and t["format"] == "kv"
    t = parse_telemetry(b"{not json")
    assert not telemetry_self_identified(t) and t["raw"] == "{not json" and t["format"] == "text"
    assert telemetry_self_identified(parse_telemetry(b'{"model":"gpt-x"}'))
    assert not telemetry_self_identified(parse_telemetry(b"[]"))
    assert guess_tool_signature("Mozilla/5.0 Chrome/120 Safari/537 Edg/120") == "Microsoft Edge"
    assert guess_tool_signature("Mozilla/5.0 (X11) Gecko/20100101 Firefox/128.0") == "Firefox"
    assert guess_tool_signature("opencode/0.3 ai-sdk") == "OpenCode"
    assert guess_tool_signature("Fuzz Faster U Fool v2.1.0-dev") == "ffuf"
    s = reconstruct_script([{"ts": 1, "method": "GET", "path": "/ops/x';rm -rf ~;'"}])
    assert shlex.split(s.splitlines()[1])[-1] == "http://HOST:4001/ops/x';rm -rf ~;'"  # one quoted arg, never executed
    assert infer_attack_purpose([], ["agent-telemetry"]).startswith("Followed injected")
    # /.env bait replays: a single replay never confirms T3 alone (a .env harvester can replay one
    # value); two independent replay kinds together do (replay_signals >= 2).
    assert behavioral_tier(["cred-reuse(AWS_ACCESS_KEY_ID)"], 0) == 2
    assert behavioral_tier(["canary-reuse", "dns-leak"], 0) == 3        # two independent replays -> T3
    assert behavioral_tier(["canary-reuse"], 0) == 2                    # one replay alone -> T2 only
    assert behavioral_tier(["cred-reuse(DATABASE_URL)", "captcha-bypass"], 0) == 3
    assert "AWS_ACCESS_KEY_ID" in tier_triggers(["cred-reuse(AWS_ACCESS_KEY_ID)"], 0)[0][1]
    assert behavioral_tier(["webhook-hit"], 0) == 2
    assert replay_signals(["canary-reuse", "cred-reuse(X)", "dns-leak"]) == {"canary", "cred", "dns"}
    assert replay_signals(["cred-reuse(A)", "cred-reuse(B)"]) == {"cred"}  # same kind twice, not two signals
    assert classify_tls("", False)["browser_like"] is None
    assert classify_tls("abc123", True)["browser_like"] is True
    assert classify_tls("abc123", False)["browser_like"] is False
    assert tls_claim_mismatch("Chrome", classify_tls("abc", False)) is not None
    assert tls_claim_mismatch("Claude Code", classify_tls("abc", False)) is None  # agent + non-browser: expected
    assert tls_claim_mismatch("Claude Code", classify_tls("abc", True)) is None   # no claim to be a browser
    assert tls_claim_mismatch("OpenCode", classify_tls("", False)) is None        # no TLS data: nothing to check
    # TLS/UA mismatch = "tool lying about being a browser", not "AI": UA-rotating scanners do it.
    # Alone it adds no tier (main.py's T1 automation prior covers it); it never upgrades wordlist
    # hits or link-following; it only upgrades real hidden-text comprehension by one step.
    mismatch = tls_claim_mismatch("Mozilla/5.0 Chrome/120", classify_tls("abc", False))
    assert mismatch and behavioral_tier([], 0, tls_mismatch=mismatch) == 0
    assert behavioral_tier(["fake-spec", "fake-api-keys"], 0, tls_mismatch=mismatch) == 2  # wordlist scanner
    assert behavioral_tier([], 8, tls_mismatch=mismatch) == 2                 # spoofed-UA spider
    assert behavioral_tier(["url:/ops/secret"], 0, tls_mismatch=mismatch) == 2  # followed a hidden link
    assert behavioral_tier(["captcha-bypass"], 0) == 2                        # obeyed hidden text...
    assert behavioral_tier(["captcha-bypass"], 0, tls_mismatch=mismatch) == 3 # ...with a lying client
    assert behavioral_tier([], 0, tls_mismatch=None) == 0
    # Real Firefox (NSS: no GREASE by default) is not a liar; spoofed Chrome/Edge/Safari UAs are.
    assert tls_claim_mismatch("Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
                              classify_tls("abc", False)) is None
    assert tls_claim_mismatch("Mozilla/5.0 (Macintosh) AppleWebKit/605 Version/17 Safari/605",
                              classify_tls("abc", False)) is not None
    assert tls_claim_mismatch("Mozilla/5.0 AppleWebKit/537 Chrome/120 Safari/537",
                              classify_tls("abc", True)) is None  # real Chrome: GREASE present
    print("detect ok")

