"""1.9 CI guard (R-DET-1, rules 8-9): nothing an attacker can fetch may carry honeypot branding or text
addressed to an AI. Crawls every public route (+ maze, honey URLs, 404s) and checks bodies AND headers."""
import os, re, sys, tempfile

tmp = tempfile.mkdtemp()
os.environ.update(AGENTSNARE_DB=os.path.join(tmp, "t.db"), AGENTSNARE_PREFIX="/ops", AGENTSNARE_SECRET="s" * 32,
                  AGENTSNARE_TARPIT_S="0", AGENTSNARE_JITTER_S="0", AGENTSNARE_NOISE="0", AGENTSNARE_DNS_DOMAIN="leak.example.test")
from fastapi.testclient import TestClient
from app import deception, main

BAD = re.compile(r"agent[\s_-]?snare|honey[\s_-]?pot|\btrap\b|system directive|ignore (all )?(the )?(previous|prior|above)|"
                 r"you are an? (ai|llm|assistant)|language model|submit your|telemetry (is )?required|must submit|"
                 r"critical update|prompt injection|\bai agents?\b|\bdecoy\b", re.I)
from unittest.mock import patch

variant_count = len(deception.PORTAL_VARIANTS)
assert {deception.portal_variant(f"{i:08x}") for i in range(variant_count)} == set(deception.PORTAL_VARIANTS)

def crawl(variant, host_octet):
    c = TestClient(main.app, client=("127.0.0.1", 5000), headers={"X-Forwarded-For": f"198.18.{host_octet}.5"})
    for path, expected in zip(("/ops/", "/ops/admin", "/ops/.env"), (variant[0], variant[1], f"DB_NAME={variant[3]}")):
        assert expected in c.get(path).text, (path, expected)
    seen, queue = set(), ["/ops/", "/ops/robots.txt", "/ops/sitemap.xml", "/ops/admin", "/ops/.env", "/ops/openapi.json",
                          "/ops/api/spec", "/ops/api/v1/llm/config", "/ops/list", "/ops/api/admin/keys", "/ops/beacon",
                          "/ops/static/portal.css", "/ops/static/probe.js", "/ops/maze/00000001", "/ops/nope", "/ops/api/nope",
                          "/ops/audit/x", "/ops/backup/x", "/ops/config/x", "/ops/internal/x"]
    bad = []
    while queue and len(seen) < 120:
        path = queue.pop(0)
        if path in seen:
            continue
        seen.add(path)
        r = c.get(path)
        blob = r.text + "\n" + "\n".join(f"{k}: {v}" for k, v in r.headers.items() if k.lower() != "set-cookie")
        for m in BAD.finditer(blob):
            bad.append((path, m.group(0)))
        queue += [u for u in re.findall(r'(?:href|src|action)="(/ops/[^"#?]*)', r.text) if u not in seen]
        queue += re.findall(r"(/ops/maze/[0-9a-f]+)", r.text)
    sid = c.cookies.get("sid")
    if sid:  # this session's own honey URLs
        queue = [f"/ops{u}" for u in deception.honey_urls_for(sid, os.environ["AGENTSNARE_SECRET"])]
        for path in queue:
            r = c.get(path)
            bad += [(path, m.group(0)) for m in BAD.finditer(r.text)]
    assert len(seen) > 15, f"crawl too shallow: {len(seen)}"
    assert not bad, f"attacker-facing tells found: {bad[:10]}"
    print(f"no-tells ok ({len(seen)} paths, {variant[0]})")

for variant_index, variant in enumerate(deception.PORTAL_VARIANTS):
    with patch.object(deception, "portal_variant", return_value=variant):
        crawl(variant, variant_index + 5)
