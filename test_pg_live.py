"""Live Postgres equivalence (Phase 2.3): the equivalence corpus run against a real Postgres must produce
the SAME state as SQLite (eval/golden/equiv.json). Skips unless a server is provided:
  AGENTSNARE_TEST_PG_DSN=postgresql://agentsnare:pw@127.0.0.1:5432/agentsnare_test python test_pg_live.py
(the database is wiped first: use a scratch DB.)"""
import json
import os
import sys

dsn = os.environ.get("AGENTSNARE_TEST_PG_DSN")
if not dsn:
    print("SKIP test_pg_live: set AGENTSNARE_TEST_PG_DSN to run against a real Postgres")
    sys.exit(0)

from app import store  # noqa: E402
from eval import equiv  # noqa: E402

c = store.connect(dsn)
for t in ("events", "sessions", "incidents", "secret_owners", "flags", "ip_policy", "policy_audit", "settings", "protected_sites"):
    c.execute(f"DELETE FROM {t}")
c.close()
store._schema = None
got = json.loads(json.dumps(equiv.run_corpus(db=dsn), sort_keys=True))
want = json.load(open("eval/golden/equiv.json"))
bad = [k for k in want if got[k] != want[k]]
assert not bad, f"Postgres differs from SQLite in: {bad}"
print("postgres == sqlite ok", {k: len(v) for k, v in got.items()})
