#!/bin/sh
# Every Python check in the repo (Phase 0-2). Used by CI.
# Needs: pip install -r requirements.txt httpx fakeredis pglast scikit-learn
set -eu
for m in detect flags riddle dnsleak incidents settings events eventq pgconn rules attrib analyst export breadcrumbs; do python -m "app.$m"; done
for t in test_no_tells test_catchall test_orbital_ingest test_auth_cookie test_siem_settings test_maze_variety \
         test_protected_sites test_outputs test_outputs_api test_attrib test_analyst test_exploit test_equivalence test_pg_sql test_proxy_protocol test_pg_live test_containment; do
  echo "== $t"; python "$t.py"
done
python ja3_proxy.py demo
echo "ALL PYTHON CHECKS PASSED"
