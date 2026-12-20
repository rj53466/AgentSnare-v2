"""Phase 2.3 check without a Postgres server: every SQL statement the app can run (found statically in
app/*.py + the dashboard, and recorded dynamically while the equivalence corpus runs) is translated by
app/pgconn.py and parsed by PostgreSQL's real parser (pglast). The schema DDL is parsed too.
This proves SYNTAX, not behaviour: run `python test_pg_live.py` against a real server for that.   Run: python test_pg_sql.py"""
import ast
import glob
import os
import re

import pglast

from app import pgconn, store

SQL_START = re.compile(r"^\s*(SELECT|INSERT|UPDATE|DELETE|CREATE (TABLE|INDEX)|ALTER TABLE)\b", re.I)


def to_pg(sql):
    sql = pgconn.translate(sql, has_params=False)
    return re.sub(r"\?", "$1", sql)


def parse(sql, where):
    try:
        pglast.parse_sql(to_pg(sql))
    except pglast.parser.ParseError as e:
        raise AssertionError(f"{where}: Postgres rejects\n  {sql}\n  -> {e}")


# schema (multi-statement) after the Postgres type mapping
pglast.parse_sql(pgconn.pg_schema(store.SCHEMA))
print("ok   schema DDL parses as Postgres")

# static: string constants that look like SQL
seen = set()
for path in [p for p in glob.glob("app/*.py") if not p.endswith("pgconn.py")] + ["dashboard-react/server.py", "dashboard-react/auth_mfa.py"]:
    tree = ast.parse(open(path, encoding="utf-8").read())
    inner = {id(v) for n in ast.walk(tree) if isinstance(n, ast.JoinedStr) for v in n.values}  # pieces of f-strings
    for node in ast.walk(tree):
        if id(node) in inner:
            continue
        text = None
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            text = node.value
        elif isinstance(node, ast.JoinedStr):  # f-strings: blank the {expressions}
            text = "".join(p.value if isinstance(p, ast.Constant) else "1" for p in node.values)
        if text and SQL_START.match(text) and len(text) > 25 and text not in seen and not re.search(r"ADD COLUMN( IF NOT EXISTS)?\s*1?\s*$", text):
            seen.add(text)
    # adjacent literals are folded by the parser, so multi-line queries arrive whole
for sql in sorted(seen):
    parse(sql, "static")
print(f"ok   {len(seen)} static SQL statements parse as Postgres")

# dynamic: everything the engine/store actually executes under the equivalence corpus
recorded = set()


class Rec:
    def __init__(self, c):
        self._c = c

    def execute(self, sql, *a):
        recorded.add(sql)
        return self._c.execute(sql, *a)

    def __getattr__(self, n):
        return getattr(self._c, n)


_connect = store.connect
store.connect = lambda *a, **k: Rec(_connect(*a, **k))
from eval import equiv  # noqa: E402
os.environ["AGENTSNARE_FLAG_SIEM_WEBHOOK"] = "0"
equiv.run_corpus()
store.connect = _connect
for sql in sorted(recorded):
    if SQL_START.match(sql) and "executescript" not in sql:
        parse(sql, "dynamic")
print(f"ok   {len(recorded)} statements recorded under the corpus parse as Postgres")
print("pg sql ok")
