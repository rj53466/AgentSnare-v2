"""Postgres backend for the store (Phase 2.3). The Store interface is the DB-API surface the app already
uses -- conn.execute(sql, params) -> cursor with fetchone/fetchall/rowcount, rows readable as row["col"],
row[0] and dict(row) -- so every function in store.py / incidents.py / settings.py / protected_sites.py and the
dashboard runs unchanged on SQLite or Postgres. This adapter translates the few SQLite-isms:

  ?                      -> %s            MAX(a, b) / MIN(a, b)  -> GREATEST / LEAST
  x IS ?                 -> IS NOT DISTINCT FROM %s               GROUP_CONCAT(x) -> string_agg(x, ',')
  literal %              -> %%            bool params            -> int (integer flag columns)

Select it with AGENTSNARE_DB=postgresql://user:pass@host/db. Schema is created on first connect.
ponytail: one connection per store.connect() call (the dashboard opens one per request); put pgbouncer
or a pool here if that shows up in the dashboard's latency.
"""
import re

_TRANSLATE = (
    (re.compile(r"\bMAX\(([^()]*,[^()]*)\)", re.I), r"GREATEST(\1)"),
    (re.compile(r"\bMIN\(([^()]*,[^()]*)\)", re.I), r"LEAST(\1)"),
    (re.compile(r"\bGROUP_CONCAT\(([^()]*)\)", re.I), r"string_agg(\1, ',')"),
    (re.compile(r"\bIS\s+\?", re.I), "IS NOT DISTINCT FROM ?"),
)
_schema_done = set()


def translate(sql, has_params=True):
    for rx, rep in _TRANSLATE:
        sql = rx.sub(rep, sql)
    if has_params:
        return sql.replace("%", "%%").replace("?", "%s")
    return sql


def pg_schema(sqlite_schema):
    """Same DDL, Postgres types: REAL is float4 there (would truncate timestamps), ids autoincrement."""
    s = sqlite_schema.replace("REAL", "DOUBLE PRECISION")
    return re.sub(r"\bid INTEGER PRIMARY KEY", "id BIGSERIAL PRIMARY KEY", s)


class PgConn:
    dialect = "postgres"
    row_factory = None  # parity with sqlite3.Connection; rows are always DictRow

    def __init__(self, dsn, schema_sql):
        import psycopg2
        import psycopg2.extras
        self._pg = psycopg2.connect(dsn, cursor_factory=psycopg2.extras.DictCursor)
        self._pg.autocommit = True  # each statement atomic, same as the SQLite isolation_level=None path
        if dsn not in _schema_done:
            with self._pg.cursor() as cur:
                cur.execute("SELECT pg_advisory_lock(7770001)")  # concurrent first starts must not race on DDL
                try:
                    cur.execute(schema_sql)
                    for col in ("fingerprint TEXT", "honey_hits TEXT", "js_ran INTEGER DEFAULT 0", "tls_ja3 TEXT",
                                "tls_grease INTEGER", "incident_id TEXT", "site_id TEXT"):
                        cur.execute(f"ALTER TABLE sessions ADD COLUMN IF NOT EXISTS {col}")
                    cur.execute("CREATE INDEX IF NOT EXISTS sessions_ip ON sessions(ip, last_ts)")
                    cur.execute("CREATE INDEX IF NOT EXISTS sessions_incident ON sessions(incident_id)")
                    cur.execute("CREATE INDEX IF NOT EXISTS sessions_site ON sessions(site_id, ip, last_ts)")
                finally:
                    cur.execute("SELECT pg_advisory_unlock(7770001)")
            _schema_done.add(dsn)

    def execute(self, sql, params=()):
        params = [int(p) if isinstance(p, bool) else p for p in (params or ())]
        cur = self._pg.cursor()
        cur.execute(translate(sql, bool(params)), params or None)
        return cur

    def commit(self):
        pass

    def close(self):
        self._pg.close()


def connect(dsn, schema_sql):
    return PgConn(dsn, pg_schema(schema_sql))


if __name__ == "__main__":
    t = translate("UPDATE s SET m = MAX(s.m, ?), a = MIN(a, ?) WHERE x IS ? AND n LIKE 'a%' AND q = (SELECT MAX(ts) FROM e)")
    assert t == ("UPDATE s SET m = GREATEST(s.m, %s), a = LEAST(a, %s) WHERE x IS NOT DISTINCT FROM %s AND n LIKE 'a%%' "
                 "AND q = (SELECT MAX(ts) FROM e)"), t
    assert translate("SELECT GROUP_CONCAT(note) FROM e WHERE note LIKE 'a%'", False) == \
        "SELECT string_agg(note, ',') FROM e WHERE note LIKE 'a%'"
    assert "DOUBLE PRECISION" in pg_schema("x REAL") and "BIGSERIAL" in pg_schema("id INTEGER PRIMARY KEY, ")
    print("pgconn ok")
