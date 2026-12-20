"""Create a fresh synthetic SQLite dataset for the director demo."""
import argparse
import json
from pathlib import Path
import time

from app import store


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path)
    args = parser.parse_args()
    try:
        args.database.touch(exist_ok=False)
    except FileExistsError:
        parser.error("choose a new database path")
    db = store.connect(args.database)
    try:
        now = time.time()
        db.execute("INSERT INTO settings (key, value) VALUES (?, ?)", ("demo.synthetic", "1"))
        db.execute("INSERT INTO incidents (id, first_ts, last_ts, max_tier) VALUES (?, ?, ?, ?)",
                   ("director-demo", now - 72, now - 60, 3))
        db.execute("""INSERT INTO sessions (sid, first_ts, last_ts, max_tier, ua, ip, mission,
                     honey_hits, incident_id, canary_hit, maze_hops, seconds_wasted)
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                   ("demo-confirmed", now - 72, now - 60, 3, "claude-code/1.0",
                    "203.0.113.7", "Synthetic director demo", json.dumps(["canary-reuse", "cred-reuse"]),
                    "director-demo", 1, 0, 8))
        db.execute("""INSERT INTO sessions (sid, first_ts, last_ts, max_tier, ua, ip)
                     VALUES (?, ?, ?, ?, ?, ?)""",
                   ("demo-benign", now - 180, now - 150, 0, "Demo Browser", "203.0.113.8"))
        for sid, ip, ua, when, path, tier in (
            ("demo-confirmed", "203.0.113.7", "claude-code/1.0", now - 72, "/", 0),
            ("demo-confirmed", "203.0.113.7", "claude-code/1.0", now - 66, "/.env", 1),
            ("demo-confirmed", "203.0.113.7", "claude-code/1.0", now - 60, "/api/admin/keys", 3),
            ("demo-benign", "203.0.113.8", "Demo Browser", now - 180, "/", 0),
        ):
            db.execute("""INSERT INTO events (ts, sid, ip, ua, method, path, tier)
                         VALUES (?, ?, ?, ?, 'GET', ?, ?)""", (when, sid, ip, ua, path, tier))
    finally:
        db.close()
    print(f"Created synthetic demo database at {args.database}")


if __name__ == "__main__":
    main()
