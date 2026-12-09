"""Cross-process single-runner leases for investigations.

The in-process acquisition set only protects one server process. This lease
table (next to the state database) ensures that two API processes cannot run
or mutate the same investigation at once. Leases expire, so a crashed
process cannot block a case permanently; expiry is the only takeover path.
"""

from contextlib import closing
import os
from pathlib import Path
import socket
import sqlite3
import time
from uuid import uuid4


HOLDER = f"{socket.gethostname()[:64]}:{os.getpid()}:{uuid4().hex[:12]}"
_CREATE = ("CREATE TABLE IF NOT EXISTS run_leases_v1 (case_id TEXT PRIMARY KEY NOT NULL, "
           "holder TEXT NOT NULL, acquired_at REAL NOT NULL, expires_at REAL NOT NULL)")
DEFAULT_TTL = 1800


def lease_seconds():
    raw = os.environ.get("SOC_RUN_LEASE_SECONDS", str(DEFAULT_TTL))
    if not raw.isdigit() or not 60 <= int(raw) <= 86400:
        raise ValueError("Invalid run lease configuration")
    return int(raw)


def lease_path():
    from persistent_state import state_database_path

    return state_database_path().with_name("run_leases.sqlite3")


def _connect(path):
    connection = sqlite3.connect(Path(path), timeout=5, isolation_level=None)
    connection.execute(_CREATE)
    return connection


def claim(case_id, *, holder=HOLDER, path=None, now=None, ttl=None):
    """True if this holder now owns the case lease (new, expired, or already ours)."""
    now = time.time() if now is None else now
    ttl = lease_seconds() if ttl is None else ttl
    with closing(_connect(path or lease_path())) as connection:
        connection.execute("BEGIN IMMEDIATE")
        try:
            row = connection.execute("SELECT holder, expires_at FROM run_leases_v1 WHERE case_id = ?",
                                     (case_id,)).fetchone()
            if row is not None and row[0] != holder and row[1] > now:
                connection.execute("ROLLBACK")
                return False
            connection.execute(
                "INSERT INTO run_leases_v1 VALUES (?, ?, ?, ?) ON CONFLICT(case_id) DO UPDATE SET "
                "holder = excluded.holder, acquired_at = excluded.acquired_at, expires_at = excluded.expires_at",
                (case_id, holder, now, now + ttl))
            connection.execute("COMMIT")
            return True
        except Exception:
            connection.execute("ROLLBACK")
            raise


def release(case_id, *, holder=HOLDER, path=None):
    with closing(_connect(path or lease_path())) as connection:
        connection.execute("DELETE FROM run_leases_v1 WHERE case_id = ? AND holder = ?", (case_id, holder))
