"""Local-lab durable investigation state.

LangGraph runs synchronously for ordinary investigations and asynchronously
for MCP preflight.  Its stock SQLite savers each implement only one side, so
this small adapter delegates async calls to the *same* locked sync SQLite saver.

State is stored outside the Git repository by default.  This is local
persistence, not encrypted, multi-worker production storage.
"""

import asyncio
import os
import sqlite3
from collections.abc import Iterator, MutableMapping
from contextlib import closing
from pathlib import Path
from uuid import UUID

from langgraph.checkpoint.sqlite import SqliteSaver


def state_database_path() -> Path:
    configured = os.environ.get("SOC_STATE_DB_PATH")
    if configured:
        path = Path(configured).expanduser().resolve()
    else:
        base = (
            Path(os.environ["LOCALAPPDATA"])
            if os.environ.get("LOCALAPPDATA")
            else Path.home() / ".local" / "state"
        )
        path = base / "SecureAgenticAISOC" / "investigations.sqlite3"
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


class HybridSqliteSaver(SqliteSaver):
    """SqliteSaver with async entry points for MCP graph execution.

    SqliteSaver serializes DB access with its own lock.  check_same_thread=False
    allows the same connection to be used by asyncio.to_thread workers.
    """

    async def aget_tuple(self, config):
        return await asyncio.to_thread(self.get_tuple, config)

    async def aput(self, config, checkpoint, metadata, new_versions):
        return await asyncio.to_thread(
            self.put, config, checkpoint, metadata, new_versions
        )

    async def aput_writes(self, config, writes, task_id, task_path=""):
        await asyncio.to_thread(
            self.put_writes, config, writes, task_id, task_path
        )

    async def alist(self, config, *, filter=None, before=None, limit=None):
        # The local lab has bounded graphs; collecting checkpoints here avoids
        # transporting a live sqlite cursor between worker threads.
        items = await asyncio.to_thread(
            lambda: list(
                self.list(config, filter=filter, before=before, limit=limit)
            )
        )
        for item in items:
            yield item

    async def adelete_thread(self, thread_id):
        await asyncio.to_thread(self.delete_thread, thread_id)


def create_checkpointer(path: Path | None = None) -> HybridSqliteSaver:
    path = path or state_database_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(str(path), check_same_thread=False, timeout=30)
    connection.execute("PRAGMA journal_mode=WAL")
    return HybridSqliteSaver(connection)


class PersistentInvestigationOwners(MutableMapping[str, str]):
    """Persist investigation ownership; do not trust an in-memory fallback.

    Mapping semantics preserve the test and API call sites while ensuring every
    lookup reads SQLite. A DB failure raises rather than authorizing by guess.
    """

    def __init__(self, path: Path | None = None):
        self.path = path or state_database_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # closing(): 'with connection' only commits; it does not close (Python 3.13 warns about the leak).
        with closing(self._connect()) as connection, connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS investigation_owners ("
                "thread_id TEXT PRIMARY KEY NOT NULL, "
                "owner_id TEXT NOT NULL)"
            )

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(str(self.path), timeout=30)

    def __getitem__(self, thread_id: str) -> str:
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT owner_id FROM investigation_owners WHERE thread_id = ?",
                (thread_id,),
            ).fetchone()
        if row is None:
            raise KeyError(thread_id)
        return row[0]

    def __setitem__(self, thread_id: str, owner_id: str) -> None:
        try:
            identifier = UUID(thread_id)
            if identifier.version != 4 or str(identifier) != thread_id:
                raise ValueError("Invalid investigation ID")
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("Invalid investigation ID") from exc
        if not isinstance(owner_id, str) or not owner_id.strip():
            raise ValueError("Valid investigation owner required")
        with closing(self._connect()) as connection:
            with connection:
                connection.execute(
                    "INSERT OR IGNORE INTO investigation_owners(thread_id, owner_id) "
                    "VALUES(?, ?)",
                    (thread_id, owner_id),
                )
                existing = connection.execute(
                    "SELECT owner_id FROM investigation_owners WHERE thread_id = ?",
                    (thread_id,),
                ).fetchone()
                if existing is None or existing[0] != owner_id:
                    raise PermissionError("Investigation owner cannot be reassigned")

    def __delitem__(self, thread_id: str) -> None:
        with closing(self._connect()) as connection:
            with connection:
                result = connection.execute(
                    "DELETE FROM investigation_owners WHERE thread_id = ?",
                    (thread_id,),
                )
        if not result.rowcount:
            raise KeyError(thread_id)

    def __iter__(self) -> Iterator[str]:
        with closing(self._connect()) as connection:
            rows = connection.execute(
                "SELECT thread_id FROM investigation_owners"
            ).fetchall()
        return iter(row[0] for row in rows)

    def __len__(self) -> int:
        with closing(self._connect()) as connection:
            return connection.execute(
                "SELECT COUNT(*) FROM investigation_owners"
            ).fetchone()[0]

    def list_owned(self, owner_id: str, limit: int = 25) -> list[str]:
        """Recent owned investigation IDs only; never expose other users' IDs."""
        if not isinstance(owner_id, str) or not owner_id.strip():
            raise ValueError("Valid owner required")
        if not isinstance(limit, int) or not 1 <= limit <= 50:
            raise ValueError("Invalid history limit")
        with closing(self._connect()) as connection:
            rows = connection.execute(
                "SELECT thread_id FROM investigation_owners "
                "WHERE owner_id=? ORDER BY rowid DESC LIMIT ?",
                (owner_id, limit),
            ).fetchall()
        return [row[0] for row in rows]
