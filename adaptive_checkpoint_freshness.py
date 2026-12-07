"""Authenticated compare-and-set heads stored outside the checkpoint database."""

from contextlib import closing
from dataclasses import dataclass, field
import hmac
import json
from pathlib import Path
import re
import sqlite3


_VERSION = "soc-adaptive-checkpoint-freshness-v1"
_HEX = re.compile(r"[a-f0-9]{64}")
KEY_ID = re.compile(r"[A-Za-z0-9_-]{1,32}", re.ASCII)
MAX_GENERATION = 2**63 - 1
_CREATE = (
    "CREATE TABLE checkpoint_heads_v1 (case_id TEXT PRIMARY KEY NOT NULL, "
    "generation INTEGER NOT NULL CHECK(generation > 0), seal_key_id TEXT NOT NULL, "
    "seal_tag TEXT NOT NULL, publication TEXT NOT NULL, authority_tag TEXT NOT NULL)"
)
_RESERVED = "reserved"
_PUBLISHED = "published"


@dataclass(frozen=True)
class CheckpointFreshnessAuthority:
    path: Path
    namespace: str
    key: bytes = field(repr=False)

    def _connect(self, *, write):
        mode = "rwc" if write else "ro"
        return sqlite3.connect(self.path.as_uri() + "?mode=" + mode, uri=True, timeout=5)

    def _schema(self, connection, *, create):
        schema = connection.execute("SELECT type, sql FROM sqlite_schema LIMIT 3").fetchall()
        expected = [("table", _CREATE), ("index", None)]
        if not schema and create:
            connection.execute(_CREATE)
        elif sorted(schema, key=lambda row: row[0]) != sorted(expected, key=lambda row: row[0]):
            raise ValueError("Checkpoint freshness authority schema unavailable")

    def _tag(self, case_id, head):
        payload = json.dumps([_VERSION, self.namespace, case_id, *head], ensure_ascii=True,
                             separators=(",", ":"))
        return hmac.digest(self.key, payload.encode("ascii"), "sha256").hex()

    def _head(self, connection, case_id):
        row = connection.execute(
            "SELECT generation, substr(seal_key_id, 1, 33), substr(seal_tag, 1, 65), "
            "substr(publication, 1, 10), substr(authority_tag, 1, 65) "
            "FROM checkpoint_heads_v1 WHERE case_id = ?", (case_id,),
        ).fetchone()
        if row is None:
            return None
        generation, key_id, seal_tag, publication, authority_tag = row
        head = (generation, key_id, seal_tag, publication)
        if (type(generation) is not int or not 1 <= generation <= MAX_GENERATION
                or type(key_id) is not str or not KEY_ID.fullmatch(key_id)
                or type(seal_tag) is not str or not _HEX.fullmatch(seal_tag)
                or publication not in (_RESERVED, _PUBLISHED)
                or type(authority_tag) is not str or not _HEX.fullmatch(authority_tag)
                or not hmac.compare_digest(authority_tag, self._tag(case_id, head))):
            raise ValueError("Checkpoint freshness authority failed authentication")
        return head

    @staticmethod
    def _seal_head(seal, *, reserved=False):
        return seal["generation"], seal["key_id"], seal["tag"], _RESERVED if reserved else _PUBLISHED

    def verify(self, case_id, seal, *, reserved=False):
        try:
            with closing(self._connect(write=False)) as connection:
                connection.execute("PRAGMA trusted_schema = OFF")
                connection.execute("BEGIN")
                self._schema(connection, create=False)
                if self._head(connection, case_id) != self._seal_head(seal, reserved=reserved):
                    raise ValueError("Checkpoint freshness verification failed")
        except (OSError, sqlite3.Error, OverflowError):
            raise ValueError("Checkpoint freshness authority unavailable") from None

    def advance(self, case_id, previous, seal, *, reserved=False):
        """Advance the exact authenticated predecessor under one writer transaction."""
        next_head = self._seal_head(seal, reserved=reserved)
        expected = self._seal_head(previous) if previous is not None else None
        if next_head[0] != (1 if expected is None else expected[0] + 1):
            raise ValueError("Checkpoint freshness transition rejected")
        self._replace_head(case_id, expected, next_head)

    def publish(self, case_id, seal):
        self._replace_head(case_id, self._seal_head(seal, reserved=True), self._seal_head(seal))

    def _replace_head(self, case_id, expected, next_head):
        try:
            if expected is None:
                try:
                    self.path.touch(mode=0o600, exist_ok=False)
                except FileExistsError:
                    pass
            with closing(self._connect(write=True)) as connection, connection:
                connection.execute("PRAGMA trusted_schema = OFF")
                connection.execute("PRAGMA synchronous = FULL")
                connection.execute("BEGIN IMMEDIATE")
                self._schema(connection, create=expected is None)
                if self._head(connection, case_id) != expected:
                    raise ValueError("Checkpoint freshness transition rejected")
                connection.execute(
                    "INSERT INTO checkpoint_heads_v1 VALUES (?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(case_id) DO UPDATE SET generation = excluded.generation, "
                    "seal_key_id = excluded.seal_key_id, seal_tag = excluded.seal_tag, "
                    "publication = excluded.publication, authority_tag = excluded.authority_tag",
                    (case_id, *next_head, self._tag(case_id, next_head)),
                )
        except (OSError, sqlite3.Error, OverflowError):
            raise ValueError("Checkpoint freshness authority unavailable") from None
