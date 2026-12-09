"""Mid-investigation rollback detection for adaptive checkpoints.

The terminal report already has an authenticated freshness head
(adaptive_checkpoint_freshness). This module adds the same protection for
the investigation *while it runs*: a per-case progress head (retrieval count
and a digest of every observation, decision and evidence batch so far),
HMAC-authenticated with the freshness key and stored in a separate file
next to the freshness authority, outside the checkpoint database.

The head trails the checkpoint by at most one retrieval and advances only
when the checkpoint extends it exactly. A restored older checkpoint, or one
whose history was edited, no longer matches and is refused. A crash between
a retrieval and its checkpoint cannot lock a case out, because the head is
advanced only after the checkpoint holding the retrieval has been loaded.

Active only for runs started while the freshness authority is configured
(state["progress_authority"] is True); older runs are unaffected.
"""

from contextlib import closing
from dataclasses import dataclass, field
import hmac
import json
from pathlib import Path
import re
import sqlite3

from adaptive_claim_contract import digest


VERSION = "soc-adaptive-progress-head-v1"
_HEX = re.compile(r"[a-f0-9]{64}")
_CREATE = ("CREATE TABLE progress_heads_v1 (case_id TEXT PRIMARY KEY NOT NULL, "
           "retrieval_count INTEGER NOT NULL CHECK(retrieval_count >= 0), "
           "progress_digest TEXT NOT NULL, authority_tag TEXT NOT NULL)")


class ProgressRollbackError(ValueError):
    pass


def progress_digest(state, count):
    """Digest of everything the investigation had acquired after `count` retrievals."""
    observations = state["observations"][:count]
    batches = sum(1 for item in observations if item.get("evidence_ids"))
    return digest({
        "version": VERSION,
        "observations": observations,
        "decisions": state["decisions"][:count],
        "batches": [digest(batch) for batch in state["qualified_evidence_batches"][:batches]],
    })


@dataclass(frozen=True)
class ProgressAuthority:
    path: Path
    namespace: str
    key: bytes = field(repr=False)

    def _tag(self, case_id, head):
        payload = json.dumps([VERSION, self.namespace, case_id, *head], separators=(",", ":"), ensure_ascii=True)
        return hmac.digest(self.key, payload.encode("ascii"), "sha256").hex()

    def _connect(self, *, write):
        return sqlite3.connect(self.path.as_uri() + ("?mode=rwc" if write else "?mode=ro"), uri=True, timeout=5)

    def _schema(self, connection, *, create):
        tables = connection.execute("SELECT type, sql FROM sqlite_schema WHERE type='table'").fetchall()
        if not tables and create:
            connection.execute(_CREATE)
        elif tables != [("table", _CREATE)]:
            raise ValueError("Progress authority schema unavailable")

    def _read(self, connection, case_id):
        row = connection.execute("SELECT retrieval_count, progress_digest, authority_tag FROM progress_heads_v1 "
                                 "WHERE case_id = ?", (case_id,)).fetchone()
        if row is None:
            return None
        count, value, tag = row
        head = (count, value)
        if (type(count) is not int or count < 0 or type(value) is not str or not _HEX.fullmatch(value)
                or type(tag) is not str or not _HEX.fullmatch(tag)
                or not hmac.compare_digest(tag, self._tag(case_id, head))):
            raise ValueError("Progress authority failed authentication")
        return head

    def head(self, case_id):
        if not self.path.exists():
            return None
        try:
            with closing(self._connect(write=False)) as connection:
                connection.execute("PRAGMA trusted_schema = OFF")
                self._schema(connection, create=False)
                return self._read(connection, case_id)
        except (OSError, sqlite3.Error):
            raise ValueError("Progress authority unavailable") from None

    def advance(self, case_id, expected, new):
        try:
            with closing(self._connect(write=True)) as connection, connection:
                connection.execute("PRAGMA trusted_schema = OFF")
                connection.execute("PRAGMA synchronous = FULL")
                connection.execute("BEGIN IMMEDIATE")
                self._schema(connection, create=True)
                if self._read(connection, case_id) != expected:
                    raise ProgressRollbackError("Progress authority transition rejected")
                connection.execute(
                    "INSERT INTO progress_heads_v1 VALUES (?, ?, ?, ?) ON CONFLICT(case_id) DO UPDATE SET "
                    "retrieval_count = excluded.retrieval_count, progress_digest = excluded.progress_digest, "
                    "authority_tag = excluded.authority_tag",
                    (case_id, *new, self._tag(case_id, new)))
        except (OSError, sqlite3.Error):
            raise ValueError("Progress authority unavailable") from None


def configured_authority():
    """The progress authority next to the configured freshness authority, or None."""
    from adaptive_checkpoint_integrity import _freshness_settings, _key

    settings = _freshness_settings(_key())
    if settings is None:
        return None
    authority = settings.authority
    return ProgressAuthority(authority.path.with_name(authority.path.name + ".progress"),
                             authority.namespace, authority.key)


def check_progress(state, *, investigation_id, advance):
    """Refuse a checkpoint older than (or diverging from) the authenticated progress head."""
    if state.get("progress_authority") is not True:
        if "progress_authority" in state:
            raise ValueError("Invalid progress authority marker")
        return
    authority = configured_authority()
    if authority is None:
        raise ValueError("Progress authority required for this investigation")
    count = len(state["observations"])
    current = (count, progress_digest(state, count))
    head = authority.head(investigation_id)
    if head is None:
        if count != 0:
            raise ProgressRollbackError("Progress authority head missing")
        if advance:
            authority.advance(investigation_id, None, current)
        return
    if head == current:
        return
    known, known_digest = head
    if count == known + 1 and progress_digest(state, known) == known_digest:
        if advance:
            authority.advance(investigation_id, head, current)
        return
    raise ProgressRollbackError("Checkpoint progress rollback or divergence detected")
