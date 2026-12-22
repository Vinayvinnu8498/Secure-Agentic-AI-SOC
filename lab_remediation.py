"""Isolated, durable lab account remediation state machine.

Internal service only. No HTTP route, LLM tool, operating-system command, or
identity-provider call is exposed by this module. A future API must first
resolve an authenticated actor and independently verify investigation ownership
and eligibility before invoking these methods.

The only effect is a transactional update to a predefined local SQLite row.
The event ledger is written in the same transaction as each state change.
"""

from __future__ import annotations

import os
import re
import sqlite3
import time
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator, Literal
from uuid import UUID, uuid4


LAB_CASE_ID = "SOC-001"  # Synthetic lab case; not rejected SOC-LAB-001 replay.
LAB_TARGET_ID = "lab-account-001"  # Not an Entra ID / Windows account.
ACTION_NAME = "disable_lab_account"
ALLOWED_REQUESTERS = frozenset({"security_analyst", "incident_manager"})
APPROVER_ROLE = "incident_manager"
PROPOSAL_TTL_SECONDS = 900


@dataclass(frozen=True)
class LabActor:
    """Actor information supplied by a trusted caller after JWT verification."""

    user_id: str
    role: str


class LabConflict(ValueError):
    """A denied transition, stale precondition, or mismatched retry."""


def default_lab_db_path() -> Path:
    configured = os.environ.get("SOC_REMEDIATION_DB_PATH")
    if configured:
        path = Path(configured).expanduser().resolve()
    else:
        base = (
            Path(os.environ["LOCALAPPDATA"])
            if os.environ.get("LOCALAPPDATA")
            else Path.home() / ".local" / "state"
        )
        path = base / "SecureAgenticAISOC" / "lab_remediation.sqlite3"
    return path


class LabRemediationService:
    """Transactionally manage one intentionally simulated account."""

    def __init__(
        self,
        path: Path | None = None,
        *,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.path = Path(path) if path is not None else default_lab_db_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._clock = clock
        # executescript manages its own transaction; run schema setup before
        # entering our explicit BEGIN IMMEDIATE write transactions.
        # closing(): 'with db' alone commits but never closes the connection.
        with closing(sqlite3.connect(str(self.path), timeout=15)) as db, db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS lab_targets (
                    target_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL CHECK(status IN ('active','disabled')),
                    version INTEGER NOT NULL CHECK(version >= 0)
                );
                CREATE TABLE IF NOT EXISTS lab_proposals (
                    proposal_id TEXT PRIMARY KEY,
                    request_id TEXT NOT NULL,
                    case_id TEXT NOT NULL,
                    thread_id TEXT NOT NULL,
                    action_name TEXT NOT NULL,
                    target_id TEXT NOT NULL REFERENCES lab_targets(target_id),
                    requested_by TEXT NOT NULL,
                    expected_version INTEGER NOT NULL,
                    status TEXT NOT NULL CHECK(status IN
                        ('proposed','approved','rejected','executed','rolled_back')),
                    approved_by TEXT,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    executed_version INTEGER,
                    UNIQUE(requested_by, request_id)
                );
                CREATE TABLE IF NOT EXISTS lab_action_events (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    proposal_id TEXT NOT NULL REFERENCES lab_proposals(proposal_id),
                    event_type TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    target_version INTEGER
                );
            """)
        with self._transaction() as db:
            db.execute(
                "INSERT OR IGNORE INTO lab_targets(target_id,status,version) "
                "VALUES(?, 'active', 0)",
                (LAB_TARGET_ID,),
            )

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        # BEGIN IMMEDIATE serializes competing proposals and execution attempts.
        db = sqlite3.connect(str(self.path), timeout=15, isolation_level=None)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.execute("COMMIT")
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        finally:
            db.close()

    @staticmethod
    def _validate_actor(actor: LabActor, *, approver: bool = False) -> None:
        if not isinstance(actor, LabActor):
            raise PermissionError("Trusted lab actor required")
        if (not isinstance(actor.user_id, str)
                or not re.fullmatch(r"[A-Za-z0-9_.@-]{1,100}", actor.user_id)):
            raise PermissionError("Valid actor identity required")
        if (actor.role != APPROVER_ROLE if approver
                else actor.role not in ALLOWED_REQUESTERS):
            raise PermissionError("Insufficient lab remediation permissions")

    @staticmethod
    def _uuid(value: str) -> str:
        try:
            parsed = UUID(value)
            if parsed.version != 4 or str(parsed) != value:
                raise ValueError
            return value
        except (ValueError, AttributeError, TypeError) as exc:
            raise ValueError("Expected a canonical UUIDv4") from exc

    @staticmethod
    def _proposal(db: sqlite3.Connection, proposal_id: str) -> dict:
        # A plain dict, not sqlite3.Row: same column-name access, and the type is obvious to readers and
        # static analysis (SonarQube read Row indexing as tuple indexing, python:S6663).
        row = db.execute(
            "SELECT * FROM lab_proposals WHERE proposal_id=?", (proposal_id,)
        ).fetchone()
        if row is None:
            raise LabConflict("Unknown remediation proposal")
        return dict(row)

    def _event(self, db: sqlite3.Connection, proposal_id: str, event: str,
               actor_id: str, target_version: int | None = None) -> None:
        db.execute(
            "INSERT INTO lab_action_events"
            "(proposal_id,event_type,actor_id,created_at,target_version) "
            "VALUES(?,?,?,?,?)",
            (proposal_id, event, actor_id, self._clock(), target_version),
        )

    def create_proposal(
        self, *, case_id: str, thread_id: str, target_id: str,
        request_id: str, actor: LabActor,
    ) -> dict:
        self._validate_actor(actor)
        self._uuid(thread_id)
        self._uuid(request_id)
        if case_id != LAB_CASE_ID or target_id != LAB_TARGET_ID:
            raise PermissionError("Only the predefined synthetic lab case and target are allowed")
        with self._transaction() as db:
            prior = db.execute(
                "SELECT * FROM lab_proposals WHERE requested_by=? AND request_id=?",
                (actor.user_id, request_id),
            ).fetchone()
            if prior is not None:
                if (prior["case_id"] != case_id or prior["thread_id"] != thread_id
                        or prior["target_id"] != target_id):
                    raise LabConflict("Request ID reused with different parameters")
                return self._public_proposal(prior)
            target = db.execute(
                "SELECT * FROM lab_targets WHERE target_id=?", (target_id,)
            ).fetchone()
            if target is None or target["status"] != "active":
                raise LabConflict("Target is not in the required active state")
            proposal_id = str(uuid4())
            now = self._clock()
            db.execute(
                "INSERT INTO lab_proposals"
                "(proposal_id,request_id,case_id,thread_id,action_name,target_id,"
                "requested_by,expected_version,status,created_at,expires_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (proposal_id, request_id, case_id, thread_id, ACTION_NAME,
                 target_id, actor.user_id, target["version"], "proposed",
                 now, now + PROPOSAL_TTL_SECONDS),
            )
            self._event(db, proposal_id, "proposed", actor.user_id, target["version"])
            return self._public_proposal(self._proposal(db, proposal_id))

    @staticmethod
    def _public_proposal(row) -> dict:
        return {field: row[field] for field in (
            "proposal_id", "case_id", "thread_id", "action_name", "target_id",
            "requested_by", "expected_version", "status", "approved_by",
            "expires_at", "executed_version",
        )}

    def decision(
        self, proposal_id: str, *, decision: Literal["approve", "reject"],
        actor: LabActor,
    ) -> dict:
        self._validate_actor(actor, approver=True)
        self._uuid(proposal_id)
        if decision not in ("approve", "reject"):
            raise ValueError("Unsupported action decision")
        with self._transaction() as db:
            row = self._proposal(db, proposal_id)
            if row["requested_by"] == actor.user_id:
                raise PermissionError("Self-approval is prohibited")
            if row["status"] != "proposed" or self._clock() >= row["expires_at"]:
                raise LabConflict("Proposal is no longer pending or has expired")
            new_status = "approved" if decision == "approve" else "rejected"
            db.execute(
                "UPDATE lab_proposals SET status=?, approved_by=? WHERE proposal_id=?",
                (new_status, actor.user_id, proposal_id),
            )
            self._event(db, proposal_id, new_status, actor.user_id)
            return self._public_proposal(self._proposal(db, proposal_id))

    def execute(self, proposal_id: str, *, actor: LabActor) -> dict:
        self._validate_actor(actor)
        self._uuid(proposal_id)
        with self._transaction() as db:
            row = self._proposal(db, proposal_id)
            if row["requested_by"] != actor.user_id:
                raise PermissionError("Only the requesting analyst may execute this approved action")
            if row["status"] == "executed":
                return {**self._public_proposal(row), "already_executed": True,
                        "verified_status": "disabled"}
            if row["status"] != "approved" or not row["approved_by"]:
                raise LabConflict("Explicit independent action approval required")
            if self._clock() >= row["expires_at"]:
                raise LabConflict("Approved action has expired")
            changed = db.execute(
                "UPDATE lab_targets SET status='disabled',version=version+1 "
                "WHERE target_id=? AND status='active' AND version=?",
                (row["target_id"], row["expected_version"]),
            )
            if changed.rowcount != 1:
                raise LabConflict("Target precondition changed; no action executed")
            target = dict(db.execute(
                "SELECT status,version FROM lab_targets WHERE target_id=?",
                (row["target_id"],),
            ).fetchone())
            if target["status"] != "disabled" or target["version"] != row["expected_version"] + 1:
                raise RuntimeError("Post-execution verification failed")
            db.execute(
                "UPDATE lab_proposals SET status='executed',executed_version=? "
                "WHERE proposal_id=?",
                (target["version"], proposal_id),
            )
            self._event(db, proposal_id, "executed", actor.user_id, target["version"])
            self._event(db, proposal_id, "verified", actor.user_id, target["version"])
            return {**self._public_proposal(self._proposal(db, proposal_id)),
                    "already_executed": False, "verified_status": target["status"]}

    def rollback(self, proposal_id: str, *, actor: LabActor) -> dict:
        """Explicit manager-requested rollback; only if post-action state matches."""
        self._validate_actor(actor, approver=True)
        self._uuid(proposal_id)
        with self._transaction() as db:
            row = self._proposal(db, proposal_id)
            if row["approved_by"] != actor.user_id:
                raise PermissionError("Only the original approving manager may roll back")
            if row["status"] == "rolled_back":
                return {**self._public_proposal(row), "already_rolled_back": True,
                        "verified_status": "active"}
            if row["status"] != "executed" or row["approved_by"] != actor.user_id:
                raise PermissionError("Original approving manager required to roll back executed action")
            changed = db.execute(
                "UPDATE lab_targets SET status='active',version=version+1 "
                "WHERE target_id=? AND status='disabled' AND version=?",
                (row["target_id"], row["executed_version"]),
            )
            if changed.rowcount != 1:
                raise LabConflict("Target changed; rollback denied")
            target = dict(db.execute(
                "SELECT status,version FROM lab_targets WHERE target_id=?",
                (row["target_id"],),
            ).fetchone())
            if target["status"] != "active" or target["version"] != row["executed_version"] + 1:
                raise RuntimeError("Rollback verification failed")
            db.execute(
                "UPDATE lab_proposals SET status='rolled_back' WHERE proposal_id=?",
                (proposal_id,),
            )
            self._event(db, proposal_id, "rolled_back", actor.user_id, target["version"])
            self._event(db, proposal_id, "rollback_verified", actor.user_id, target["version"])
            return {**self._public_proposal(self._proposal(db, proposal_id)),
                    "already_rolled_back": False, "verified_status": target["status"]}

    def get_proposal(self, proposal_id: str) -> dict:
        """Return only approved proposal metadata (no model or evidence content)."""
        self._uuid(proposal_id)
        with self._transaction() as db:
            return self._public_proposal(self._proposal(db, proposal_id))

    def list_proposals(self, *, actor: LabActor, limit: int = 25) -> list[dict]:
        """Metadata only. Analysts see their requests; managers see lab queue."""
        self._validate_actor(actor)
        if not isinstance(limit, int) or not 1 <= limit <= 50:
            raise ValueError("Invalid proposal list limit")
        with self._transaction() as db:
            if actor.role == "incident_manager":
                rows = db.execute(
                    "SELECT * FROM lab_proposals ORDER BY created_at DESC, rowid DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            else:
                rows = db.execute(
                    "SELECT * FROM lab_proposals WHERE requested_by=? "
                    "ORDER BY created_at DESC, rowid DESC LIMIT ?",
                    (actor.user_id, limit),
                ).fetchall()
            return [self._public_proposal(row) for row in rows]

    def get_target(self) -> dict:
        with self._transaction() as db:
            row = db.execute(
                "SELECT target_id,status,version FROM lab_targets WHERE target_id=?",
                (LAB_TARGET_ID,),
            ).fetchone()
            return dict(row)

    def get_events(self, proposal_id: str) -> list[dict]:
        self._uuid(proposal_id)
        with self._transaction() as db:
            self._proposal(db, proposal_id)
            rows = db.execute(
                "SELECT event_type,actor_id,target_version FROM lab_action_events "
                "WHERE proposal_id=? ORDER BY event_id", (proposal_id,),
            ).fetchall()
            return [dict(row) for row in rows]
