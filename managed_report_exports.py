"""Opt-in local authority for encrypted approved report copies."""

import argparse
import base64
import binascii
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import hmac
import json
import os
from pathlib import Path
import re
import sqlite3
from time import time
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import audit_log
from adaptive_runtime import require_authorized_owner
from persistent_state import state_database_path


VERSION = "adaptive-report-export-v1"
MAX_PLAINTEXT = 512 * 1024
MAX_ENCODED = 4 * ((MAX_PLAINTEXT + 16 + 12 + 2) // 3)
MAX_ENVELOPE_BYTES = MAX_ENCODED + 512
MAX_ACTIVE_PER_CASE = 16
PURGE_BATCH_SIZE = 256
_SCHEMA = (
    "CREATE TABLE managed_report_export_keys_v1 ("
    "artifact_id TEXT PRIMARY KEY NOT NULL, thread_id TEXT NOT NULL, owner_id TEXT NOT NULL, "
    "report_sha256 TEXT NOT NULL, expires_at INTEGER NOT NULL, key BLOB NOT NULL)"
)
_EXPIRY_INDEX = "CREATE INDEX managed_report_export_expiration_v1 ON managed_report_export_keys_v1(expires_at)"
_SCOPE_INDEX = "CREATE INDEX managed_report_export_scope_v1 ON managed_report_export_keys_v1(thread_id, owner_id, expires_at)"


class ExportUnavailable(LookupError):
    """The requested managed artifact cannot be accessed."""


class ExportLimit(ValueError):
    """The response or vault limit prevents another managed export."""


def _now():
    return int(time())


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def _uuid4(value):
    try:
        identifier = UUID(value)
    except (AttributeError, TypeError, ValueError):
        raise ExportUnavailable("Managed export unavailable") from None
    if identifier.version != 4 or str(identifier) != value:
        raise ExportUnavailable("Managed export unavailable")


def _unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ExportUnavailable("Managed export unavailable")
    return result


def _decode_envelope(raw):
    try:
        envelope = json.loads(raw, object_pairs_hook=_unique_fields)
        expected = {"version", "artifact_id", "expires_at", "ciphertext"}
        if (type(envelope) is not dict or envelope.keys() != expected or envelope["version"] != VERSION
                or type(envelope["artifact_id"]) is not str or type(envelope["expires_at"]) is not str
                or len(envelope["expires_at"]) > 25 or type(envelope["ciphertext"]) is not str
                or len(envelope["ciphertext"]) > MAX_ENCODED):
            raise ExportUnavailable("Managed export unavailable")
        _uuid4(envelope["artifact_id"])
        encoded = envelope["ciphertext"]
        protected = base64.b64decode(encoded, validate=True)
        if not 28 <= len(protected) <= MAX_PLAINTEXT + 28 or base64.b64encode(protected).decode("ascii") != encoded:
            raise ExportUnavailable("Managed export unavailable")
    except (UnicodeError, ValueError, binascii.Error, RecursionError):
        raise ExportUnavailable("Managed export unavailable") from None
    return envelope, protected


def _timestamp(epoch):
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()


def _approved(view, actor, thread_id):
    review = view.get("review") or {}
    if (view.get("thread_id") != thread_id or view.get("analysis_status") != "human_approved"
            or review.get("decision") != "approve" or review.get("reviewer_id") != actor.user_id
            or view.get("report_review_pending") is not False or view.get("action_executed") is not False
            or view.get("conclusion_established") is not False
            or not re.fullmatch(r"[0-9a-f]{64}", view.get("report_sha256") or "")):
        raise ExportUnavailable("Managed export unavailable")
    payload = _canonical(view)
    if len(payload) > MAX_PLAINTEXT:
        raise ExportLimit("Managed export limit reached")
    return payload


def _audit(event_type, actor, case_id):
    receipt = audit_log.write_audit_event(event_type, "success", thread_id=case_id, actor_id=actor.user_id)
    if not isinstance(receipt, dict) or receipt.get("event_type") != event_type or receipt.get("outcome") != "success":
        raise RuntimeError("Managed export audit unavailable")


@dataclass(frozen=True)
class ManagedReportVault:
    path: Path
    ttl_seconds: int

    @classmethod
    def from_environment(cls):
        setting = os.environ.get("SOC_MANAGED_REPORT_EXPORT_DB")
        if not setting:
            raise ExportUnavailable("Managed export unavailable")
        ttl = os.environ.get("SOC_MANAGED_REPORT_EXPORT_TTL_SECONDS", "86400")
        if not re.fullmatch(r"[0-9]{1,6}", ttl) or not 60 <= int(ttl) <= 604800:
            raise RuntimeError("Invalid managed export configuration")
        path = Path(setting).expanduser().resolve()
        state = state_database_path()
        protected = [state, state.with_name("adaptive_investigations.sqlite3"), audit_log.AUDIT_LOG_PATH]
        protected.extend(Path(os.environ[name]).expanduser().resolve() for name in (
            "SOC_ADAPTIVE_CHECKPOINT_FRESHNESS_PATH", "SOC_AUDIT_INTEGRITY_PATH",
            "SOC_AUDIT_INTEGRITY_HEAD_PATH", "SOC_AUDIT_INTEGRITY_ANCHOR_PATH",
        ) if os.environ.get(name))
        if (not path.parent.is_dir() or any(path == other or (
                path.exists() and other.exists() and path.samefile(other)) for other in protected)):
            raise RuntimeError("Invalid managed export vault path")
        return cls(path, int(ttl))

    def _open(self):
        return sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, timeout=5)

    def initialize(self):
        # Explicit operator action. An unavailable former vault is never
        # silently recreated by an export or restore request.
        self.path.touch(mode=0o600, exist_ok=False)
        with closing(self._open()) as connection, connection:
            connection.execute(_SCHEMA)
            connection.execute(_EXPIRY_INDEX)
            connection.execute(_SCOPE_INDEX)

    @contextmanager
    def _transaction(self):
        with closing(self._open()) as connection, connection:
            connection.execute("PRAGMA trusted_schema = OFF")
            if connection.execute("PRAGMA journal_mode").fetchone() != ("delete",):
                raise RuntimeError("Invalid managed export vault journal mode")
            connection.execute("PRAGMA secure_delete = ON")
            connection.execute("PRAGMA synchronous = FULL")
            connection.execute("BEGIN IMMEDIATE")
            rows = connection.execute("SELECT sql FROM sqlite_schema LIMIT 5").fetchall()
            if (len(rows) != 4 or {row[0] for row in rows} != {None, _SCHEMA, _EXPIRY_INDEX, _SCOPE_INDEX}):
                raise RuntimeError("Invalid managed export vault schema")
            yield connection

    @staticmethod
    def _aad(artifact_id, thread_id, owner_id, report_sha256, expires_at):
        return _canonical([VERSION, artifact_id, thread_id, owner_id, report_sha256, expires_at])

    def export(self, actor, thread_id, view):
        require_authorized_owner(actor, thread_id)
        plaintext = _approved(view, actor, thread_id)
        artifact_id = str(uuid4())
        key, nonce = AESGCM.generate_key(bit_length=256), os.urandom(12)
        with self._transaction() as connection:
            now = _now()
            existing = connection.execute(
                "SELECT count(*) FROM managed_report_export_keys_v1 "
                "WHERE thread_id = ? AND owner_id = ? AND expires_at > ?",
                (thread_id, actor.user_id, now),
            ).fetchone()[0]
            if existing >= MAX_ACTIVE_PER_CASE:
                raise ExportLimit("Managed export limit reached")
            expires_at = now + self.ttl_seconds
            scope = (artifact_id, thread_id, actor.user_id, view["report_sha256"], expires_at)
            protected = nonce + AESGCM(key).encrypt(nonce, plaintext, self._aad(*scope))
            connection.execute("INSERT INTO managed_report_export_keys_v1 VALUES (?, ?, ?, ?, ?, ?)", (*scope, key))
            _audit("adaptive_report_export_created", actor, thread_id)
        return {"version": VERSION, "artifact_id": artifact_id, "expires_at": _timestamp(expires_at),
                "ciphertext": base64.b64encode(protected).decode("ascii")}

    def restore(self, actor, thread_id, view, raw):
        require_authorized_owner(actor, thread_id)
        current = _approved(view, actor, thread_id)
        envelope, protected = _decode_envelope(raw)
        with self._transaction() as connection:
            row = connection.execute("SELECT report_sha256, expires_at, key FROM managed_report_export_keys_v1 "
                                     "WHERE artifact_id = ? AND thread_id = ? AND owner_id = ?",
                                     (envelope["artifact_id"], thread_id, actor.user_id)).fetchone()
            if row is None or row[0] != view["report_sha256"] or type(row[1]) is not int or row[1] <= _now():
                raise ExportUnavailable("Managed export unavailable")
            if not isinstance(row[2], bytes) or len(row[2]) != 32 or _timestamp(row[1]) != envelope["expires_at"]:
                raise ExportUnavailable("Managed export unavailable")
            scope = (envelope["artifact_id"], thread_id, actor.user_id, row[0], row[1])
            try:
                restored = AESGCM(row[2]).decrypt(protected[:12], protected[12:], self._aad(*scope))
            except InvalidTag:
                raise ExportUnavailable("Managed export unavailable") from None
            if not hmac.compare_digest(restored, current):
                raise ExportUnavailable("Managed export unavailable")
            _audit("adaptive_report_export_restored", actor, thread_id)
        return restored

    def revoke(self, actor, thread_id, artifact_id):
        require_authorized_owner(actor, thread_id)
        _uuid4(artifact_id)
        with self._transaction() as connection:
            deleted = connection.execute("DELETE FROM managed_report_export_keys_v1 "
                                         "WHERE artifact_id = ? AND thread_id = ? AND owner_id = ?",
                                         (artifact_id, thread_id, actor.user_id)).rowcount
            if deleted != 1:
                raise ExportUnavailable("Managed export unavailable")
            _audit("adaptive_report_export_revoked", actor, thread_id)

    def purge_expired(self):
        """Delete a bounded, oldest-first batch under trusted host authority."""
        with self._transaction() as connection:
            removed = connection.execute("DELETE FROM managed_report_export_keys_v1 WHERE artifact_id IN "
                                         "(SELECT artifact_id FROM managed_report_export_keys_v1 WHERE expires_at <= ? "
                                         "ORDER BY expires_at, artifact_id LIMIT ?)", (_now(), PURGE_BATCH_SIZE)).rowcount
        return removed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("init", "purge-expired"))
    args = parser.parse_args()
    try:
        vault = ManagedReportVault.from_environment()
        if args.operation == "init":
            vault.initialize()
            result = {"initialized": True}
        else:
            result = {"expired_keys_deleted": vault.purge_expired()}
    except (ExportUnavailable, RuntimeError, OSError, sqlite3.Error):
        parser.exit(1, "Managed report export vault unavailable\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
