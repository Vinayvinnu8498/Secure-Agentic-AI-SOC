"""Authenticated audit sequencing with legacy prefix and segmented exact-head modes."""

import argparse
from contextlib import closing
from dataclasses import dataclass, field
import hmac
import json
import os
from pathlib import Path
import re
import sqlite3
from types import MappingProxyType

from segmented_audit_integrity import AuditIntegrityError


VERSION = "soc-audit-hmac-sha256-v1"
MAX_EVENTS = 4096
MAX_EVENT_BYTES = 4096
_GENESIS = "0" * 64
_HEX = re.compile(r"[0-9a-f]{64}")
_STREAM = re.compile(r"[A-Za-z0-9_-]{1,64}")
_CREATE = (
    "CREATE TABLE audit_chain_v1 (sequence INTEGER PRIMARY KEY CHECK(sequence > 0), "
    "event_json TEXT NOT NULL, tag TEXT NOT NULL)"
)


@dataclass(frozen=True)
class AuditIntegritySettings:
    path: Path
    stream: str
    key: bytes = field(repr=False)
    anchor_path: Path | None = None
    head_path: Path | None = None
    head_key: bytes | None = field(default=None, repr=False)
    key_id: str = "primary"
    previous_keys: MappingProxyType = field(default_factory=lambda: MappingProxyType({}), repr=False)

    @classmethod
    def from_environment(cls):
        path = os.environ.get("SOC_AUDIT_INTEGRITY_PATH")
        stream = os.environ.get("SOC_AUDIT_INTEGRITY_STREAM")
        key = os.environ.get("SOC_AUDIT_INTEGRITY_KEY")
        anchor = os.environ.get("SOC_AUDIT_INTEGRITY_ANCHOR_PATH")
        head = os.environ.get("SOC_AUDIT_INTEGRITY_HEAD_PATH")
        head_key = os.environ.get("SOC_AUDIT_INTEGRITY_HEAD_KEY")
        key_id = os.environ.get("SOC_AUDIT_INTEGRITY_KEY_ID")
        previous_keys = os.environ.get("SOC_AUDIT_INTEGRITY_PREVIOUS_KEYS")
        if all(value is None for value in (path, stream, key, anchor, head, head_key, key_id, previous_keys)):
            return None
        if (not path or stream is None or not _STREAM.fullmatch(stream)
                or key is None or not _HEX.fullmatch(key) or anchor == ""):
            raise AuditIntegrityError("Incomplete audit integrity configuration")
        segmented = any(value is not None for value in (head, head_key, key_id, previous_keys))
        if segmented and (anchor is not None or not head or head_key is None or not _HEX.fullmatch(head_key)
                          or hmac.compare_digest(head_key, key) or (key_id is not None and not _STREAM.fullmatch(key_id))):
            raise AuditIntegrityError("Invalid segmented audit integrity configuration")
        historical = _parse_previous_keys(previous_keys, key_id or "primary", key, head_key)
        try:
            path = Path(path).resolve()
            anchor = Path(anchor).resolve() if anchor is not None else None
            head = Path(head).resolve() if head is not None else None
            marker = head or anchor
            if path == marker or (marker and path.exists() and marker.exists() and path.samefile(marker)):
                raise AuditIntegrityError("Audit storage and anchor must be distinct")
        except AuditIntegrityError:
            raise
        except (OSError, RuntimeError, ValueError):
            raise AuditIntegrityError("Invalid audit integrity path") from None
        return cls(path, stream, bytes.fromhex(key), anchor, head, bytes.fromhex(head_key) if head_key else None,
                   key_id or "primary", MappingProxyType(historical))


def _parse_previous_keys(value, key_id, active_key, head_key):
    if value is None:
        return {}
    try:
        if len(value) > 2500:
            raise ValueError
        historical = json.loads(value, object_pairs_hook=_unique_keys)
        if (type(historical) is not dict or len(historical) > 16 or key_id in historical
                or any(not _STREAM.fullmatch(name) or type(key) is not str or not _HEX.fullmatch(key)
                       or key in (active_key, head_key) for name, key in historical.items())
                or len(set(historical.values())) != len(historical)):
            raise ValueError
    except (AuditIntegrityError, ValueError, RecursionError):
        raise AuditIntegrityError("Invalid historical audit key configuration") from None
    return {name: bytes.fromhex(key) for name, key in historical.items()}


def _tag(settings, sequence, previous, payload):
    data = (
        VERSION.encode("ascii") + b"\0" + settings.stream.encode("ascii") + b"\0"
        + sequence.to_bytes(8, "big") + bytes.fromhex(previous) + payload.encode("ascii")
    )
    return hmac.digest(settings.key, data, "sha256").hex()


def _unique_keys(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise AuditIntegrityError("Invalid audit anchor")
    return result


def _read_anchor(settings):
    if settings.anchor_path is None:
        return None
    try:
        with settings.anchor_path.open("rb") as marker:
            raw = marker.read(1025)
        if len(raw) > 1024:
            raise AuditIntegrityError("Invalid audit anchor")
        anchor = json.loads(raw, object_pairs_hook=_unique_keys)
    except (OSError, ValueError, RecursionError):
        raise AuditIntegrityError("Audit anchor unavailable or invalid") from None
    if (type(anchor) is not dict or set(anchor) != {"version", "stream", "sequence", "tag"}
            or anchor["version"] != VERSION or anchor["stream"] != settings.stream
            or type(anchor["sequence"]) is not int or not 1 <= anchor["sequence"] <= MAX_EVENTS
            or type(anchor["tag"]) is not str or not _HEX.fullmatch(anchor["tag"])):
        raise AuditIntegrityError("Invalid audit anchor")
    return anchor


def _connect(settings, *, write):
    mode = ("rw" if settings.anchor_path else "rwc") if write else "ro"
    return sqlite3.connect(settings.path.as_uri() + "?mode=" + mode, uri=True, timeout=5)


def _verify_schema(connection, *, create):
    schema = connection.execute("SELECT type, sql FROM sqlite_schema LIMIT 2").fetchall()
    if not schema and create:
        connection.execute(_CREATE)
    elif schema != [("table", _CREATE)]:
        raise AuditIntegrityError("Unexpected audit integrity storage schema")


def _verified_head(connection, settings, anchor):
    sequence = 0
    previous = _GENESIS
    anchor_reconciled = anchor is None
    records = connection.execute(
        "SELECT sequence, substr(event_json, 1, ?), substr(tag, 1, 65) "
        "FROM audit_chain_v1 ORDER BY sequence LIMIT ?",
        (MAX_EVENT_BYTES + 1, MAX_EVENTS + 1),
    )
    for number, payload, tag in records:
        if (number != sequence + 1 or number > MAX_EVENTS or type(payload) is not str
                or not 1 <= len(payload) <= MAX_EVENT_BYTES or not payload.isascii()
                or type(tag) is not str or not _HEX.fullmatch(tag)
                or not hmac.compare_digest(_tag(settings, number, previous, payload), tag)):
            raise AuditIntegrityError("Audit chain verification failed")
        sequence, previous = number, tag
        if anchor and sequence == anchor["sequence"]:
            if not hmac.compare_digest(previous, anchor["tag"]):
                raise AuditIntegrityError("Audit anchor mismatch")
            anchor_reconciled = True
    if not anchor_reconciled:
        raise AuditIntegrityError("Audit anchor is ahead of the stored chain")
    return {"version": VERSION, "stream": settings.stream, "sequence": sequence, "tag": previous}


def append_integrity_event(settings, event):
    """Append to the selected authenticated sink under a durable transaction."""
    if settings.head_path is not None:
        from segmented_audit_integrity import append_segmented_event

        append_segmented_event(settings, event)
        return
    payload = json.dumps(event, ensure_ascii=True, allow_nan=False, sort_keys=True, separators=(",", ":"))
    if len(payload) > MAX_EVENT_BYTES:
        raise AuditIntegrityError("Audit event exceeds integrity storage bound")
    try:
        anchor = _read_anchor(settings)
        if anchor is None:
            settings.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            try:
                settings.path.touch(mode=0o600, exist_ok=False)
            except FileExistsError:
                pass
        if anchor is not None and not settings.path.is_file():
            raise AuditIntegrityError("Anchored audit storage is unavailable")
        with closing(_connect(settings, write=True)) as connection, connection:
            connection.execute("PRAGMA trusted_schema = OFF")
            connection.execute("PRAGMA synchronous = FULL")
            connection.execute("BEGIN IMMEDIATE")
            _verify_schema(connection, create=anchor is None)
            head = _verified_head(connection, settings, anchor)
            if head["sequence"] >= MAX_EVENTS:
                raise AuditIntegrityError("Audit integrity segment is full")
            sequence = head["sequence"] + 1
            connection.execute("INSERT INTO audit_chain_v1 VALUES (?, ?, ?)",
                               (sequence, payload, _tag(settings, sequence, head["tag"], payload)))
    except (OSError, sqlite3.Error):
        raise AuditIntegrityError("Audit integrity storage unavailable") from None


def verify_integrity(settings):
    """Verify a consistent read transaction and return metadata without audit records."""
    if settings.head_path is not None:
        from segmented_audit_integrity import verify_segmented_integrity

        return verify_segmented_integrity(settings)
    try:
        anchor = _read_anchor(settings)
        with closing(_connect(settings, write=False)) as connection, connection:
            connection.execute("PRAGMA trusted_schema = OFF")
            connection.execute("BEGIN")
            _verify_schema(connection, create=False)
            return _verified_head(connection, settings, anchor)
    except (OSError, sqlite3.Error):
        raise AuditIntegrityError("Audit integrity storage unavailable") from None


def main():
    parser = argparse.ArgumentParser(description="Verify the configured authenticated audit sink")
    parser.add_argument("--initialize-segmented", action="store_true", help="Explicitly initialize new v2 storage")
    args = parser.parse_args()
    try:
        settings = AuditIntegritySettings.from_environment()
        if settings is None:
            raise AuditIntegrityError("Audit integrity is unconfigured")
        if args.initialize_segmented:
            from segmented_audit_integrity import initialize_segmented_integrity

            initialize_segmented_integrity(settings)
        print(json.dumps(verify_integrity(settings), sort_keys=True))
    except AuditIntegrityError as error:
        print(json.dumps({"status": "verification_failed", "reason": str(error)}))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
