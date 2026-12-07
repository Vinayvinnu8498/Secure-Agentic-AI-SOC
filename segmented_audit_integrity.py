"""Bounded authenticated audit segments and durable exact-head reconciliation."""

from contextlib import closing, contextmanager
from dataclasses import dataclass
import hmac
import json
import re
import sqlite3


VERSION = "soc-audit-hmac-sha256-v2"
SEGMENT_EVENTS = 4096
MAX_EVENT_BYTES = 4096
_MAX_SEQUENCE = (1 << 63) - 1
_GENESIS = "0" * 64
_HEX = re.compile(r"[0-9a-f]{64}")
_LABEL = re.compile(r"[A-Za-z0-9_-]{1,64}")
_SEGMENTS = ("CREATE TABLE audit_segments_v2 (segment INTEGER PRIMARY KEY CHECK(segment > 0), "
             "first_sequence INTEGER NOT NULL, prior_tag TEXT NOT NULL, key_id TEXT NOT NULL, tag TEXT NOT NULL)")
_EVENTS = ("CREATE TABLE audit_events_v2 (sequence INTEGER PRIMARY KEY CHECK(sequence > 0), "
           "segment INTEGER NOT NULL, event_json TEXT NOT NULL, tag TEXT NOT NULL)")
_HEAD = ("CREATE TABLE audit_head_v2 (singleton INTEGER PRIMARY KEY CHECK(singleton = 1), stream TEXT NOT NULL, "
         "sequence INTEGER NOT NULL, segment INTEGER NOT NULL, event_tag TEXT NOT NULL, segment_tag TEXT NOT NULL, "
         "tag TEXT NOT NULL)")


class AuditIntegrityError(RuntimeError):
    """Sanitized fail-closed result for an audit integrity or storage fault."""


@dataclass(frozen=True)
class _Position:
    sequence: int = 0
    segment: int = 0
    event_tag: str = _GENESIS
    segment_tag: str = _GENESIS


@dataclass(frozen=True)
class _Segment:
    number: int
    first_sequence: int
    prior_tag: str
    key_id: str
    tag: str


def _bounded_number(value):
    return type(value) is int and 0 <= value <= _MAX_SEQUENCE


def _valid_tag(value):
    return type(value) is str and _HEX.fullmatch(value) is not None


def _mac(key, stream, purpose, *fields):
    encoded = json.dumps([VERSION, stream, purpose, *fields], separators=(",", ":"), ensure_ascii=True)
    return hmac.digest(key, encoded.encode("ascii"), "sha256").hex()


def _head_tag(settings, position):
    return _mac(settings.head_key, settings.stream, "head", position.sequence, position.segment,
                position.event_tag, position.segment_tag)


def _segment_tag(settings, key, number, sequence, previous, key_id):
    return _mac(key, settings.stream, "segment", number, sequence, previous, key_id)


def _event_tag(settings, key, sequence, segment_tag, previous, payload):
    return _mac(key, settings.stream, "event", sequence, segment_tag, previous, payload)


def _event_key(settings, key_id):
    key = settings.key if key_id == settings.key_id else settings.previous_keys.get(key_id)
    if key is None:
        raise AuditIntegrityError("Audit segment verification key unavailable")
    return key


def _configuration(settings):
    if (settings.head_path is None or settings.anchor_path is not None or settings.head_path == settings.path
            or not isinstance(settings.head_key, bytes) or len(settings.head_key) != 32
            or not isinstance(settings.key, bytes) or len(settings.key) != 32
            or hmac.compare_digest(settings.key, settings.head_key)
            or not _LABEL.fullmatch(settings.stream) or not _LABEL.fullmatch(settings.key_id)):
        raise AuditIntegrityError("Invalid segmented audit integrity configuration")


@contextmanager
def _transaction(settings, *, write):
    _configuration(settings)
    if (settings.path.samefile(settings.head_path)
            or settings.path.stat().st_dev != settings.head_path.stat().st_dev):
        raise AuditIntegrityError("Segmented ledger and authority must be distinct files on a local volume")
    mode = "rw" if write else "ro"
    with closing(sqlite3.connect(settings.path.as_uri() + "?mode=" + mode, uri=True, timeout=5)) as connection:
        connection.execute("PRAGMA trusted_schema = OFF")
        connection.execute("ATTACH DATABASE ? AS authority", (settings.head_path.as_uri() + "?mode=" + mode,))
        if (connection.execute("PRAGMA main.journal_mode").fetchone() != ("delete",)
                or connection.execute("PRAGMA authority.journal_mode").fetchone() != ("delete",)):
            raise AuditIntegrityError("Segmented audit integrity requires rollback journals")
        if write:
            connection.execute("PRAGMA main.synchronous = FULL")
            connection.execute("PRAGMA authority.synchronous = FULL")
        with connection:
            connection.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield connection


def _verify_schema(connection):
    main = connection.execute("SELECT type, sql FROM main.sqlite_schema ORDER BY name LIMIT 3").fetchall()
    authority = connection.execute("SELECT type, sql FROM authority.sqlite_schema LIMIT 2").fetchall()
    if main != [("table", _EVENTS), ("table", _SEGMENTS)] or authority != [("table", _HEAD)]:
        raise AuditIntegrityError("Unexpected segmented audit integrity storage schema")


def initialize_segmented_integrity(settings):
    """Bootstrap a fresh stream explicitly. Never recreate an existing authority."""
    _configuration(settings)
    if settings.path.exists() or settings.head_path.exists():
        raise AuditIntegrityError("Audit ledger or authority already exists")
    try:
        for path in (settings.path, settings.head_path):
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            path.touch(mode=0o600, exist_ok=False)
        with _transaction(settings, write=True) as connection:
            connection.execute(_SEGMENTS)
            connection.execute(_EVENTS)
            connection.execute(_HEAD.replace("CREATE TABLE ", "CREATE TABLE authority.", 1))
            empty = _Position()
            connection.execute("INSERT INTO authority.audit_head_v2 VALUES (1, ?, 0, 0, ?, ?, ?)",
                               (settings.stream, empty.event_tag, empty.segment_tag, _head_tag(settings, empty)))
    except (OSError, ValueError, sqlite3.Error):
        raise AuditIntegrityError("Segmented audit initialization unavailable") from None


def _read_head(connection, settings):
    row = connection.execute(
        "SELECT stream, sequence, segment, substr(event_tag, 1, 65), substr(segment_tag, 1, 65), substr(tag, 1, 65) "
        "FROM authority.audit_head_v2 WHERE singleton = 1"
    ).fetchone()
    if row is None or row[0] != settings.stream:
        raise AuditIntegrityError("Audit head authority is unavailable")
    position = _Position(*row[1:5])
    if (not _bounded_number(position.sequence) or not _bounded_number(position.segment)
            or not position.segment <= position.sequence
            or not _valid_tag(position.event_tag) or not _valid_tag(position.segment_tag)
            or not _valid_tag(row[5]) or (position.sequence == 0 and position != _Position())
            or (position.sequence > 0 and position.segment == 0)
            or not hmac.compare_digest(row[5], _head_tag(settings, position))):
        raise AuditIntegrityError("Audit head authority authentication failed")
    return position


def _validate_segment(settings, row):
    segment = _Segment(*row)
    if (not _bounded_number(segment.number) or not _bounded_number(segment.first_sequence)
            or not 1 <= segment.number <= segment.first_sequence or not _valid_tag(segment.prior_tag)
            or type(segment.key_id) is not str or not _LABEL.fullmatch(segment.key_id)
            or not _valid_tag(segment.tag)):
        raise AuditIntegrityError("Audit segment authentication failed")
    key = _event_key(settings, segment.key_id)
    expected = _segment_tag(settings, key, segment.number, segment.first_sequence, segment.prior_tag, segment.key_id)
    if not hmac.compare_digest(segment.tag, expected):
        raise AuditIntegrityError("Audit segment authentication failed")
    return segment, key


_EVENT_COLUMNS = "sequence, segment, substr(event_json, 1, ?), substr(tag, 1, 65)"
_SEGMENT_COLUMNS = "segment, first_sequence, substr(prior_tag, 1, 65), substr(key_id, 1, 65), substr(tag, 1, 65)"


def _validate_event(settings, row, sequence, segment, key, previous):
    number, segment_number, payload, tag = row
    if (number != sequence or segment_number != segment.number
            or not segment.first_sequence <= number < segment.first_sequence + SEGMENT_EVENTS
            or type(payload) is not str or not 1 <= len(payload) <= MAX_EVENT_BYTES or not payload.isascii()
            or not _valid_tag(tag)
            or not hmac.compare_digest(tag, _event_tag(settings, key, number, segment.tag, previous, payload))):
        raise AuditIntegrityError("Segmented audit chain verification failed")
    return tag


def _verified_tip(connection, settings, head):
    event_row = connection.execute(
        f"SELECT {_EVENT_COLUMNS} FROM audit_events_v2 ORDER BY sequence DESC LIMIT 1", (MAX_EVENT_BYTES + 1,)
    ).fetchone()
    segment_row = connection.execute(
        f"SELECT {_SEGMENT_COLUMNS} FROM audit_segments_v2 ORDER BY segment DESC LIMIT 1"
    ).fetchone()
    if head.sequence == 0 and event_row is None and segment_row is None:
        return None
    if (event_row is None or segment_row is None or event_row[0] != head.sequence or event_row[1] != head.segment
            or segment_row[0] != head.segment or segment_row[4] != head.segment_tag or event_row[3] != head.event_tag):
        raise AuditIntegrityError("Audit ledger does not match the trusted head")
    segment, key = _validate_segment(settings, segment_row)
    if head.sequence == 1:
        previous = _GENESIS
    else:
        prior_row = connection.execute("SELECT segment, substr(tag, 1, 65) FROM audit_events_v2 WHERE sequence = ?",
                                       (head.sequence - 1,)).fetchone()
        prior_segment = segment.number - int(segment.first_sequence == head.sequence)
        if prior_row is None or prior_row[0] != prior_segment or not _valid_tag(prior_row[1]):
            raise AuditIntegrityError("Audit head predecessor is unavailable")
        previous = prior_row[1]
    if head.sequence == segment.first_sequence and not hmac.compare_digest(segment.prior_tag, previous):
        raise AuditIntegrityError("Audit segment predecessor mismatch")
    _validate_event(settings, event_row, head.sequence, segment, key, previous)
    return segment


def append_segmented_event(settings, event):
    """Authenticate a constant number of indexed records and rotate as needed."""
    try:
        payload = json.dumps(event, ensure_ascii=True, allow_nan=False, sort_keys=True, separators=(",", ":"))
    except (TypeError, ValueError, RecursionError):
        raise AuditIntegrityError("Invalid segmented audit event") from None
    if len(payload) > MAX_EVENT_BYTES:
        raise AuditIntegrityError("Audit event exceeds integrity storage bound")
    try:
        with _transaction(settings, write=True) as connection:
            _verify_schema(connection)
            head = _read_head(connection, settings)
            segment = _verified_tip(connection, settings, head)
            if head.sequence == _MAX_SEQUENCE:
                raise AuditIntegrityError("Audit sequence exhausted")
            sequence = head.sequence + 1
            rotating_key = segment is not None and settings.key_id != segment.key_id
            if rotating_key and connection.execute(
                    "SELECT 1 FROM audit_segments_v2 WHERE key_id = ? LIMIT 1", (settings.key_id,)).fetchone():
                raise AuditIntegrityError("Audit key rotation cannot return to a retired key ID")
            if segment is None or rotating_key or sequence >= segment.first_sequence + SEGMENT_EVENTS:
                number = head.segment + 1
                tag = _segment_tag(settings, settings.key, number, sequence, head.event_tag, settings.key_id)
                segment = _Segment(number, sequence, head.event_tag, settings.key_id, tag)
                connection.execute("INSERT INTO audit_segments_v2 VALUES (?, ?, ?, ?, ?)",
                                   (number, sequence, head.event_tag, settings.key_id, tag))
            tag = _event_tag(settings, settings.key, sequence, segment.tag, head.event_tag, payload)
            connection.execute("INSERT INTO audit_events_v2 VALUES (?, ?, ?, ?)", (sequence, segment.number, payload, tag))
            committed = _Position(sequence, segment.number, tag, segment.tag)
            connection.execute(
                "UPDATE authority.audit_head_v2 SET sequence = ?, segment = ?, event_tag = ?, segment_tag = ?, tag = ? "
                "WHERE singleton = 1",
                (sequence, segment.number, tag, segment.tag, _head_tag(settings, committed)),
            )
    except (OSError, ValueError, sqlite3.Error):
        raise AuditIntegrityError("Segmented audit storage or authority unavailable") from None


def verify_segmented_integrity(settings):
    """Stream and authenticate each historical record, then reconcile the exact head."""
    try:
        with _transaction(settings, write=False) as connection:
            _verify_schema(connection)
            trusted = _read_head(connection, settings)
            _verified_tip(connection, settings, trusted)
            position = _Position()
            descriptors = connection.execute(f"SELECT {_SEGMENT_COLUMNS} FROM audit_segments_v2 ORDER BY segment")
            rows = iter(connection.execute(f"SELECT {_EVENT_COLUMNS} FROM audit_events_v2 ORDER BY sequence",
                                           (MAX_EVENT_BYTES + 1,)))
            next_row = next(rows, None)
            used_keys = set()
            previous_key_id = None
            previous_count = 0
            for row in descriptors:
                segment, key = _validate_segment(settings, row)
                if (segment.number != position.segment + 1 or segment.first_sequence != position.sequence + 1
                        or not hmac.compare_digest(segment.prior_tag, position.event_tag)
                        or (segment.key_id == previous_key_id and previous_count != SEGMENT_EVENTS)
                        or (segment.key_id != previous_key_id and segment.key_id in used_keys)):
                    raise AuditIntegrityError("Audit segment continuity verification failed")
                count = 0
                while next_row is not None and next_row[1] == segment.number:
                    seq = position.sequence + 1
                    tag = _validate_event(settings, next_row, seq, segment, key, position.event_tag)
                    position = _Position(seq, segment.number, tag, segment.tag)
                    count += 1
                    next_row = next(rows, None)
                if count == 0:
                    raise AuditIntegrityError("Audit segment is empty")
                used_keys.add(segment.key_id)
                previous_key_id, previous_count = segment.key_id, count
            if next_row is not None or position != trusted:
                raise AuditIntegrityError("Audit ledger does not match the trusted head")
    except (OSError, ValueError, sqlite3.Error):
        raise AuditIntegrityError("Segmented audit storage or authority unavailable") from None
    return {"version": VERSION, "stream": settings.stream, "sequence": position.sequence,
            "segment": position.segment, "tag": position.event_tag}
