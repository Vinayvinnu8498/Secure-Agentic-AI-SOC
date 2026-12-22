"""Exercise the authenticated audit path with a temporary synthetic ledger."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import asyncio
import json
from pathlib import Path
from contextlib import closing
import sqlite3
import subprocess
import sys

import pytest

import audit_integrity
import audit_log
from audit_integrity import AuditIntegrityError, AuditIntegritySettings, verify_integrity


@pytest.fixture
def settings(tmp_path, monkeypatch):
    monkeypatch.setattr(audit_log, "AUDIT_LOG_PATH", tmp_path / "legacy.jsonl")
    monkeypatch.setenv("SOC_AUDIT_INTEGRITY_PATH", str(tmp_path / "integrity.sqlite3"))
    monkeypatch.setenv("SOC_AUDIT_INTEGRITY_KEY", "12" * 32)
    monkeypatch.setenv("SOC_AUDIT_INTEGRITY_STREAM", "test-ledger")
    monkeypatch.delenv("SOC_AUDIT_INTEGRITY_ANCHOR_PATH", raising=False)
    return AuditIntegritySettings.from_environment()


def record(actor="fixture-owner"):
    return audit_log.write_audit_event("tool_access_allowed", "success", actor_id=actor)


def test_integrity_uses_a_separate_sink_and_restarts(settings):
    first = record()
    second = record("second-operator")
    assert not audit_log.AUDIT_LOG_PATH.exists()
    with closing(sqlite3.connect(settings.path)) as connection, connection:
        rows = connection.execute("SELECT event_json FROM audit_chain_v1 ORDER BY sequence").fetchall()
    assert [json.loads(row[0]) for row in rows] == [first, second]
    head = verify_integrity(settings)
    assert head["sequence"] == 2
    # A fresh Python process needs no cached in-memory state to verify the stream.
    completed = subprocess.run([sys.executable, "-m", "audit_integrity"], cwd=Path(audit_integrity.__file__).parent,
                               capture_output=True, text=True, check=True, timeout=20)
    assert json.loads(completed.stdout) == head
    assert "fixture-owner" not in completed.stdout
    assert settings.key.hex() not in completed.stdout
    record()
    assert verify_integrity(settings)["sequence"] == 3


def test_integrity_serializes_competing_database_writers(settings):
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(lambda n: record(f"fixture-{n}"), range(16)))
    assert verify_integrity(settings)["sequence"] == 16
    with closing(sqlite3.connect(settings.path)) as connection, connection:
        rows = connection.execute("SELECT event_json FROM audit_chain_v1 ORDER BY sequence").fetchall()
    assert {json.loads(row[0])["actor_id"] for row in rows} == {f"fixture-{n}" for n in range(16)}


@pytest.mark.parametrize("statement", [
    "UPDATE audit_chain_v1 SET event_json = '{\"outcome\":\"success\"}' WHERE sequence = 1",
    "DELETE FROM audit_chain_v1 WHERE sequence = 2",
    "UPDATE audit_chain_v1 SET sequence = sequence + 5",
    "INSERT INTO audit_chain_v1 SELECT 4, event_json, tag FROM audit_chain_v1 WHERE sequence = 1",
    "UPDATE audit_chain_v1 SET tag = tag || '0' WHERE sequence = 2",
])
def test_modified_removed_reordered_or_replayed_rows_block_further_writes(settings, statement):
    for _ in range(3):
        record()
    with closing(sqlite3.connect(settings.path)) as connection, connection:
        connection.execute(statement)
        count = connection.execute("SELECT COUNT(*) FROM audit_chain_v1").fetchone()[0]
    with pytest.raises(AuditIntegrityError, match="verification failed"):
        verify_integrity(settings)
    with pytest.raises(AuditIntegrityError, match="verification failed"):
        record()
    with closing(sqlite3.connect(settings.path)) as connection, connection:
        assert connection.execute("SELECT COUNT(*) FROM audit_chain_v1").fetchone()[0] == count
    assert not audit_log.AUDIT_LOG_PATH.exists()


@pytest.mark.parametrize("changes", [{"stream": "different-stream"}, {"key": b"z" * 32}])
def test_cross_stream_or_wrong_key_fails(settings, changes):
    record()
    with pytest.raises(AuditIntegrityError, match="verification failed"):
        verify_integrity(replace(settings, **changes))


def test_independently_retained_prefix_detects_truncation(settings, tmp_path, monkeypatch):
    for _ in range(3):
        record()
    retained = verify_integrity(settings)
    marker = tmp_path / "independent-anchor.json"
    marker.write_text(json.dumps(retained), encoding="utf-8")
    monkeypatch.setenv("SOC_AUDIT_INTEGRITY_ANCHOR_PATH", str(marker))
    anchored = AuditIntegritySettings.from_environment()
    record()
    assert verify_integrity(anchored)["sequence"] == 4
    assert json.loads(marker.read_text(encoding="utf-8")) == retained
    with closing(sqlite3.connect(settings.path)) as connection, connection:
        connection.execute("DELETE FROM audit_chain_v1 WHERE sequence >= 3")
    assert verify_integrity(settings)["sequence"] == 2
    with pytest.raises(AuditIntegrityError, match="anchor is ahead"):
        verify_integrity(anchored)
    with pytest.raises(AuditIntegrityError, match="anchor is ahead"):
        record()


def test_missing_or_forged_anchor_blocks_appends_without_creating_database(settings, tmp_path, monkeypatch):
    marker = tmp_path / "missing-anchor.json"
    monkeypatch.setenv("SOC_AUDIT_INTEGRITY_ANCHOR_PATH", str(marker))
    with pytest.raises(AuditIntegrityError, match="anchor unavailable"):
        record()
    assert not settings.path.exists()
    marker.write_text(json.dumps({"version": audit_integrity.VERSION, "stream": settings.stream,
                                  "sequence": 1, "tag": "0" * 64}), encoding="utf-8")
    with pytest.raises(AuditIntegrityError, match="Anchored audit storage is unavailable"):
        record()
    assert not settings.path.exists()
    monkeypatch.delenv("SOC_AUDIT_INTEGRITY_ANCHOR_PATH")
    record()
    monkeypatch.setenv("SOC_AUDIT_INTEGRITY_ANCHOR_PATH", str(marker))
    with pytest.raises(AuditIntegrityError, match="anchor mismatch"):
        record()


def test_partial_configuration_never_falls_back_to_unverified_output(settings, monkeypatch):
    monkeypatch.delenv("SOC_AUDIT_INTEGRITY_KEY")
    with pytest.raises(AuditIntegrityError, match="Incomplete"):
        record()
    assert not audit_log.AUDIT_LOG_PATH.exists()
    assert not settings.path.exists()


def test_unexpected_schema_and_cap_are_rejected(settings, monkeypatch):
    monkeypatch.setattr(audit_integrity, "MAX_EVENTS", 1)
    record()
    with pytest.raises(AuditIntegrityError, match="segment is full"):
        record()
    with closing(sqlite3.connect(settings.path)) as connection, connection:
        connection.execute("CREATE TABLE foreign_data (id INTEGER)")
    with pytest.raises(AuditIntegrityError, match="Unexpected.*schema"):
        verify_integrity(settings)


def test_uncommitted_append_rolls_back_after_connection_loss(settings):
    record()
    head = verify_integrity(settings)
    connection = sqlite3.connect(settings.path)
    connection.execute("BEGIN IMMEDIATE")
    connection.execute("INSERT INTO audit_chain_v1 VALUES (2, ?, ?)", ("{}", "0" * 64))
    connection.close()
    assert verify_integrity(settings) == head
    record()
    assert verify_integrity(settings)["sequence"] == 2


def test_microsoft_gateway_rejects_access_before_provider_when_audit_corrupt(settings):
    from microsoft_evidence_gateway import EvidenceGrant, MicrosoftEvidenceGateway
    from review_service import ReviewerContext

    record()
    with closing(sqlite3.connect(settings.path)) as connection, connection:
        connection.execute("UPDATE audit_chain_v1 SET event_json = '{}' WHERE sequence = 1")
    scope_start = datetime.now(timezone.utc) - timedelta(minutes=5)
    scope_end = scope_start + timedelta(minutes=4)
    actor = ReviewerContext("fixture-owner", "security_analyst")
    grant = EvidenceGrant("fixture-case", actor.user_id, frozenset({"entra_signins"}),
                          scope_start, scope_end, scope_end + timedelta(hours=1))

    class GuardProvider:
        async def retrieve(self, *_args, **_kwargs):
            pytest.fail("Provider must not run after the audit integrity failure")

    def write(event):
        audit_log.write_audit_event(
            "microsoft_evidence_" + event["outcome"], event["outcome"],
            tool_name="lookup_microsoft_evidence",
            microsoft_metadata={key: event[key] for key in ("request_id", "capability", "record_count") if key in event},
        )
        return True

    gateway = MicrosoftEvidenceGateway(service=GuardProvider(), grant_lookup=lambda _: grant, audit_writer=write)
    with pytest.raises(AuditIntegrityError, match="verification failed"):
        asyncio.run(gateway.retrieve(actor, case_id=grant.case_id, capability="entra_signins",
                                    start=scope_start, end=scope_end))
