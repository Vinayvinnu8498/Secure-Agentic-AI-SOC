"""Defensive acceptance of rotated authenticated audit storage and its exact head."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
import shutil
from contextlib import closing
import sqlite3
import subprocess
import sys
from types import MappingProxyType

import pytest

import audit_log
from audit_integrity import AuditIntegritySettings, append_integrity_event, verify_integrity
from segmented_audit_integrity import AuditIntegrityError, VERSION, _transaction, initialize_segmented_integrity


@pytest.fixture
def settings(tmp_path, monkeypatch):
    monkeypatch.setenv("SOC_AUDIT_INTEGRITY_PATH", str(tmp_path / "ledger.sqlite3"))
    monkeypatch.setenv("SOC_AUDIT_INTEGRITY_HEAD_PATH", str(tmp_path / "authority.sqlite3"))
    monkeypatch.setenv("SOC_AUDIT_INTEGRITY_STREAM", "rotated-test")
    monkeypatch.setenv("SOC_AUDIT_INTEGRITY_KEY", "31" * 32)
    monkeypatch.setenv("SOC_AUDIT_INTEGRITY_HEAD_KEY", "62" * 32)
    monkeypatch.delenv("SOC_AUDIT_INTEGRITY_ANCHOR_PATH", raising=False)
    monkeypatch.delenv("SOC_AUDIT_INTEGRITY_KEY_ID", raising=False)
    monkeypatch.delenv("SOC_AUDIT_INTEGRITY_PREVIOUS_KEYS", raising=False)
    monkeypatch.setattr(audit_log, "AUDIT_LOG_PATH", tmp_path / "legacy.jsonl")
    return AuditIntegritySettings.from_environment()


def append(settings, count):
    for event in range(count):
        append_integrity_event(settings, {"event": event, "outcome": "success"})


def backup(original, target):
    with closing(sqlite3.connect(original)) as source, closing(sqlite3.connect(target)) as destination:
        source.backup(destination)


def test_initializer_is_explicit_and_configured_missing_authority_fails_closed(settings):
    with pytest.raises(AuditIntegrityError, match="storage or authority unavailable"):
        append(settings, 1)
    assert not settings.path.exists() and not settings.head_path.exists()
    initialize_segmented_integrity(settings)
    assert verify_integrity(settings)["sequence"] == 0
    with pytest.raises(AuditIntegrityError, match="already exists"):
        initialize_segmented_integrity(settings)
    append(settings, 1)
    settings.head_path.unlink()
    with pytest.raises(AuditIntegrityError, match="storage or authority unavailable"):
        append(settings, 1)
    assert not settings.head_path.exists()


def test_rotation_and_exact_head_survive_reopen_and_route_through_audit_writer(settings, monkeypatch):
    monkeypatch.setattr("segmented_audit_integrity.SEGMENT_EVENTS", 3)
    initialize_segmented_integrity(settings)
    for n in range(8):
        audit_log.write_audit_event("tool_access_allowed", "success", actor_id=f"fixture-actor-{n}")
    assert not audit_log.AUDIT_LOG_PATH.exists()
    with closing(sqlite3.connect(settings.path)) as connection, connection:
        assert connection.execute("SELECT segment, COUNT(*) FROM audit_events_v2 GROUP BY segment").fetchall() == [
            (1, 3), (2, 3), (3, 2),
        ]
        prior = connection.execute("SELECT tag FROM audit_events_v2 WHERE sequence = 3").fetchone()[0]
        assert connection.execute("SELECT prior_tag FROM audit_segments_v2 WHERE segment = 2").fetchone()[0] == prior
    reopened = AuditIntegritySettings.from_environment()
    result = verify_integrity(reopened)
    assert (result["version"], result["sequence"], result["segment"]) == (VERSION, 8, 3)
    append(reopened, 2)
    assert verify_integrity(reopened)["segment"] == 4


def test_cli_initialization_and_fresh_process_verification_emit_only_metadata(settings):
    base = [sys.executable, "-m", "audit_integrity"]
    initialized = subprocess.run([*base, "--initialize-segmented"], capture_output=True, text=True, check=True,
                                 timeout=30)
    assert json.loads(initialized.stdout)["sequence"] == 0
    append_integrity_event(settings, {"synthetic": "private-fixture-value"})
    result = subprocess.run(base, capture_output=True, text=True, check=True, timeout=30)
    assert json.loads(result.stdout) == verify_integrity(settings)
    assert "private-fixture-value" not in result.stdout
    assert settings.key.hex() not in result.stdout and settings.head_key.hex() not in result.stdout


@pytest.mark.parametrize("delete", [
    "DELETE FROM audit_events_v2 WHERE sequence = 5",
    "DELETE FROM audit_events_v2 WHERE sequence >= 4",
    "DELETE FROM audit_segments_v2 WHERE segment = 2",
])
def test_exact_head_rejects_tail_and_rotation_truncation_at_verify_and_append(settings, monkeypatch, delete):
    monkeypatch.setattr("segmented_audit_integrity.SEGMENT_EVENTS", 3)
    initialize_segmented_integrity(settings)
    append(settings, 5)
    with closing(sqlite3.connect(settings.path)) as connection, connection:
        connection.execute(delete)
    with pytest.raises(AuditIntegrityError, match="trusted head"):
        verify_integrity(settings)
    with pytest.raises(AuditIntegrityError, match="trusted head"):
        append(settings, 1)


@pytest.mark.parametrize("sql", [
    "DELETE FROM audit_events_v2 WHERE sequence = 2",
    "UPDATE audit_events_v2 SET event_json = '{}' WHERE sequence = 1",
    "UPDATE audit_events_v2 SET tag = (SELECT tag FROM audit_events_v2 WHERE sequence = 2) WHERE sequence = 1",
    "UPDATE audit_segments_v2 SET prior_tag = (SELECT tag FROM audit_events_v2 WHERE sequence = 1) WHERE segment = 1",
])
def test_complete_scan_detects_historical_deletion_corruption_and_replay(settings, monkeypatch, sql):
    monkeypatch.setattr("segmented_audit_integrity.SEGMENT_EVENTS", 3)
    initialize_segmented_integrity(settings)
    append(settings, 7)
    with closing(sqlite3.connect(settings.path)) as connection, connection:
        connection.execute(sql)
    with pytest.raises(AuditIntegrityError, match="verification failed|authentication failed"):
        verify_integrity(settings)


def test_old_ledger_restore_fails_then_exact_backup_reconciles_and_accepts_writes(settings, tmp_path):
    initialize_segmented_integrity(settings)
    append(settings, 2)
    old = tmp_path / "prior.sqlite3"
    backup(settings.path, old)
    append(settings, 2)
    retained = verify_integrity(settings)
    recent = tmp_path / "head.sqlite3"
    backup(settings.path, recent)
    shutil.copyfile(old, settings.path)
    with pytest.raises(AuditIntegrityError, match="trusted head"):
        verify_integrity(settings)
    with pytest.raises(AuditIntegrityError, match="trusted head"):
        append(settings, 1)
    shutil.copyfile(recent, settings.path)
    assert verify_integrity(settings) == retained
    append(settings, 1)
    assert verify_integrity(settings)["sequence"] == 5


def test_older_authenticated_authority_restore_is_rejected_against_newer_ledger(settings, tmp_path):
    initialize_segmented_integrity(settings)
    append(settings, 2)
    old = tmp_path / "prior-authority.sqlite3"
    backup(settings.head_path, old)
    append(settings, 1)
    shutil.copyfile(old, settings.head_path)
    with pytest.raises(AuditIntegrityError, match="trusted head"):
        verify_integrity(settings)


def test_unsigned_and_cross_stream_head_changes_are_rejected(settings):
    initialize_segmented_integrity(settings)
    append(settings, 2)
    with pytest.raises(AuditIntegrityError, match="authority is unavailable"):
        verify_integrity(replace(settings, stream="other-scope"))
    with closing(sqlite3.connect(settings.head_path)) as connection, connection:
        connection.execute("UPDATE audit_head_v2 SET sequence = 1")
    with pytest.raises(AuditIntegrityError, match="authority authentication failed"):
        verify_integrity(settings)


def test_rotation_authenticates_old_key_history_and_rejects_reactivation(settings, monkeypatch):
    initialize_segmented_integrity(settings)
    append(settings, 2)
    monkeypatch.setenv("SOC_AUDIT_INTEGRITY_KEY", "83" * 32)
    monkeypatch.setenv("SOC_AUDIT_INTEGRITY_KEY_ID", "second")
    monkeypatch.setenv("SOC_AUDIT_INTEGRITY_PREVIOUS_KEYS", json.dumps({"primary": settings.key.hex()}))
    rotated = AuditIntegritySettings.from_environment()
    append(rotated, 2)
    assert verify_integrity(rotated)["segment"] == 2
    with pytest.raises(AuditIntegrityError, match="verification key unavailable"):
        verify_integrity(replace(rotated, previous_keys=MappingProxyType({})))
    retired = replace(settings, previous_keys=MappingProxyType({"second": rotated.key}))
    with pytest.raises(AuditIntegrityError, match="retired key ID"):
        append(retired, 1)
    assert verify_integrity(rotated)["sequence"] == 4
    with pytest.raises(AuditIntegrityError, match="authority authentication failed"):
        verify_integrity(replace(rotated, head_key=b"n" * 32))


def test_wrong_event_key_and_ambiguous_key_id_are_denied(settings, monkeypatch):
    initialize_segmented_integrity(settings)
    append(settings, 1)
    with pytest.raises(AuditIntegrityError, match="segment authentication failed"):
        verify_integrity(replace(settings, key=b"x" * 32))
    monkeypatch.setenv("SOC_AUDIT_INTEGRITY_PREVIOUS_KEYS", json.dumps({"primary": settings.key.hex()}))
    with pytest.raises(AuditIntegrityError, match="historical audit key configuration"):
        AuditIntegritySettings.from_environment()


def test_competing_writers_agree_after_rotation_and_uncommitted_changes_roll_back(settings, monkeypatch):
    monkeypatch.setattr("segmented_audit_integrity.SEGMENT_EVENTS", 5)
    initialize_segmented_integrity(settings)
    with ThreadPoolExecutor(max_workers=4) as workers:
        list(workers.map(lambda number: append_integrity_event(settings, {"worker": number}), range(21)))
    before = verify_integrity(settings)
    assert (before["sequence"], before["segment"]) == (21, 5)
    with pytest.raises(RuntimeError, match="simulation"):
        with _transaction(settings, write=True) as connection:
            connection.execute("DELETE FROM audit_events_v2 WHERE sequence = 21")
            connection.execute("UPDATE authority.audit_head_v2 SET sequence = 20")
            raise RuntimeError("uncommitted interruption simulation")
    assert verify_integrity(settings) == before


def test_wal_and_v1_configuration_cannot_bypass_the_two_store_integrity(settings):
    initialize_segmented_integrity(settings)
    append(settings, 1)
    legacy = replace(settings, head_path=None, head_key=None)
    with pytest.raises(AuditIntegrityError, match="Unexpected audit integrity storage schema"):
        verify_integrity(legacy)
    with closing(sqlite3.connect(settings.head_path)) as connection, connection:
        assert connection.execute("PRAGMA journal_mode = WAL").fetchone() == ("wal",)
    with pytest.raises(AuditIntegrityError, match="requires rollback journals"):
        verify_integrity(settings)
    with pytest.raises(AuditIntegrityError, match="requires rollback journals"):
        append(settings, 1)
