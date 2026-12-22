"""P5 hardening part 1: no raw secrets at rest, legacy cleanup, audited result reads."""

import asyncio
import base64
import hashlib
import json
import os
from contextlib import closing
import sqlite3
import time
from typing import TypedDict
from unittest.mock import patch

import pytest

import legacy_storage_cleanup as cleanup
import storage_privacy_scan as scanner
from test_ingress_privacy_persistence import alert, isolated  # noqa: F401  (fixture)


SECRET = "Vlab-Stored-Secret-77"
LEAK = "5e2b9a1c-0d3f-4b7e-9a11-2c3d4e5f6071"
CLEAN = "6f3cab2d-1e40-4c8f-8b22-3d4e5f607182"
FORMS = {
    "assignment": f"password={SECRET}",
    "base64": base64.b64encode(f"client_secret={SECRET}".encode()).decode(),
    "aws": "AKIAVLABSTOREDKEY001",
    "zero_width": f"pass​word={SECRET}",
}


@pytest.mark.parametrize("form", sorted(FORMS))
def test_current_alert_path_stores_no_credentials_at_rest(isolated, form):  # noqa: F811
    client, headers, _compiled, path = isolated
    response = client.post("/alerts/agent/investigate", json=alert(f"Observed note: {FORMS[form]}"), headers=headers)
    assert response.status_code == 200
    report = scanner.scan([path.parent])
    assert report["errors"] == [] and report["totals"].get("credential", 0) == 0
    for db_file in path.parent.glob(path.name + "*"):
        assert SECRET.encode() not in db_file.read_bytes()
        assert b"AKIAVLABSTOREDKEY001" not in db_file.read_bytes()


# ---------------------------------------------------------------------------
# Legacy cleanup against real LangGraph checkpoints
# ---------------------------------------------------------------------------

class _State(TypedDict):
    note: str


def _graph(saver):
    from langgraph.graph import END, START, StateGraph

    builder = StateGraph(_State)
    builder.add_node("keep", lambda state: {"note": state["note"]})
    builder.add_edge(START, "keep")
    builder.add_edge("keep", END)
    return builder.compile(checkpointer=saver)


@pytest.fixture
def legacy_store(tmp_path):
    from persistent_state import PersistentInvestigationOwners, create_checkpointer

    database = tmp_path / "state" / "investigations.sqlite3"
    database.parent.mkdir()
    saver = create_checkpointer(database)
    graph = _graph(saver)
    graph.invoke({"note": f"legacy alert {FORMS['assignment']}"}, {"configurable": {"thread_id": LEAK}})
    graph.invoke({"note": "clean alert from ENT1-account-" + "ab" * 32}, {"configurable": {"thread_id": CLEAN}})
    saver.conn.close()
    owners = PersistentInvestigationOwners(database)
    owners[LEAK] = "analyst-a"
    owners[CLEAN] = "analyst-a"
    return database, tmp_path / "backup"


def _digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_dry_run_reports_counts_and_changes_nothing(legacy_store, capsys):
    database, _ = legacy_store
    before = _digest(database)
    assert cleanup.main([str(database)]) == 0
    output = capsys.readouterr().out
    report = json.loads(output[:output.rindex("}") + 1])
    assert report["applied"] is False and report["affected_threads"] == 1
    assert report["affected_rows"]["checkpoints"] >= 1
    assert SECRET not in output and LEAK not in output
    assert _digest(database) == before


def test_apply_requires_external_verified_backup(legacy_store):
    database, _ = legacy_store
    with pytest.raises(cleanup.CleanupError, match="backup-dir"):
        cleanup.cleanup(database, apply=True)
    with pytest.raises(cleanup.CleanupError, match="outside the repository"):
        cleanup.cleanup(database, apply=True, backup_dir=cleanup.ROOT / "logs" / "unsafe-backup")


def test_apply_removes_only_affected_threads_and_proves_clean(legacy_store):
    from persistent_state import PersistentInvestigationOwners, create_checkpointer

    database, backup_dir = legacy_store
    original_counts = None
    with closing(sqlite3.connect(database)) as connection, connection:
        original_counts = cleanup._row_counts(connection)
    report = cleanup.cleanup(database, backup_dir=backup_dir, apply=True, vacuum=True)
    assert report["applied"] is True and report["rescan_totals"].get("credential", 0) == 0
    assert report["rescan_raw_file_credential_matches"] == 0
    backup = backup_dir / report["backup_file"]
    assert hashlib.sha256(backup.read_bytes()).hexdigest() == report["backup_sha256"]
    with closing(sqlite3.connect(backup)) as connection, connection:
        assert cleanup._row_counts(connection) == original_counts
    receipt = (backup_dir / report["receipt_file"]).read_text(encoding="utf-8")
    assert SECRET not in receipt and LEAK not in receipt
    for stored in database.parent.glob(database.name + "*"):
        assert SECRET.encode() not in stored.read_bytes()
    saver = create_checkpointer(database)
    try:
        graph = _graph(saver)
        assert graph.get_state({"configurable": {"thread_id": LEAK}}).values == {}
        assert graph.get_state({"configurable": {"thread_id": CLEAN}}).values["note"].startswith("clean alert")
    finally:
        saver.conn.close()
    assert dict(PersistentInvestigationOwners(database)) == {LEAK: "analyst-a", CLEAN: "analyst-a"}


def test_locked_database_is_refused_without_changes(legacy_store):
    database, backup_dir = legacy_store
    holder = sqlite3.connect(database, isolation_level=None)
    holder.execute("BEGIN IMMEDIATE")
    try:
        with pytest.raises(cleanup.CleanupError, match="in use"):
            cleanup.cleanup(database, backup_dir=backup_dir, apply=True)
    finally:
        holder.execute("ROLLBACK")
        holder.close()
    assert SECRET.encode() in database.read_bytes() or cleanup.affected_threads(sqlite3.connect(database))[0]


# ---------------------------------------------------------------------------
# Audited reads of adaptive reports and correlation reviews
# ---------------------------------------------------------------------------

def _run_api(tmp_path, scenario):
    import httpx
    import httpx2
    import jwt
    import adaptive_graph
    import audit_log
    import main
    from auth import JWT_ALGORITHM, JWT_AUDIENCE, JWT_ISSUER
    from evaluations.diagnostics.verification_investigation_lab import END, START, lab_environment
    from mcp_server import mcp

    case = {"id": "read-audit", "family": "network", "native_process_links": True,
            "authorized_capabilities": ["identity_signins", "endpoint_processes", "network_activity"],
            "events": [{"id": "p1", "kind": "process", "minute": 125, "instance": "k1"},
                       {"id": "n1", "kind": "network", "minute": 130, "instance": "k1"}]}

    def headers(user):
        now = int(time.time())
        return {"Authorization": "Bearer " + jwt.encode(
            dict(sub=user, role="security_analyst", iss=JWT_ISSUER, aud=JWT_AUDIENCE, iat=now, nbf=now,
                 exp=now + 300), os.environ["SOC_JWT_SECRET"], algorithm=JWT_ALGORITHM)}

    async def run():
        app = mcp.streamable_http_app()
        async with mcp.session_manager.run():
            with lab_environment(case, tmp_path) as lab:
                acquisition = adaptive_graph.execute_adaptive_retrieval

                async def local(**kwargs):
                    return await acquisition(**kwargs, transport=httpx2.ASGITransport(app=app))

                endpoint = f"/alerts/agent/investigations/{lab['thread_id']}"
                with patch.object(adaptive_graph, "execute_adaptive_retrieval", local):
                    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app),
                                                 base_url="http://testserver") as client:
                        started = await client.post(endpoint + "/adaptive", headers=headers(lab["actor"].user_id),
                                                    json={"incident_family": "network", "start": START.isoformat(),
                                                          "end": END.isoformat(),
                                                          "reasoning_policy": "verification_driven"})
                        assert started.status_code == 200, started.text
                        return await scenario(client, endpoint, headers, lab, audit_log)

    return asyncio.run(run())


def _events(audit_log):
    return [json.loads(line) for line in audit_log.AUDIT_LOG_PATH.read_text(encoding="utf-8").splitlines()]


def test_owner_reads_are_audited_and_foreign_reads_recorded_as_denied(tmp_path):
    async def scenario(client, endpoint, headers, lab, audit_log):
        owner = headers(lab["actor"].user_id)
        assert (await client.get(endpoint + "/adaptive/report", headers=owner)).status_code == 200
        assert (await client.get(endpoint + "/correlation", headers=owner)).status_code == 200
        foreign = await client.get(endpoint + "/adaptive/report", headers=headers("unrelated-analyst"))
        assert foreign.status_code == 404
        return lab["thread_id"], lab["actor"].user_id, _events(audit_log)

    thread, owner, events = _run_api(tmp_path, scenario)
    reads = [(e["event_type"], e["outcome"], e["actor_id"]) for e in events if e.get("thread_id") == thread
             and e["event_type"] in {"adaptive_report_viewed", "adaptive_correlation_viewed", "adaptive_read_denied"}]
    assert reads == [("adaptive_report_viewed", "success", owner),
                     ("adaptive_correlation_viewed", "success", owner),
                     ("adaptive_read_denied", "denied", "unrelated-analyst")]


def test_read_is_refused_when_it_cannot_be_audited(tmp_path):
    async def scenario(client, endpoint, headers, lab, audit_log):
        original = audit_log.write_audit_event

        def failing(event_type, *args, **kwargs):
            if event_type in {"adaptive_report_viewed", "adaptive_correlation_viewed"}:
                raise OSError("audit store unavailable")
            return original(event_type, *args, **kwargs)

        owner = headers(lab["actor"].user_id)
        with patch.object(audit_log, "write_audit_event", failing):
            report = await client.get(endpoint + "/adaptive/report", headers=owner)
            correlation = await client.get(endpoint + "/correlation", headers=owner)
        return report, correlation

    report, correlation = _run_api(tmp_path, scenario)
    assert report.status_code == 503 and "report" not in report.json()
    assert correlation.status_code == 503 and "correlation" not in correlation.json()


def test_apply_without_vacuum_still_leaves_no_recoverable_bytes(legacy_store):
    database, backup_dir = legacy_store
    report = cleanup.cleanup(database, backup_dir=backup_dir, apply=True, vacuum=False)
    assert report["applied"] is True and report["vacuumed"] is False
    for stored in database.parent.glob(database.name + "*"):
        assert SECRET.encode() not in stored.read_bytes()


def test_raw_byte_scan_detects_deleted_but_recoverable_values(tmp_path):
    database = tmp_path / "remnant.sqlite3"
    connection = sqlite3.connect(database)
    connection.execute("PRAGMA secure_delete=OFF")
    connection.execute("CREATE TABLE notes (body TEXT)")
    connection.execute("INSERT INTO notes VALUES (?)", (f"filler {'x' * 200} {FORMS['assignment']}",))
    connection.commit()
    connection.execute("DELETE FROM notes")
    connection.commit()
    connection.close()
    report = scanner.scan([database], raw_bytes=True)
    assert report["totals"].get("credential", 0) == 0
    assert report["raw_file_credential_matches"] >= 1
    assert scanner.exit_code(report) == 1
    assert scanner.exit_code(scanner.scan([database])) == 0


def test_interrupted_cleanup_still_leaves_a_receipt(legacy_store):
    database, backup_dir = legacy_store

    def interrupted(*_args, **_kwargs):
        raise KeyboardInterrupt

    with patch.object(cleanup.storage_privacy_scan, "scan", interrupted):
        with pytest.raises(KeyboardInterrupt):
            cleanup.cleanup(database, backup_dir=backup_dir, apply=True, vacuum=True)
    receipt, = backup_dir.glob("*.receipt.json")
    record = json.loads(receipt.read_text(encoding="utf-8"))
    assert record["stage"] == "failed" and record["failed_after"] == "compacted"
    assert record["error"] == "KeyboardInterrupt" and record["applied"] is True
    assert record["backup_sha256"] and SECRET not in receipt.read_text(encoding="utf-8")


def test_completed_cleanup_receipt_reaches_verified_stage(legacy_store):
    database, backup_dir = legacy_store
    report = cleanup.cleanup(database, backup_dir=backup_dir, apply=True)
    record = json.loads((backup_dir / report["receipt_file"]).read_text(encoding="utf-8"))
    assert record["stage"] == "verified" and record["rescan_raw_file_credential_matches"] == 0
