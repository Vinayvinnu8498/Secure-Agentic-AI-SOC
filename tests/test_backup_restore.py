"""P6 backup and restore drill: real LangGraph checkpoints, a WAL-mode
database with uncheckpointed writes, the audit log, tampering and refusal
cases. Live data must never change."""

import hashlib
import json
import sqlite3
from pathlib import Path
from typing import TypedDict

import pytest
from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.graph import END, StateGraph

import audit_log
import backup_restore as br


class Counter(TypedDict):
    value: int


def _graph(saver):
    graph = StateGraph(Counter)
    graph.add_node("step", lambda state: {"value": state["value"] + 1})
    graph.set_entry_point("step")
    graph.add_edge("step", END)
    return graph.compile(checkpointer=saver)


def _digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


@pytest.fixture
def lab(tmp_path, monkeypatch):
    state_dir = tmp_path / "live" / "SecureAgenticAISOC"
    state_dir.mkdir(parents=True)
    state_db = state_dir / "investigations.sqlite3"
    monkeypatch.setenv("SOC_STATE_DB_PATH", str(state_db))
    remediation = tmp_path / "live" / "remediation" / "lab_remediation.sqlite3"
    remediation.parent.mkdir()
    monkeypatch.setenv("SOC_REMEDIATION_DB_PATH", str(remediation))
    for name in ("SOC_MANAGED_REPORT_EXPORT_DB", "SOC_ADAPTIVE_CHECKPOINT_FRESHNESS_PATH", "SOC_AUDIT_INTEGRITY_PATH"):
        monkeypatch.delenv(name, raising=False)
    audit = tmp_path / "live" / "logs" / "audit.jsonl"
    audit.parent.mkdir()
    audit.write_text("".join(json.dumps({"event": "e", "n": i}) + "\n" for i in range(5)), encoding="utf-8")
    monkeypatch.setattr(audit_log, "AUDIT_LOG_PATH", audit)

    connection = sqlite3.connect(state_db, check_same_thread=False)
    app = _graph(SqliteSaver(connection))
    for thread in ("case-a", "case-b", "case-c"):
        app.invoke({"value": 1}, {"configurable": {"thread_id": thread}})
    connection.close()

    adaptive = sqlite3.connect(state_dir / "adaptive_investigations.sqlite3", check_same_thread=False)
    adaptive.execute("PRAGMA journal_mode=WAL")
    app = _graph(SqliteSaver(adaptive))
    app.invoke({"value": 7}, {"configurable": {"thread_id": "adaptive-1"}})
    # Keep this connection open: its writes sit in the WAL file, not yet in the main file.
    rem = sqlite3.connect(remediation)
    rem.execute("CREATE TABLE accounts (id INTEGER PRIMARY KEY, state TEXT)")
    rem.executemany("INSERT INTO accounts (state) VALUES (?)", [("active",), ("disabled",)])
    rem.commit()
    rem.close()
    leases = sqlite3.connect(state_dir / "run_leases.sqlite3")
    leases.execute("CREATE TABLE run_leases_v1 (case_id TEXT)")
    leases.commit()
    leases.close()
    (state_dir / "p57-sentinel-audit" / "case1").mkdir(parents=True)
    (state_dir / "p57-sentinel-audit" / "case1" / "sentinel-acceptance-receipt.json").write_text("{}", encoding="utf-8")
    yield {"root": tmp_path, "state_dir": state_dir, "audit": audit, "remediation": remediation, "adaptive": adaptive}
    adaptive.close()


def _live_digests(lab):
    files = [p for p in lab["state_dir"].rglob("*") if p.is_file() and not p.name.endswith(("-wal", "-shm"))]
    return {str(p): _digest(p) for p in files + [lab["audit"], lab["remediation"]]}


def test_drill_passes_and_live_data_is_untouched(lab):
    before = _live_digests(lab)
    receipt = br.drill(lab["root"] / "backups")
    assert receipt["result"] == "passed" and receipt["backup_verified"] is True
    checks = receipt["application_checks"]
    assert checks["checkpoint_databases"] == 2
    assert checks["threads_loaded"] == 4 and checks["threads_failed"] == 0
    assert checks["audit_lines"] == 5 and checks["audit_lines_unparseable"] == 0
    assert _live_digests(lab) == before
    folder = lab["root"] / "backups" / receipt["backup_set"]
    labels = {entry["label"] for entry in json.loads((folder / "manifest.json").read_text())["entries"]}
    assert labels == {"state/investigations.sqlite3", "state/adaptive_investigations.sqlite3",
                      "state/p57-sentinel-audit/case1/sentinel-acceptance-receipt.json",
                      "remediation/lab_remediation.sqlite3", "audit/audit.jsonl"}
    assert not (folder.parent / (folder.name + "-drill-restore")).exists()
    assert str(lab["root"]) not in json.dumps(receipt)


def test_backup_includes_uncheckpointed_wal_writes(lab):
    assert (lab["state_dir"] / "adaptive_investigations.sqlite3-wal").stat().st_size > 0
    folder = br.backup(lab["root"] / "backups")
    copy = sqlite3.connect(folder / "data" / "state" / "adaptive_investigations.sqlite3")
    assert copy.execute("SELECT COUNT(DISTINCT thread_id) FROM checkpoints").fetchone()[0] == 1
    copy.close()


def test_restored_checkpoints_hold_the_same_state(lab):
    folder = br.backup(lab["root"] / "backups")
    target = br.restore(folder, lab["root"] / "restored")
    connection = sqlite3.connect(target / "state" / "investigations.sqlite3", check_same_thread=False)
    app = _graph(SqliteSaver(connection))
    assert app.get_state({"configurable": {"thread_id": "case-b"}}).values == {"value": 2}
    connection.close()


@pytest.mark.parametrize("where", ["repo", "state"])
def test_backup_refuses_repository_and_live_state_folders(lab, where):
    destination = br.ROOT / "should-not-exist" if where == "repo" else lab["state_dir"] / "backup"
    with pytest.raises(br.BackupError, match="outside"):
        br.backup(destination)
    assert not destination.exists()


def test_restore_never_overwrites(lab):
    folder = br.backup(lab["root"] / "backups")
    occupied = lab["root"] / "occupied"
    occupied.mkdir()
    (occupied / "keep.txt").write_text("mine", encoding="utf-8")
    with pytest.raises(br.BackupError, match="empty"):
        br.restore(folder, occupied)
    assert (occupied / "keep.txt").read_text(encoding="utf-8") == "mine"
    for target in (lab["state_dir"], lab["state_dir"].parent):
        with pytest.raises(br.BackupError, match="outside"):
            br.restore(folder, target)


def test_verify_detects_tampering(lab):
    folder = br.backup(lab["root"] / "backups")
    assert br.verify(folder) == []
    data = folder / "data"
    with open(data / "audit" / "audit.jsonl", "a", encoding="utf-8") as handle:
        handle.write('{"event": "forged"}\n')
    (data / "state" / "extra.sqlite3").write_bytes(b"x")
    (data / "remediation" / "lab_remediation.sqlite3").unlink()
    problems = br.verify(folder)
    assert "changed: audit/audit.jsonl" in problems
    assert "missing: remediation/lab_remediation.sqlite3" in problems
    assert "unexpected: state/extra.sqlite3" in problems
    with pytest.raises(br.BackupError, match="nothing restored"):
        br.restore(folder, lab["root"] / "restored")
    assert not (lab["root"] / "restored").exists()
    manifest = folder / "manifest.json"
    manifest.write_text(manifest.read_text().replace('"size"', '"size" ', 1), encoding="utf-8")
    with pytest.raises(br.BackupError, match="Manifest was changed"):
        br.verify(folder)


def test_application_checks_catch_unloadable_checkpoints_and_bad_audit_lines(lab):
    folder = br.backup(lab["root"] / "backups")
    target = br.restore(folder, lab["root"] / "restored")
    connection = sqlite3.connect(target / "state" / "investigations.sqlite3")
    connection.execute("UPDATE checkpoints SET checkpoint = X'00FF00FF', type = 'msgpack' WHERE thread_id = 'case-a'")
    connection.commit()
    connection.close()
    with open(target / "audit" / "audit.jsonl", "a", encoding="utf-8") as handle:
        handle.write("not json\n")
    checks = br.application_checks(target)
    assert checks["threads_failed"] >= 1 and checks["audit_lines_unparseable"] == 1


def test_transient_lease_and_wal_files_are_not_backed_up(lab):
    labels = [label for label, _ in br.inventory()]
    assert not any(label.endswith(("run_leases.sqlite3", "-wal", "-shm")) for label in labels)


def test_audit_integrity_configuration_is_refused_not_silently_skipped(lab, monkeypatch):
    monkeypatch.setenv("SOC_AUDIT_INTEGRITY_PATH", str(lab["root"] / "integrity.sqlite3"))
    with pytest.raises(br.BackupError, match="not covered"):
        br.inventory()


def test_cli_drill_prints_receipt(lab, capsys):
    assert br.main(["drill", "--to", str(lab["root"] / "backups")]) == 0
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["result"] == "passed" and receipt["live_data_untouched"] is True


def test_audit_log_inside_the_state_folder_is_copied_once(lab, monkeypatch):
    inside = lab["state_dir"] / "audit.jsonl"
    inside.write_text(lab["audit"].read_text(encoding="utf-8"), encoding="utf-8")
    monkeypatch.setattr(audit_log, "AUDIT_LOG_PATH", inside)
    labels = [label for label, _ in br.inventory()]
    assert labels.count("state/audit.jsonl") == 1 and "audit/audit.jsonl" not in labels
    assert br.drill(lab["root"] / "backups")["application_checks"]["audit_lines"] == 5
