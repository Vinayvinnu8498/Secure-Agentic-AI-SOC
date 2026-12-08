"""Guard: the test suite never writes to the operator's real lab stores."""

from pathlib import Path

import conftest


def _inside(path, root):
    try:
        Path(path).resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def test_state_databases_are_redirected_to_session_storage():
    import lab_remediation
    from persistent_state import state_database_path
    import soc_graph

    root = conftest.TEST_STORAGE_ROOT
    assert _inside(state_database_path(), root)
    assert _inside(lab_remediation.default_lab_db_path(), root)
    database = soc_graph.memory.conn.execute("PRAGMA database_list").fetchone()[2]
    assert _inside(database, root)


def test_default_audit_log_is_redirected_outside_the_repository():
    import audit_log

    repository_logs = Path(__file__).resolve().parents[1] / "logs"
    assert not _inside(conftest.DEFAULT_TEST_AUDIT_LOG, repository_logs)
    assert _inside(conftest.DEFAULT_TEST_AUDIT_LOG, conftest.TEST_STORAGE_ROOT)
    # Tests may redirect further, but never back into the repository.
    assert not _inside(audit_log.AUDIT_LOG_PATH, repository_logs)
