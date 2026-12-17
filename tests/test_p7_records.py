"""P7 records must not contradict themselves (found 2026-12-16: status said complete, limits said pending)."""

from pathlib import Path

DOC = (Path(__file__).resolve().parents[1] / "docs" / "P7_KEYCLOAK.md").read_text(encoding="utf-8")


def test_keycloak_record_is_consistent_once_complete():
    status = DOC.splitlines()[2]
    assert status.startswith("Status: **Complete")
    assert "still to be done" not in DOC and "laptop sign-in pending" not in DOC
    assert "## Laptop run 3" in DOC and "Signed in as analyst1" in DOC
