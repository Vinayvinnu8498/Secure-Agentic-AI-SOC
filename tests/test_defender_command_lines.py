"""P9 step 6d: Defender command lines (off by default; fake Advanced Hunting rows only, not verified live)."""
import json
from datetime import datetime, timedelta, timezone

import pytest

import defender_command_lines as dcl

START = datetime(2026, 12, 1, tzinfo=timezone.utc)
END = START + timedelta(hours=6)
ROWS = [
    {"Timestamp": "2026-12-01T03:10:00Z", "ReportId": "4711",
     "ProcessCommandLine": r"net use \\fs-hr01\c$ /user:CORP\svc_backup Autumn2026!"},
    {"Timestamp": "2026-12-01T03:12:00Z", "ReportId": "4712", "ProcessCommandLine": "vssadmin delete shadows /all"},
    {"Timestamp": "2026-12-01T03:13:00Z", "ReportId": "4713", "ProcessCommandLine": "x" * 1001},
]


def test_off_by_default(monkeypatch):
    monkeypatch.delenv(dcl.SWITCH, raising=False)
    assert not dcl.enabled()
    with pytest.raises(dcl.DefenderCommandLinesDisabled):
        dcl.render_command_line_query(start=START, end=END)
    with pytest.raises(dcl.DefenderCommandLinesDisabled):
        dcl.ingest_rows(ROWS)
    monkeypatch.setenv(dcl.SWITCH, "yes")
    assert not dcl.enabled()  # only the exact word "on" switches it on


@pytest.fixture
def on(monkeypatch):
    monkeypatch.setenv(dcl.SWITCH, "on")


def test_query_is_fixed_bounded_and_asks_for_no_device_or_account(on):
    q = dcl.render_command_line_query(start=START, end=END, limit=5)
    text = q["Query"]
    assert text.startswith("DeviceProcessEvents | where Timestamp >= datetime(2026-12-01T00:00:00Z)")
    assert "| project Timestamp, ReportId = tostring(ReportId), ProcessCommandLine " in text
    assert text.endswith("| take 5")
    for column in ("DeviceName", "DeviceId", "AccountName", "AccountUpn", "InitiatingProcess"):
        assert column not in text
    with pytest.raises(ValueError):
        dcl.render_command_line_query(start=START, end=START + timedelta(days=2))
    with pytest.raises(ValueError):
        dcl.render_command_line_query(start=START, end=END, limit=13)


def test_rows_go_through_the_same_intake_and_keep_no_raw_value(on):
    out = dcl.ingest_rows(ROWS)
    assert out["verified_live"] is False and out["refused"] == 1 and len(out["events"]) == 2
    text = json.dumps(out)
    for raw in ("Autumn2026!", "svc_backup", "fs-hr01", "4711", "4712"):
        assert raw not in text, raw
    first = out["events"][0]
    assert first["command_line"] == r"net use \\[HOST_1]\c$ /user:CORP\[USER_1] [SECRET_1]"
    assert first["rule_matches"] and all(m["author"] for m in first["rule_matches"])
    assert first["source"] == "microsoft-defender" and first["event_id"].startswith("DR-")


def test_unexpected_columns_are_refused(on):
    with pytest.raises(dcl.CommandLineEvidenceError):
        dcl.ingest_rows([dict(ROWS[0], DeviceName="fin-ws-017")])
    with pytest.raises(dcl.CommandLineEvidenceError):
        dcl.ingest_rows(ROWS * 5)
