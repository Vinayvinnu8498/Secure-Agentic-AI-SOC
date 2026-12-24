"""P9 step 6d: Microsoft Defender process command lines through the same safe intake. OFF by default.

**Not verified live.** The owner's free Azure trial had no Defender for Endpoint data, so this is tested only with
fake Advanced Hunting rows (tests/test_defender_command_lines.py). It is also **not wired into the MCP evidence
gateway**, the case grants or the agentic planner: adding a new Microsoft capability touches those allow-lists,
and that is not worth doing for a path that cannot be checked here.

What it does provide:
  - render_command_line_query(): a fixed Advanced Hunting query (DeviceProcessEvents, bounded window, at most
    12 rows), only the timestamp, a report id and ProcessCommandLine; the device and account columns are not
    requested at all.
  - ingest_rows(): each row through command_line_evidence.ingest_command_line (rules on the raw line, then
    masking; only the masked line is kept). The report id is reduced to a short SHA-256 reference.
Both refuse to run unless SOC_DEFENDER_COMMAND_LINES=on.
"""
import hashlib
import os
from datetime import datetime

from command_line_evidence import MAX_LINES_PER_CASE, CommandLineEvidenceError, ingest_command_line
from microsoft_kql_templates import bounded_query_window

SWITCH = "SOC_DEFENDER_COMMAND_LINES"
COLUMNS = ("Timestamp", "ReportId", "ProcessCommandLine")


class DefenderCommandLinesDisabled(PermissionError):
    pass


def enabled():
    return os.environ.get(SWITCH, "off").strip().lower() == "on"


def _require_enabled():
    if not enabled():
        raise DefenderCommandLinesDisabled(f"Defender command lines are off ({SWITCH} is not 'on')")


def render_command_line_query(*, start, end, limit=MAX_LINES_PER_CASE):
    _require_enabled()
    if type(limit) is not int or not 1 <= limit <= MAX_LINES_PER_CASE:
        raise ValueError("Invalid command-line row limit")
    start, end = bounded_query_window(start=start, end=end, limit=limit)
    query = (
        f"DeviceProcessEvents | where Timestamp >= datetime({start}) and Timestamp < datetime({end}) "
        '| where ActionType == "ProcessCreated" and isnotempty(ProcessCommandLine) '
        "| project Timestamp, ReportId = tostring(ReportId), ProcessCommandLine "
        f"| order by Timestamp desc, ReportId asc | take {limit}"
    )
    return {"Query": query, "Timespan": f"{start}/{end}"}


def ingest_rows(rows):
    """Advanced Hunting result rows -> masked events. Rows with other columns, or unusable lines, are refused."""
    _require_enabled()
    if type(rows) is not list or len(rows) > MAX_LINES_PER_CASE:
        raise CommandLineEvidenceError("Invalid Defender row set")
    events, refused = [], 0
    for row in rows:
        if type(row) is not dict or set(row) != set(COLUMNS):
            raise CommandLineEvidenceError("Unexpected Defender columns")
        if type(row["Timestamp"]) is not str or type(row["ReportId"]) is not str:
            raise CommandLineEvidenceError("Invalid Defender row")
        try:
            datetime.fromisoformat(row["Timestamp"].replace("Z", "+00:00"))
            item = ingest_command_line(row["ProcessCommandLine"])
        except (ValueError, CommandLineEvidenceError):
            refused += 1
            continue
        reference = hashlib.sha256(("defender-report|" + row["ReportId"]).encode("utf-8")).hexdigest()[:16]
        events.append({"event_id": "DR-" + reference, "time": row["Timestamp"], "source": "microsoft-defender",
                       **item})
    return {"events": events, "refused": refused, "verified_live": False}
