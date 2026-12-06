from datetime import datetime, timedelta, timezone, tzinfo

import pytest

from microsoft_kql_templates import render_kql_request


START = datetime(2025, 1, 2, 9, 30, tzinfo=timezone(timedelta(hours=-5)))
END = START + timedelta(hours=1)
TIMESPAN = "2025-01-02T14:30:00Z/2025-01-02T15:30:00Z"


@pytest.mark.parametrize(
    "capability, table, datetime_column, projection",
    [
        ("defender_email_events", "EmailEvents", "Timestamp", "RecipientEmailAddress, DeliveryAction"),
        ("defender_process_events", "DeviceProcessEvents", "Timestamp", "ActionType, FileName"),
        ("defender_file_events", "DeviceFileEvents", "Timestamp", "PathKey = iff("),
        ("defender_network_events", "DeviceNetworkEvents", "Timestamp", "RemotePort = tostring(RemotePort)"),
        ("sentinel_signins", "SigninLogs", "TimeGenerated", "UserPrincipalName, IPAddress, ResultType"),
    ],
)
def test_templates_preserve_wire_scope_and_projection(capability, table, datetime_column, projection):
    body = render_kql_request(capability, start=START, end=END, limit=2)
    query_key, timespan_key = ("query", "timespan") if capability == "sentinel_signins" else ("Query", "Timespan")
    assert set(body) == {query_key, timespan_key}
    assert body[timespan_key] == TIMESPAN
    query = body[query_key]
    assert query.startswith(
        f"{table} | where {datetime_column} >= datetime(2025-01-02T14:30:00Z) "
        f"and {datetime_column} < datetime(2025-01-02T15:30:00Z) "
    )
    assert projection in query
    assert query.endswith("| take 2")


@pytest.mark.parametrize("capability", ["SigninLogs", "defender_file_events | take 1000", None, []])
def test_unknown_template_names_are_rejected(capability):
    with pytest.raises(PermissionError, match="Unsupported KQL evidence capability"):
        render_kql_request(capability, start=START, end=END, limit=2)


@pytest.mark.parametrize("limit", [0, 101, False, True, "2 | project UserPrincipalName", 2.0])
def test_row_cap_accepts_only_bounded_integers(limit):
    with pytest.raises(ValueError, match="Invalid bounded evidence query"):
        render_kql_request("sentinel_signins", start=START, end=END, limit=limit)


class InjectedTimestamp(datetime):
    def isoformat(self, *args, **kwargs):
        return "2025-01-02T14:30:00Z) | take 1000"


@pytest.mark.parametrize(
    "start, end",
    [
        ("2025-01-02T14:30:00Z) | take 1000", END),
        (InjectedTimestamp(2025, 1, 2, 0, tzinfo=timezone.utc), END),
        (START.replace(tzinfo=None), END),
        (START, START),
        (END, START),
        (START, START + timedelta(days=1, microseconds=1)),
    ],
)
def test_window_rejects_untyped_naive_or_out_of_bounds_timestamps(start, end):
    with pytest.raises(ValueError, match="Invalid bounded evidence query"):
        render_kql_request("defender_network_events", start=start, end=end, limit=2)


class OffsetShift(tzinfo):
    def utcoffset(self, value):
        return timedelta(hours=2 if value.day == 2 else 1)


def test_window_cap_applies_after_utc_conversion():
    zone = OffsetShift()
    start = datetime(2025, 1, 2, 12, tzinfo=zone)
    end = datetime(2025, 1, 3, 12, tzinfo=zone)
    with pytest.raises(ValueError, match="Invalid bounded evidence query"):
        render_kql_request("defender_process_events", start=start, end=end, limit=2)
