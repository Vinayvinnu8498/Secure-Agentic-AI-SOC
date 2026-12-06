"""Render fixed Microsoft evidence queries from typed bounds.

The Graph hunting and Log Analytics query payloads carry query text and a
timespan. Only canonical UTC timestamps and an integer row cap enter the
query text. Capability, table, filters and projections come from an
allowlist maintained with the evidence contracts.
"""

import json
from datetime import datetime, timedelta, timezone
from types import MappingProxyType

from email_evidence import HUNTING_COLUMNS as EMAIL_COLUMNS
from file_evidence import FILE_ACTIONS, HUNTING_COLUMNS as FILE_COLUMNS
from network_evidence import NETWORK_ACTIONS, HUNTING_COLUMNS as NETWORK_COLUMNS
from process_evidence import HUNTING_COLUMNS as PROCESS_COLUMNS


SENTINEL_SIGNIN_COLUMNS = (
    "TimeGenerated",
    "Id",
    "UserPrincipalName",
    "IPAddress",
    "ResultType",
)

DEFENDER_HUNTING_COLUMNS = MappingProxyType({
    "defender_email_events": EMAIL_COLUMNS,
    "defender_process_events": PROCESS_COLUMNS,
    "defender_file_events": FILE_COLUMNS,
    "defender_network_events": NETWORK_COLUMNS,
})

_FILE_ACTIONS = ", ".join(json.dumps(action) for action in FILE_ACTIONS)
_NETWORK_ACTIONS = ", ".join(json.dumps(action) for action in NETWORK_ACTIONS)

_TEMPLATES = MappingProxyType({
    "defender_email_events": (
        "EmailEvents",
        "Timestamp",
        '| where ThreatTypes has "Phish" '
        "| project Timestamp, NetworkMessageId, ReportId, "
        "RecipientEmailAddress, DeliveryAction, ThreatTypes "
        "| order by Timestamp desc, NetworkMessageId asc, ReportId asc, "
        "RecipientEmailAddress asc ",
    ),
    "defender_process_events": (
        "DeviceProcessEvents",
        "Timestamp",
        '| where ActionType == "ProcessCreated" '
        "| project Timestamp, DeviceId, ReportId = tostring(ReportId), ActionType, FileName "
        "| order by Timestamp desc, DeviceId asc, ReportId asc ",
    ),
    "defender_file_events": (
        "DeviceFileEvents",
        "Timestamp",
        f"| where ActionType in ({_FILE_ACTIONS}) "
        "| project Timestamp, DeviceId, ReportId = tostring(ReportId), ActionType, "
        "RequestProtocol, LabelPresence = iff(isnotempty(SensitivityLabel), "
        '"present", "unreported"), '
        "PathKey = iff(isnotempty(FolderPath) and isnotempty(FileName), "
        'hash_sha256(tostring(pack_array(FolderPath, FileName))), "") '
        "| order by Timestamp desc, DeviceId asc, ReportId asc ",
    ),
    "defender_network_events": (
        "DeviceNetworkEvents",
        "Timestamp",
        f"| where ActionType in ({_NETWORK_ACTIONS}) "
        "| project Timestamp, DeviceId, ReportId = tostring(ReportId), ActionType, "
        "RemoteIP, RemotePort = tostring(RemotePort), Protocol, "
        "InitiatingProcessFileName, InitiatingProcessAccountUpn "
        "| order by Timestamp desc, DeviceId asc, ReportId asc ",
    ),
    "sentinel_signins": (
        "SigninLogs",
        "TimeGenerated",
        "| project " + ", ".join(SENTINEL_SIGNIN_COLUMNS) + " ",
    ),
})

KQL_CAPABILITIES = frozenset(_TEMPLATES)


def bounded_query_window(*, start, end, limit):
    if (
        type(start) is not datetime
        or type(end) is not datetime
        or start.utcoffset() is None
        or end.utcoffset() is None
        or type(limit) is not int
        or not 1 <= limit <= 100
    ):
        raise ValueError("Invalid bounded evidence query")
    try:
        start = start.astimezone(timezone.utc)
        end = end.astimezone(timezone.utc)
    except OverflowError as exc:
        raise ValueError("Invalid bounded evidence query") from exc
    # Compare instants after normalization. Wall time can differ across
    # daylight-saving transitions, even within the same timezone object.
    if not timedelta(0) < end - start <= timedelta(days=1):
        raise ValueError("Invalid bounded evidence query")
    return start.isoformat().replace("+00:00", "Z"), end.isoformat().replace("+00:00", "Z")


def render_kql_request(capability, *, start, end, limit):
    if type(capability) is not str or capability not in _TEMPLATES:
        raise PermissionError("Unsupported KQL evidence capability")
    start, end = bounded_query_window(start=start, end=end, limit=limit)
    table, timestamp, pipeline = _TEMPLATES[capability]
    query = (
        f"{table} | where {timestamp} >= datetime({start}) "
        f"and {timestamp} < datetime({end}) "
        f"{pipeline}| take {limit}"
    )
    timespan = f"{start}/{end}"
    if capability == "sentinel_signins":
        return {"query": query, "timespan": timespan}
    return {"Query": query, "Timespan": timespan}
