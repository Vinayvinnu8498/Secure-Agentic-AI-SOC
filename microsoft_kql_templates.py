"""Render fixed Microsoft evidence queries from typed bounds.

The Graph hunting and Log Analytics query payloads carry query text and a
timespan. Only canonical UTC timestamps, an integer row cap, and the
configured Entra tenant UUID for AuditLogs enter the query text. Capability,
table, filters and projections come from an allowlist maintained with the
evidence contracts.
"""

import json
from datetime import datetime, timedelta, timezone
from types import MappingProxyType
from uuid import UUID

from email_evidence import HUNTING_COLUMNS as EMAIL_COLUMNS
from file_evidence import FILE_ACTIONS, HUNTING_COLUMNS as FILE_COLUMNS
from network_evidence import NETWORK_ACTIONS, HUNTING_COLUMNS as NETWORK_COLUMNS
from process_evidence import HUNTING_COLUMNS as PROCESS_COLUMNS
from process_instance_identity import NATIVE_PROCESS_LINK_CAPABILITIES


SENTINEL_SIGNIN_COLUMNS = (
    "TimeGenerated",
    "Id",
    "UserPrincipalName",
    "IPAddress",
    "ResultType",
)

SENTINEL_AUDIT_COLUMNS = MappingProxyType({
    "ActivityDateTime": "datetime",
    "Id": "string",
    "AADTenantId": "string",
    "OperationName": "string",
    "Result": "string",
    "InitiatorUpn": "string",
    "TargetInventorySize": "long",
    "TargetUserUpns": "string",
})

DEFENDER_HUNTING_COLUMNS = MappingProxyType({
    "defender_email_events": EMAIL_COLUMNS,
    "defender_process_events": PROCESS_COLUMNS,
    "defender_file_events": FILE_COLUMNS,
    "defender_network_events": NETWORK_COLUMNS,
})

DEFENDER_NATIVE_HUNTING_COLUMNS = MappingProxyType({
    capability: MappingProxyType({**DEFENDER_HUNTING_COLUMNS[capability], "ProcessInstanceKey": "String"})
    for capability in NATIVE_PROCESS_LINK_CAPABILITIES
})

_FILE_ACTIONS = ", ".join(json.dumps(action) for action in FILE_ACTIONS)
_NETWORK_ACTIONS = ", ".join(json.dumps(action) for action in NETWORK_ACTIONS)

_PROCESS_FILTER = '| where ActionType == "ProcessCreated" '
_NETWORK_FILTER = f"| where ActionType in ({_NETWORK_ACTIONS}) "
_PROCESS_PROJECT = "| project Timestamp, DeviceId, ReportId = tostring(ReportId), ActionType, FileName"
_NETWORK_PROJECT = (
    "| project Timestamp, DeviceId, ReportId = tostring(ReportId), ActionType, "
    "RemoteIP, RemotePort = tostring(RemotePort), Protocol, "
    "InitiatingProcessFileName, InitiatingProcessAccountUpn"
)
_DEVICE_ORDER = " | order by Timestamp desc, DeviceId asc, ReportId asc "

# The raw provider fields stay in the query engine. Missing schema and empty
# identifiers both project an explicit empty value, never the hash of empty.
_PROCESS_INSTANCE_HASH = (
    ', ProcessInstanceKey = iff(isnotempty(_instance), hash_sha256(_instance), "")'
)
_NATIVE_PROCESS_TEMPLATES = MappingProxyType({
    "defender_process_events": (
        "DeviceProcessEvents", "Timestamp",
        _PROCESS_FILTER + '| extend _instance = tostring(column_ifexists("ProcessUniqueId", "")) '
        + _PROCESS_PROJECT + _PROCESS_INSTANCE_HASH + _DEVICE_ORDER,
    ),
    "defender_network_events": (
        "DeviceNetworkEvents", "Timestamp",
        _NETWORK_FILTER + '| extend _instance = tostring(column_ifexists("InitiatingProcessUniqueId", "")) '
        + _NETWORK_PROJECT + _PROCESS_INSTANCE_HASH + _DEVICE_ORDER,
    ),
})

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
        _PROCESS_FILTER + _PROCESS_PROJECT + _DEVICE_ORDER,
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
        _NETWORK_FILTER + _NETWORK_PROJECT + _DEVICE_ORDER,
    ),
    "sentinel_signins": (
        "SigninLogs",
        "TimeGenerated",
        "| project " + ", ".join(SENTINEL_SIGNIN_COLUMNS) + " ",
    ),
    "sentinel_role_changes": (
        "AuditLogs",
        "ActivityDateTime",
        "| project ActivityDateTime, Id, AADTenantId, OperationName, Result, TargetResources, "
        "InitiatorUpn = tostring(InitiatedBy.user.userPrincipalName), "
        "TargetInventorySize = iff(isnull(TargetResources), tolong(0), "
        "coalesce(tolong(array_length(TargetResources)), tolong(-1))) "
        "| mv-apply EventTarget = TargetResources to typeof(dynamic) limit 100 on ("
        "summarize TargetUserUpns = make_set_if(tostring(EventTarget.userPrincipalName), "
        'tostring(EventTarget.type) == "User" and isnotempty(tostring(EventTarget.userPrincipalName)), 100)) '
        "| project ActivityDateTime, Id, AADTenantId, OperationName, Result, InitiatorUpn, "
        "TargetInventorySize, TargetUserUpns = tostring(TargetUserUpns)",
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


def render_kql_request(capability, *, start, end, limit, tenant_id=None, native_process_links=False):
    if type(capability) is not str or capability not in _TEMPLATES:
        raise PermissionError("Unsupported KQL evidence capability")
    if (type(native_process_links) is not bool
            or (native_process_links and capability not in _NATIVE_PROCESS_TEMPLATES)):
        raise PermissionError("Unsupported native process link query")
    start, end = bounded_query_window(start=start, end=end, limit=limit)
    table, timestamp, pipeline = (_NATIVE_PROCESS_TEMPLATES if native_process_links else _TEMPLATES)[capability]
    scope = (
        f"{table} | where {timestamp} >= datetime({start}) "
        f"and {timestamp} < datetime({end}) "
    )
    timespan = f"{start}/{end}"
    if capability == "sentinel_role_changes":
        try:
            tenant = UUID(tenant_id) if type(tenant_id) is str else None
        except ValueError:
            tenant = None
        if tenant is None or tenant.int == 0:
            raise ValueError("Configured Entra tenant required for AuditLogs")
        # Source scope is the Entra AADTenantId, not the workspace ID. The
        # per-event subquery emits one projection after the row cap is applied.
        query = (
            f'{scope}| where AADTenantId =~ "{tenant}" '
            '| where OperationName in ("Add member to role", "Remove member from role") '
            f"| order by ActivityDateTime desc, Id asc | take {limit} {pipeline}"
        )
        return {"query": query, "timespan": timespan}
    query = f"{scope}{pipeline}| take {limit}"
    if capability == "sentinel_signins":
        return {"query": query, "timespan": timespan}
    return {"Query": query, "Timespan": timespan}
