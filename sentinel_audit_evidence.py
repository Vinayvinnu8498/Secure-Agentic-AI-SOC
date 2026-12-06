"""Restricted Azure Monitor AuditLogs role-membership evidence."""

import json
import re
from uuid import UUID

from correlation_identity import EntityType
from microsoft_hunting import canonical_hunting_timestamp
from microsoft_kql_templates import SENTINEL_AUDIT_COLUMNS
from privilege_evidence import normalize_role_change
from prompt_injection_gate import inspect_prompt_injection


SENTINEL_AUDIT_EVENT_REFERENCE = re.compile(r"ENT1-directory-audit-event-[0-9a-f]{64}")
_AUDIT_ID = re.compile(r"[A-Za-z0-9_-]{1,256}")
_INVENTORY_SIZE = re.compile(r"(?:0|[1-9][0-9]?|100)")
_RESULTS = {
    "success": "success",
    "failure": "failure",
    "timeout": "timeout",
    "unknown": "unknown",
    "unknownfuturevalue": "unknown",
}


def parse_sentinel_audit_results(payload, limit):
    tables = payload.get("tables")
    if (
        type(tables) is not list
        or len(tables) != 1
        or type(tables[0]) is not dict
        or tables[0].get("name") != "PrimaryResult"
        or "@odata.nextLink" in payload
    ):
        raise ValueError("Invalid AuditLogs response table")
    columns = tables[0].get("columns")
    rows = tables[0].get("rows")
    if (
        type(columns) is not list
        or len(columns) != len(SENTINEL_AUDIT_COLUMNS)
        or any(
            type(column) is not dict
            or type(column.get("name")) is not str
            or type(column.get("type")) is not str
            for column in columns
        )
        or {column["name"]: column["type"] for column in columns} != SENTINEL_AUDIT_COLUMNS
        or type(rows) is not list
        or len(rows) > limit
        or any(type(row) is not list or len(row) != len(columns) for row in rows)
    ):
        raise ValueError("Invalid AuditLogs response schema")
    names = [column["name"] for column in columns]
    return [dict(zip(names, row)) for row in rows]


def normalize_sentinel_audit(item, *, tenant_id, entity_reference):
    if type(item) is not dict or item.keys() != SENTINEL_AUDIT_COLUMNS.keys() or any(
        type(item[column]) is not str for column in item if column != "TargetInventorySize"
    ):
        raise ValueError("Invalid AuditLogs row")
    if len(item["AADTenantId"]) not in (32, 36) or UUID(item["AADTenantId"]).hex != tenant_id:
        raise PermissionError("AuditLogs tenant mismatch")

    size = item["TargetInventorySize"]
    if type(size) is str and _INVENTORY_SIZE.fullmatch(size):
        size = int(size)
    encoded_targets = item["TargetUserUpns"]
    if type(size) is not int or not 0 <= size <= 100 or len(encoded_targets) > 65_536:
        raise ValueError("Invalid AuditLogs target inventory")
    try:
        targets = json.loads(encoded_targets)
    except (ValueError, RecursionError):
        raise ValueError("Invalid AuditLogs target projection") from None
    if (
        type(targets) is not list or len(targets) > size
        or any(type(target) is not str or not 0 < len(target) <= 320 for target in targets)
        or len(item["InitiatorUpn"]) > 320
    ):
        raise ValueError("Invalid AuditLogs account projection")

    native_id = item["Id"]
    operation = item["OperationName"]
    result = item["Result"]
    if inspect_prompt_injection({"events": [
        {"details": value}
        for value in (native_id, operation, result, item["InitiatorUpn"], *targets)
    ]})["blocked"]:
        raise PermissionError("Unsafe AuditLogs evidence admission denied")
    if not _AUDIT_ID.fullmatch(native_id) or result.lower() not in _RESULTS:
        raise ValueError("Invalid AuditLogs event identity or result")
    try:
        native_id = UUID(native_id).hex
    except ValueError:
        pass  # Audit events can have opaque service-assigned IDs.

    timestamp = item["ActivityDateTime"]
    second, fraction = canonical_hunting_timestamp(timestamp)
    canonical_time = f"{second.removesuffix('+00:00')}.{fraction}Z"
    details = normalize_role_change({
        "category": "RoleManagement",
        "activityDisplayName": operation,
        "result": _RESULTS[result.lower()],
        "initiatedBy": {"user": {"userPrincipalName": item["InitiatorUpn"]}},
        "targetResources": [{"type": "User", "userPrincipalName": target} for target in targets],
    }, entity_reference=entity_reference)
    return entity_reference(EntityType.DIRECTORY_AUDIT_EVENT, native_id), canonical_time, details
