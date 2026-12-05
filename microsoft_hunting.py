"""Shared validation for Microsoft Graph advanced hunting results."""

import json
import re
from datetime import datetime, timezone

from prompt_injection_gate import inspect_prompt_injection


def unique_json_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate hunting JSON field")
    return obj


def parse_hunting_results(payload, columns):
    schema, rows = payload.get("schema"), payload.get("results")
    if not isinstance(schema, list) or len(schema) != len(columns):
        raise ValueError("Invalid hunting schema")
    if any(
        not isinstance(column, dict)
        or type(column.get("name")) is not str
        or type(column.get("type")) is not str
        for column in schema
    ) or {column["name"]: column["type"] for column in schema} != columns:
        raise ValueError("Unexpected hunting columns")
    if not isinstance(rows, list):
        raise ValueError("Invalid hunting results")
    names = {name.lower(): name for name in columns}
    records = []
    for row in rows:
        if (
            not isinstance(row, dict)
            or len(row) != len(names)
            or {name.lower() for name in row} != names.keys()
            or any(type(value) is not str for value in row.values())
        ):
            raise ValueError("Invalid hunting row")
        records.append({names[name.lower()]: value for name, value in row.items()})
    return records


def canonical_hunting_timestamp(raw):
    match = re.fullmatch(
        r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,7}))?(Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)",
        raw,
        flags=re.ASCII,
    )
    if match is None:
        raise ValueError("Invalid hunting event timestamp")
    second, fraction, offset = match.groups()
    utc_second = datetime.fromisoformat(second + offset).astimezone(timezone.utc)
    return utc_second.isoformat(), (fraction or "").ljust(7, "0")


def reject_hunting_injection(item):
    if inspect_prompt_injection({"events": [{"details": json.dumps(item, ensure_ascii=False)}]})["blocked"]:
        raise PermissionError("Unsafe hunting evidence admission denied")
