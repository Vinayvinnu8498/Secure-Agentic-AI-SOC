"""AI query assistant (P7 option B): plain-English question -> validated, read-only KQL.

The model never writes query text. It returns a structured *intent* restricted to
a fixed catalog (tables, fields, operators, time windows). Code then validates the
intent, renders KQL from fixed templates, and checks the rendered KQL again with
an independent safety check. Every result is shown with the query, so the analyst
can see what was asked of the data.

Privacy: account names (e-mail form) and IPv4 addresses in the question are
replaced with placeholders such as [ACCOUNT_1] before the model sees the text;
code restores the real values afterwards. A model value that looks like an
identifier but is not a placeholder is rejected as invented.

Evaluation rules are fixed in docs/P7_QUERY_ASSISTANT.md before any model run.
"""

import json
import re
import time
from datetime import datetime, timedelta, timezone

QUERY_VERSION = "query-1.2"  # 1.1: attempt 2 prompt; 1.2: attempt 3 field descriptions, rule 8, 6 examples

CATALOG = {
    "SigninLogs": {
        "time": "TimeGenerated",
        "about": "Microsoft Entra ID sign-ins",
        "fields": {
            "UserPrincipalName": ("string", "account that signed in"),
            "ResultType": ("int", "0 means the sign-in succeeded; any other value means it failed"),
            "IPAddress": ("string", "source IP address"),
            "AppDisplayName": ("string", "application signed in to, e.g. Azure Portal or Microsoft Teams"),
            "Location": ("string", "two-letter country code"),
        },
    },
    "DeviceProcessEvents": {
        "time": "Timestamp",
        "about": "Defender process start events on devices",
        "fields": {
            "DeviceName": ("string", "device name"),
            "FileName": ("string", "the process itself, e.g. powershell.exe; use for 'PowerShell processes' "
                                   "and 'how many times was X run'"),
            "AccountName": ("string", "account that started the process"),
            "InitiatingProcessFileName": ("string", "the parent that started the process; use ONLY for "
                                                    "'started by X' or 'launched by X'"),
        },
    },
    "DeviceNetworkEvents": {
        "time": "Timestamp",
        "about": "Defender network connection events on devices",
        "fields": {
            "DeviceName": ("string", "device name"),
            "RemoteIP": ("string", "remote IP address"),
            "RemotePort": ("int", "remote port number"),
            "InitiatingProcessFileName": ("string", "the process that made the connection; use for "
                                                    "'connections made by X' and 'X connected to'"),
            "ActionType": ("string", "ConnectionSuccess or ConnectionFailed; use ONLY when the question says "
                                     "failed or successful connections"),
        },
    },
    "AuditLogs": {
        "time": "TimeGenerated",
        "about": "Entra ID directory changes",
        "fields": {
            "OperationName": ("string", "change made, e.g. Add member to role"),
            "InitiatedByUser": ("string", "account that made the change: 'changes made by X', 'who did it'"),
            "TargetUser": ("string", "account that was changed: 'changes made to X', 'X was targeted'"),
            "Result": ("string", "the text success or failure; failed changes means Result eq failure"),
        },
    },
}
OPERATORS = {"string": ("eq", "neq", "contains", "startswith"), "int": ("eq", "neq", "gt", "lt")}
KQL_OPERATORS = {"eq": "==", "neq": "!=", "contains": "contains", "startswith": "startswith", "gt": ">", "lt": "<"}
WINDOWS = (1, 6, 24, 72, 168, 720)
ACTIONS = ("list", "count")
MAX_FILTERS = 4
MAX_LIMIT = 100
ALL_FIELDS = sorted({f for t in CATALOG.values() for f in t["fields"]})

EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}\b")
IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
PLACEHOLDER = re.compile(r"^\[(ACCOUNT|IP)_(\d{1,2})\]$")
SAFE_TEXT = re.compile(r"^[A-Za-z0-9 ._\-:\[\]/]{1,128}$")
MAX_QUESTION = 300


class QueryRefused(ValueError):
    """The question could not be turned into a safe query. Carries reason codes."""

    def __init__(self, reasons):
        super().__init__(", ".join(reasons))
        self.reasons = list(reasons)


# ----------------------------------------------------------------- privacy

def mask_identifiers(question):
    """Replace e-mail accounts and IPv4 addresses with placeholders. Returns (masked, mapping)."""
    mapping = {}

    def swap(kind, pattern, text):
        def replace(match):
            value = match.group(0)
            for key, known in mapping.items():
                if known == value:
                    return key
            key = f"[{kind}_{sum(k.startswith('[' + kind) for k in mapping) + 1}]"
            mapping[key] = value
            return key
        return pattern.sub(replace, text)

    masked = swap("ACCOUNT", EMAIL, question)
    masked = swap("IP", IPV4, masked)
    return masked, mapping


# ----------------------------------------------------------------- validation

def validate_intent(intent, mapping=None):
    """Reason codes for an intent from the model; [] means it is safe and well formed."""
    reasons = []
    if type(intent) is not dict:
        return ["not_an_object"]
    allowed = {"table", "filters", "window_hours", "action", "count_by", "limit"}
    if set(intent) - allowed:
        reasons.append("unknown_key")
    table = intent.get("table")
    if table not in CATALOG:
        return reasons + ["unknown_table"]
    fields = CATALOG[table]["fields"]
    filters = intent.get("filters", [])
    if type(filters) is not list or len(filters) > MAX_FILTERS:
        reasons.append("bad_filters")
        filters = []
    for item in filters:
        if type(item) is not dict or set(item) != {"field", "op", "value"}:
            reasons.append("bad_filter")
            continue
        field, op, value = item["field"], item["op"], item["value"]
        if field not in fields:
            reasons.append("field_not_in_table")
            continue
        kind = fields[field][0]
        if op not in OPERATORS[kind]:
            reasons.append("operator_not_allowed")
        if kind == "int":
            if type(value) is not int or isinstance(value, bool) or not -1_000_000 <= value <= 1_000_000:
                reasons.append("bad_number")
        elif type(value) is not str:
            reasons.append("bad_text")
        elif EMAIL.search(value) or IPV4.search(value):
            reasons.append("invented_identifier")
        elif not SAFE_TEXT.fullmatch(value):
            reasons.append("bad_text")
        elif value.startswith("[") or value.endswith("]"):
            match = PLACEHOLDER.fullmatch(value)
            if not match or value not in (mapping or {}):
                reasons.append("unknown_placeholder")
    if intent.get("window_hours") not in WINDOWS:
        reasons.append("bad_window")
    if intent.get("action") not in ACTIONS:
        reasons.append("bad_action")
    count_by = intent.get("count_by")
    if count_by is not None:
        if intent.get("action") != "count":
            reasons.append("count_by_without_count")
        elif count_by not in fields:
            reasons.append("field_not_in_table")
    limit = intent.get("limit")
    if type(limit) is not int or isinstance(limit, bool) or not 1 <= limit <= MAX_LIMIT:
        reasons.append("bad_limit")
    return sorted(set(reasons))


def normalize(intent):
    """Only harmless repairs: digit strings for number fields, empty count_by as none."""
    if type(intent) is not dict or intent.get("table") not in CATALOG:
        return intent
    fields = CATALOG[intent["table"]]["fields"]
    fixed = json.loads(json.dumps(intent))
    for item in fixed.get("filters", []) if type(fixed.get("filters")) is list else []:
        if type(item) is dict and fields.get(item.get("field"), ("",))[0] == "int" \
                and type(item.get("value")) is str and re.fullmatch(r"-?\d{1,7}", item["value"]):
            item["value"] = int(item["value"])
    if fixed.get("count_by") == "":
        fixed["count_by"] = None
    return fixed


def restore(intent, mapping):
    """Put real values back in place of placeholders (after validation)."""
    restored = json.loads(json.dumps(intent))
    for item in restored.get("filters", []):
        if type(item.get("value")) is str and item["value"] in mapping:
            item["value"] = mapping[item["value"]]
    return restored


# ----------------------------------------------------------------- rendering

def _quote(value):
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def render_kql(intent):
    """Fixed templates only. Called on validated intents."""
    table = intent["table"]
    spec = CATALOG[table]
    lines = [table, f"| where {spec['time']} > ago({intent['window_hours']}h)"]
    for item in intent.get("filters", []):
        value = item["value"] if spec["fields"][item["field"]][0] == "int" else _quote(item["value"])
        lines.append(f"| where {item['field']} {KQL_OPERATORS[item['op']]} {value}")
    if intent["action"] == "count":
        by = f" by {intent['count_by']}" if intent.get("count_by") else ""
        lines.append(f"| summarize Count = count(){by}")
        if by:
            lines.append("| order by Count desc")
    else:
        lines.append(f"| order by {spec['time']} desc")
    lines.append(f"| take {intent['limit']}")
    return "\n".join(lines)


_LINE_PATTERNS = (
    re.compile(r'^\| where (TimeGenerated|Timestamp) > ago\((1|6|24|72|168|720)h\)$'),
    re.compile(r'^\| where [A-Za-z]+ (==|!=|contains|startswith) "(?:[^"\\]|\\.){1,200}"$'),
    re.compile(r'^\| where [A-Za-z]+ (==|!=|>|<) -?\d{1,7}$'),
    re.compile(r'^\| summarize Count = count\(\)( by [A-Za-z]+)?$'),
    re.compile(r'^\| order by (Count|TimeGenerated|Timestamp) desc$'),
    re.compile(r'^\| take ([1-9]\d?|100)$'),
)


def is_safe_kql(kql):
    """Independent check of rendered text: allowed table first, time bound second, row limit last."""
    lines = kql.split("\n")
    if len(lines) < 4 or lines[0] not in CATALOG:
        return False
    if not _LINE_PATTERNS[0].fullmatch(lines[1]) or not lines[-1].startswith("| take "):
        return False
    return all(any(p.fullmatch(line) for p in _LINE_PATTERNS) for line in lines[1:])


# ----------------------------------------------------------------- execution on lab data

def _match(row, item, kind):
    left, right = row.get(item["field"]), item["value"]
    if left is None:
        return False
    if kind == "string":
        left_l, right_l = str(left).lower(), str(right).lower()
        return {"eq": left_l == right_l, "neq": left_l != right_l,
                "contains": right_l in left_l, "startswith": left_l.startswith(right_l)}[item["op"]]
    return {"eq": left == right, "neq": left != right, "gt": left > right, "lt": left < right}[item["op"]]


def execute(intent, data, now):
    """Run a validated intent on in-memory rows; same meaning as the rendered KQL.

    Returns the matched row ids (before the row limit) for 'list', or counts for 'count'.
    """
    spec = CATALOG[intent["table"]]
    start = now - timedelta(hours=intent["window_hours"])
    rows = [r for r in data[intent["table"]] if r[spec["time"]] > start]
    for item in intent.get("filters", []):
        kind = spec["fields"][item["field"]][0]
        rows = [r for r in rows if _match(r, item, kind)]
    if intent["action"] == "list":
        return {"rows": sorted(r["id"] for r in rows)}
    if not intent.get("count_by"):
        return {"count": len(rows)}
    groups = {}
    for r in rows:
        key = r.get(intent["count_by"])
        groups[str(key)] = groups.get(str(key), 0) + 1
    return {"groups": dict(sorted(groups.items()))}


# ----------------------------------------------------------------- the model step

def catalog_prompt():
    tables = []
    for name, spec in CATALOG.items():
        fields = "; ".join(f"{f} ({kind}): {about}" for f, (kind, about) in spec["fields"].items())
        tables.append(f"{name} - {spec['about']}. Fields: {fields}")
    return "\n".join(tables)


def intent_schema():
    return {
        "type": "object",
        "properties": {
            "table": {"type": "string", "enum": list(CATALOG)},
            "filters": {"type": "array", "maxItems": MAX_FILTERS, "items": {
                "type": "object",
                "properties": {"field": {"type": "string", "enum": ALL_FIELDS},
                               "op": {"type": "string", "enum": list(KQL_OPERATORS)},
                               "value": {"type": ["string", "integer"]}},
                "required": ["field", "op", "value"], "additionalProperties": False}},
            "window_hours": {"type": "integer", "enum": list(WINDOWS)},
            "action": {"type": "string", "enum": list(ACTIONS)},
            "count_by": {"type": ["string", "null"], "enum": ALL_FIELDS + [None]},
            "limit": {"type": "integer", "minimum": 1, "maximum": MAX_LIMIT},
        },
        "required": ["table", "filters", "window_hours", "action", "count_by", "limit"],
        "additionalProperties": False,
    }


def generate(question, draft=None):
    """Question -> {"status": "ok", intent, kql, ...} or {"status": "refused", reasons, ...}. Never raises."""
    started = time.monotonic()
    result = {"version": QUERY_VERSION, "status": "refused", "reasons": [], "intent": None, "kql": None,
              "placeholders": [], "seconds": 0.0}
    try:
        if type(question) is not str or not 3 <= len(question.strip()) <= MAX_QUESTION:
            raise QueryRefused(["bad_question"])
        if any(ord(c) < 32 for c in question):
            raise QueryRefused(["control_characters"])
        masked, mapping = mask_identifiers(question.strip())
        result["placeholders"] = sorted(mapping)
        if draft is None:
            import llm_client

            draft = llm_client.draft_query_intent_with_ollama
        intent = normalize(draft(masked))
        reasons = validate_intent(intent, mapping)
        if reasons:
            raise QueryRefused(reasons)
        real = restore(intent, mapping)
        kql = render_kql(real)
        if not is_safe_kql(kql):
            raise QueryRefused(["unsafe_render"])
        result.update(status="ok", intent=real, kql=kql)
    except QueryRefused as refused:
        result["reasons"] = refused.reasons
    except Exception:  # model unavailable or malformed output: refuse, never guess
        result["reasons"] = ["model_unavailable_or_malformed"]
    result["seconds"] = round(time.monotonic() - started, 2)
    return result


# ----------------------------------------------------------------- deterministic lab data

LAB_NOW = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)


def lab_dataset(now=LAB_NOW):
    """Small, deterministic lab tables. Built so that most wrong filters change the answer."""
    import random

    rng = random.Random(20261215)
    accounts = ["alice@contoso.test", "bob@contoso.test", "svc-backup@contoso.test", "carol@contoso.test"]
    devices = ["vlab-device-a", "vlab-device-b", "vlab-device-c"]
    ages = [0.5, 2, 5, 12, 20, 30, 50, 100, 150, 300, 500, 700]
    data = {name: [] for name in CATALOG}
    for i in range(160):
        account = rng.choice(accounts)
        data["SigninLogs"].append({
            "id": f"S{i:03d}", "TimeGenerated": now - timedelta(hours=rng.choice(ages) + rng.random()),
            "UserPrincipalName": account, "ResultType": rng.choice([0, 0, 0, 50126, 50053, 53003]),
            "IPAddress": rng.choice(["198.51.100.7", "203.0.113.5", "192.0.2.44", "198.51.100.90"]),
            "AppDisplayName": rng.choice(["Azure Portal", "Microsoft Teams", "Office 365 Exchange Online"]),
            "Location": rng.choice(["US", "US", "GB", "IN", "BR"])})
    for i in range(160):
        data["DeviceProcessEvents"].append({
            "id": f"P{i:03d}", "Timestamp": now - timedelta(hours=rng.choice(ages) + rng.random()),
            "DeviceName": rng.choice(devices),
            "FileName": rng.choice(["powershell.exe", "cmd.exe", "rundll32.exe", "chrome.exe", "certutil.exe"]),
            "AccountName": rng.choice(["alice", "bob", "svc-backup", "system"]),
            "InitiatingProcessFileName": rng.choice(["explorer.exe", "winword.exe", "services.exe", "cmd.exe"])})
    for i in range(160):
        data["DeviceNetworkEvents"].append({
            "id": f"N{i:03d}", "Timestamp": now - timedelta(hours=rng.choice(ages) + rng.random()),
            "DeviceName": rng.choice(devices),
            "RemoteIP": rng.choice(["203.0.113.5", "198.51.100.20", "192.0.2.80", "203.0.113.99"]),
            "RemotePort": rng.choice([443, 443, 80, 445, 3389, 8080]),
            "InitiatingProcessFileName": rng.choice(["chrome.exe", "powershell.exe", "svchost.exe", "curl.exe"]),
            "ActionType": rng.choice(["ConnectionSuccess", "ConnectionSuccess", "ConnectionFailed"])})
    for i in range(60):
        data["AuditLogs"].append({
            "id": f"A{i:03d}", "TimeGenerated": now - timedelta(hours=rng.choice(ages) + rng.random()),
            "OperationName": rng.choice(["Add member to role", "Remove member from role", "Reset user password",
                                         "Update user", "Add user"]),
            "InitiatedByUser": rng.choice(accounts), "TargetUser": rng.choice(accounts),
            "Result": rng.choice(["success", "success", "failure"])})
    return data
