"""Synthetic Microsoft transport for the AI effectiveness benchmark.

Use the production token provider, connector and evidence gateway with these
transports. A fixture request never leaves the benchmark process.
"""

from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import re
from urllib.parse import parse_qs
from uuid import UUID

import httpx

from correlation_identity import load_correlation_identity
from email_evidence import HUNTING_COLUMNS as EMAIL_COLUMNS, normalize_email_event
from file_evidence import HUNTING_COLUMNS as FILE_COLUMNS, normalize_file_event
from network_evidence import HUNTING_COLUMNS as NETWORK_COLUMNS, normalize_network_event
from process_evidence import HUNTING_COLUMNS as PROCESS_COLUMNS, normalize_process_event
from safe_evidence import EvidenceProvenance, QualifiedEvidenceRecord


START = datetime(2025, 1, 16, tzinfo=timezone.utc)
END = START + timedelta(days=1)
TENANT = "f0051000-0000-4000-8000-000000000001"
CLIENT = "f0051000-0000-4000-8000-000000000002"
WORKSPACE = "f0051000-0000-4000-8000-000000000003"
CLIENT_SECRET = "synthetic-benchmark-client"

GRAPH_AUDIENCE = "https://graph.microsoft.com"
SENTINEL_AUDIENCE = "https://api.loganalytics.io"
TOKEN_URL = f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token"
SENTINEL_URL = f"https://api.loganalytics.azure.com/v1/workspaces/{WORKSPACE}/query"
BEARER_TOKENS = {
    GRAPH_AUDIENCE: "synthetic-benchmark-graph",
    SENTINEL_AUDIENCE: "synthetic-benchmark-sentinel",
}
GRAPH_LISTS = {
    "/v1.0/auditLogs/signIns": "entra_signins",
    "/v1.0/auditLogs/directoryAudits": "entra_role_changes",
    "/v1.0/security/alerts_v2": "defender_alerts",
}
HUNTING_TABLES = {
    "EmailEvents": ("defender_email_events", EMAIL_COLUMNS, normalize_email_event),
    "DeviceProcessEvents": ("defender_process_events", PROCESS_COLUMNS, normalize_process_event),
    "DeviceFileEvents": ("defender_file_events", FILE_COLUMNS, normalize_file_event),
    "DeviceNetworkEvents": ("defender_network_events", NETWORK_COLUMNS, normalize_network_event),
}
NORMALIZERS = {operation: normalize for operation, _, normalize in HUNTING_TABLES.values()}
SENTINEL_COLUMNS = ("TimeGenerated", "Id", "UserPrincipalName", "IPAddress", "ResultType")
SUPPORTED = set(GRAPH_LISTS.values()) | set(NORMALIZERS) | {"sentinel_signins"}


def _utc(value):
    return value.isoformat().replace("+00:00", "Z")


TIMESPAN = f"{_utc(START)}/{_utc(END)}"


def _project(scenario_id, event, ordinal):
    native_id = f"{scenario_id}-{event['id']}"
    timestamp = _utc(START + timedelta(minutes=event["minute"]))
    operation = event["operation"]
    if operation == "entra_signins":
        return {
            "id": native_id, "createdDateTime": timestamp, "userPrincipalName": event["account"],
            "ipAddress": event["ip"], "status": {"errorCode": event["result"]},
        }
    if operation == "sentinel_signins":
        return dict(zip(SENTINEL_COLUMNS, (
            timestamp, native_id, event["account"], event["ip"], str(event["result"]),
        )))
    if operation == "entra_role_changes":
        return {
            "id": native_id, "activityDateTime": timestamp, "category": "RoleManagement",
            "activityDisplayName": {"add": "Add member to role", "remove": "Remove member from role"}[event["change"]],
            "result": event["result"],
            "targetResources": [{"type": "User", "userPrincipalName": event["account"]}],
        }
    if operation == "defender_alerts":
        entities = []
        if event.get("account"):
            entities.append({
                "@odata.type": "#microsoft.graph.security.userEvidence",
                "userAccount": {"userPrincipalName": event["account"]},
            })
        return {
            "id": native_id, "createdDateTime": timestamp, "severity": event["severity"],
            "category": event["category"], "status": "new", "title": "Synthetic security observation",
            "evidence": entities,
        }
    if operation == "defender_email_events":
        return {
            "Timestamp": timestamp, "NetworkMessageId": native_id, "ReportId": str(ordinal),
            "RecipientEmailAddress": event["account"], "ThreatTypes": "Phish",
            "DeliveryAction": event["delivery"].title(),
        }
    device_row = {"Timestamp": timestamp, "DeviceId": event["device"], "ReportId": str(ordinal)}
    if operation == "defender_process_events":
        return {**device_row, "ActionType": "ProcessCreated", "FileName": event["image"]}
    if operation == "defender_file_events":
        return {
            **device_row, "ActionType": event["activity"], "RequestProtocol": event["protocol"],
            "LabelPresence": event.get("label", "unreported"),
            "PathKey": sha256(event["path"].encode("utf-8")).hexdigest(),
        }
    if operation == "defender_network_events":
        return {
            **device_row,
            "ActionType": {"success": "ConnectionSuccess", "failure": "ConnectionFailed"}[event["action"]],
            "RemoteIP": event["ip"], "RemotePort": str(event["port"]), "Protocol": event["protocol"],
            "InitiatingProcessFileName": event["image"],
            "InitiatingProcessAccountUpn": event.get("account") or "",
        }
    raise ValueError("Unknown fixture operation")


class FixtureProvider:
    """Replay one frozen scenario across benchmark modes and reject out-of-scope requests."""

    def __init__(self, scenario):
        self.operations = frozenset(scenario["operations"])
        if len(self.operations) != 4 or len(scenario["operations"]) != 4 or not self.operations <= SUPPORTED:
            raise ValueError("Each scenario requires four distinct supported operations")
        self.workspace_id = WORKSPACE if "sentinel_signins" in self.operations else None
        self.requests = []
        self.token_requests = []
        self.violations = []
        self._rows = {operation: [] for operation in sorted(self.operations)}
        ids = set()
        for ordinal, event in enumerate(scenario["events"], start=1):
            event_id, operation, minute = (event[key] for key in ("id", "operation", "minute"))
            if not re.fullmatch(r"[A-Za-z0-9-]{1,100}", event_id) or event_id in ids:
                raise ValueError("Invalid or duplicate corpus event ID")
            if operation not in self.operations or type(minute) is not int or not 0 <= minute < 1440:
                raise ValueError("Corpus event outside the authorized operation or window")
            ids.add(event_id)
            self._rows[operation].append((minute, event_id, _project(scenario["id"], event, ordinal)))
        for operation, rows in self._rows.items():
            rows.sort(key=lambda row: (-row[0], row[1]))
        self.token_transport = httpx.MockTransport(self._token_request)
        self.evidence_transport = httpx.MockTransport(self._evidence_request)

    def _require(self, condition, message):
        if not condition:
            self.violations.append(message)
            raise AssertionError(message)

    def _token_request(self, request):
        self._require(request.method == "POST" and str(request.url) == TOKEN_URL, "Unexpected OAuth endpoint")
        fields = parse_qs(request.content.decode("ascii"), strict_parsing=True)
        scope, = fields.pop("scope", ("",))
        audience = scope.removesuffix("/.default")
        self._require(
            audience in BEARER_TOKENS and scope == f"{audience}/.default",
            "Unexpected OAuth audience",
        )
        self._require(
            fields == {
                "grant_type": ["client_credentials"], "client_id": [CLIENT], "client_secret": [CLIENT_SECRET],
            },
            "Unexpected OAuth client configuration",
        )
        self.token_requests.append(audience)
        return httpx.Response(200, json={"access_token": BEARER_TOKENS[audience], "token_type": "Bearer"})

    def _return_rows(self, operation, limit):
        self._require(operation in self.operations, "Fixture operation was not case-authorized")
        self._require(type(limit) is int and 1 <= limit <= 100, "Fixture row cap outside connector limits")
        matches = self._rows[operation][:limit]
        self.requests.append({
            "operation": operation, "limit": limit,
            "returned_event_ids": [event_id for _, event_id, _ in matches],
        })
        return [row for _, _, row in matches]

    def _limit(self, value):
        self._require(isinstance(value, str) and re.fullmatch(r"[1-9][0-9]{0,2}", value), "Missing fixture row cap")
        return int(value)

    def _kql_limit(self, query, table, field):
        expected_prefix = (
            f"{table} | where {field} >= datetime({_utc(START)}) "
            f"and {field} < datetime({_utc(END)}) | "
        )
        self._require(query.startswith(expected_prefix), "Unexpected fixture query bounds")
        return self._limit(query.rpartition(" | take ")[2])

    def _evidence_request(self, request):
        path = request.url.path
        if str(request.url) == SENTINEL_URL:
            self._require(self.workspace_id == WORKSPACE, "Unexpected fixture workspace")
            self._require(
                request.method == "POST"
                and request.headers.get("Authorization") == f"Bearer {BEARER_TOKENS[SENTINEL_AUDIENCE]}",
                "Unexpected Sentinel method or authorization",
            )
            body = json.loads(request.content)
            self._require(
                set(body) == {"query", "timespan"} and body["timespan"] == TIMESPAN,
                "Unexpected Sentinel time scope",
            )
            rows = self._return_rows(
                "sentinel_signins", self._kql_limit(body["query"], "SigninLogs", "TimeGenerated"),
            )
            return httpx.Response(200, json={"tables": [{
                "columns": [{"name": name} for name in SENTINEL_COLUMNS],
                "rows": [[row[name] for name in SENTINEL_COLUMNS] for row in rows],
            }]})

        self._require(
            request.url.scheme == "https" and request.url.host == "graph.microsoft.com" and request.url.port is None
            and request.headers.get("Authorization") == f"Bearer {BEARER_TOKENS[GRAPH_AUDIENCE]}",
            "Unexpected Graph host or authorization",
        )
        if path in GRAPH_LISTS:
            operation = GRAPH_LISTS[path]
            self._require(
                request.method == "GET" and set(request.url.params.keys()) == {"$filter", "$top"},
                "Unexpected Graph list method or fields",
            )
            expected_filter = f"createdDateTime ge {_utc(START)} and createdDateTime lt {_utc(END)}"
            if operation == "entra_role_changes":
                expected_filter = (
                    f"activityDateTime ge {_utc(START)} and activityDateTime le {_utc(END)} "
                    "and (activityDisplayName eq 'Add member to role' or activityDisplayName eq 'Remove member from role')"
                )
            self._require(request.url.params["$filter"] == expected_filter, "Unexpected Graph filter")
            rows = self._return_rows(operation, self._limit(request.url.params["$top"]))
            return httpx.Response(200, json={"value": rows})

        self._require(
            path == "/v1.0/security/runHuntingQuery" and request.method == "POST" and not request.url.params,
            "Unexpected Graph hunting endpoint",
        )
        body = json.loads(request.content)
        self._require(set(body) == {"Query", "Timespan"} and body["Timespan"] == TIMESPAN, "Unexpected hunting time scope")
        table = body["Query"].partition(" | ")[0]
        self._require(table in HUNTING_TABLES, "Unexpected hunting table")
        operation, columns, _ = HUNTING_TABLES[table]
        rows = self._return_rows(operation, self._kql_limit(body["Query"], table, "Timestamp"))
        return httpx.Response(200, json={
            "schema": [{"name": name, "type": kind} for name, kind in columns.items()],
            "results": rows,
        })

    def evidence_ids(self, case_id):
        """Project frozen corpus event IDs onto the case's production citation IDs."""
        from microsoft_evidence import CAPABILITIES

        correlation = load_correlation_identity()

        def entity_reference(entity_type, value):
            return correlation.derive(
                tenant_id=TENANT, case_id=case_id, entity_type=entity_type, value=value,
            )

        ids = {}
        tenant = UUID(TENANT).hex
        for operation, rows in self._rows.items():
            namespace_label, _, _ = CAPABILITIES[operation]
            namespace = f"ms.{namespace_label}.{tenant}"
            if operation == "sentinel_signins":
                namespace += f".{UUID(WORKSPACE).hex}"
            provenance = EvidenceProvenance(
                source_namespace=namespace, adapter_id=f"microsoft.{operation}.v1",
                acquisition_kind="live_query", acquired_at=END,
            )
            for _, event_id, row in rows:
                if operation in NORMALIZERS:
                    native_id, _, _ = NORMALIZERS[operation](row, entity_reference=entity_reference)
                else:
                    native_id = row["Id"] if operation == "sentinel_signins" else row["id"]
                # Reuse the citation key property without creating an admitted fixture record.
                ids[event_id] = QualifiedEvidenceRecord.model_construct(
                    source_event_id=native_id, provenance=provenance,
                ).evidence_id
        return ids
