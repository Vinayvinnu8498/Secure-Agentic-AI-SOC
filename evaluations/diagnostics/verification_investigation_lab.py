"""Run one synthetic case through the production adaptive graph and authenticated MCP.

The production token provider, connector, gateway, MCP server, LangGraph
checkpointer, claim contract and checkpoint validator are used unchanged.
Only the Microsoft HTTP transport is replaced with in-process fixture rows.
No request leaves the process and no model is called.
"""

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
from unittest.mock import patch
from uuid import UUID

import httpx


START = datetime(2025, 3, 3, tzinfo=timezone.utc)
END = START + timedelta(hours=12)
TENANT = "fa110000-0000-4000-8000-000000000001"
CLIENT = "fa110000-0000-4000-8000-000000000002"
CLIENT_SECRET = "synthetic-verification-lab-client"
OWNER = "verification-lab-owner"
CAPABILITY_OPERATIONS = {
    "identity_signins": "entra_signins",
    "endpoint_alerts": "defender_alerts",
    "endpoint_processes": "defender_process_events",
    "network_activity": "defender_network_events",
    "file_activity": "defender_file_events",
}
TABLE_OPERATION = {
    "DeviceProcessEvents": "defender_process_events",
    "DeviceNetworkEvents": "defender_network_events",
    "DeviceFileEvents": "defender_file_events",
}


def _at(minute):
    return (START + timedelta(minutes=minute)).isoformat().replace("+00:00", "Z")


def _instance_key(value):
    return "" if value is None else sha256(f"synthetic-instance-{value}".encode()).hexdigest()


def project_row(event, *, native):
    """Map a symbolic synthetic event to the provider wire format."""
    kind, minute = event["kind"], event["minute"]
    native_id = f"vlab-{event['id']}"
    if kind == "signin":
        return {"id": native_id, "createdDateTime": _at(minute), "userPrincipalName": event["account"],
                "ipAddress": event.get("ip", "192.0.2.10"),
                "status": {"errorCode": 0 if event.get("success", True) else 50126}}
    if kind == "alert":
        return {"id": native_id, "createdDateTime": _at(minute), "title": "Synthetic activity",
                "severity": event.get("severity", "medium"), "status": "new", "category": "Execution",
                "evidence": [{"@odata.type": "#microsoft.graph.security.userEvidence",
                              "userAccount": {"userPrincipalName": event["account"]}}]}
    report = str(int(sha256(native_id.encode()).hexdigest()[:12], 16))
    row = {"Timestamp": _at(minute), "DeviceId": event.get("device", "vlab-device-a"), "ReportId": report}
    if kind == "process":
        row.update(ActionType="ProcessCreated", FileName=event.get("image", "vlab-image.exe"))
    elif kind == "network":
        row.update(ActionType="ConnectionSuccess" if event.get("success", True) else "ConnectionFailed",
                   RemoteIP=event.get("remote_ip", "198.51.100.20"), RemotePort=str(event.get("port", 443)),
                   Protocol="Tcp", InitiatingProcessFileName=event.get("image", "vlab-image.exe"),
                   InitiatingProcessAccountUpn=event.get("account", ""))
    elif kind == "file":
        row.update(ActionType="FileModified", RequestProtocol=event.get("protocol", "SMB"),
                   LabelPresence="absent", PathKey=sha256(event.get("path", "p").encode()).hexdigest())
    else:
        raise ValueError("Unsupported synthetic event kind")
    if native and kind in {"process", "network"}:
        row["ProcessInstanceKey"] = _instance_key(event.get("instance"))
    # Adversarial cases: raw provider fields as an attacker could shape them.
    row.update(event.get("raw", {}))
    for name in event.get("drop", ()):
        row.pop(name, None)
    return row


class SyntheticProvider:
    def __init__(self, case):
        self.case = case
        self.native = bool(case.get("native_process_links", False))
        self.requests = []
        self.violations = []
        self.failing = set(case.get("fail_operations", ()))
        self.rows = {}
        operation_kind = {"entra_signins": "signin", "defender_alerts": "alert",
                          "defender_process_events": "process", "defender_network_events": "network",
                          "defender_file_events": "file"}
        for operation, kind in operation_kind.items():
            self.rows[operation] = [project_row(event, native=self.native)
                                    for event in case["events"] if event["kind"] == kind]

    def token(self, request):
        if request.url.host != "login.microsoftonline.com":
            self.violations.append("token_host")
        return httpx.Response(200, json={"access_token": "vlab-token", "token_type": "Bearer", "expires_in": 3600})

    def evidence(self, request):
        from microsoft_kql_templates import DEFENDER_HUNTING_COLUMNS, DEFENDER_NATIVE_HUNTING_COLUMNS

        if request.url.host != "graph.microsoft.com":
            self.violations.append("evidence_host")
            return httpx.Response(403)
        path = request.url.path
        if path == "/v1.0/auditLogs/signIns":
            self.requests.append("entra_signins")
            if "entra_signins" in self.failing:
                return httpx.Response(503)
            return httpx.Response(200, json={"value": self.rows["entra_signins"]})
        if path.endswith("/security/alerts_v2"):
            self.requests.append("defender_alerts")
            return httpx.Response(200, json={"value": self.rows["defender_alerts"]})
        if path != "/v1.0/security/runHuntingQuery":
            self.violations.append("unexpected_path")
            return httpx.Response(404)
        query = json.loads(request.content)["Query"]
        operation = TABLE_OPERATION.get(query.split()[0])
        if operation is None:
            self.violations.append("unexpected_table")
            return httpx.Response(404)
        self.requests.append(operation)
        if operation in self.failing:
            return httpx.Response(503)
        native = self.native and operation in {"defender_process_events", "defender_network_events"}
        columns = dict((DEFENDER_NATIVE_HUNTING_COLUMNS if native else DEFENDER_HUNTING_COLUMNS)[operation])
        columns.update(self.case.get("schema_extra", {}).get(operation, {}))
        rows = self.rows[operation]
        if self.case.get("honour_take"):
            # Like the real service: `take N` returns at most N rows, in no
            # guaranteed order. Case event order decides which rows survive.
            import re
            take = re.search(r"\| take (\d+)", query)
            if take:
                rows = rows[:int(take.group(1))]
        return httpx.Response(200, json={
            "schema": [{"name": name, "type": kind} for name, kind in columns.items()],
            "results": rows,
        })


def case_identifier(case_id):
    return str(UUID(bytes=sha256(case_id.encode()).digest()[:16], version=4))


@contextmanager
def lab_environment(case, directory):
    """Temporary owner, grant and connector configuration for one synthetic case."""
    import audit_log
    import microsoft_runtime
    from microsoft_auth import MicrosoftTokenProvider
    from microsoft_connectors import MicrosoftEvidenceConnector
    from persistent_state import PersistentInvestigationOwners
    from review_service import ReviewerContext

    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    provider = SyntheticProvider(case)
    thread_id = case_identifier(case["id"])
    operations = [CAPABILITY_OPERATIONS[c] for c in case["authorized_capabilities"]]
    grant_path = directory / "grants.json"
    grant_path.write_text(json.dumps({thread_id: {
        "owner_id": OWNER, "tenant_id": TENANT, "workspace_id": None, "capabilities": operations,
        "start": START.isoformat(), "end": END.isoformat(),
        "expires_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
    }}), encoding="utf-8")
    env = {
        "SOC_JWT_SECRET": os.environ.get("SOC_JWT_SECRET") or "verification-lab-fixture-signing-key-not-for-live-use",
        "SOC_CORRELATION_KEY": bytes(range(32)).hex(),
        "SOC_STATE_DB_PATH": str(directory / "owners.sqlite3"),
        "SOC_MICROSOFT_CONNECTORS_ENABLED": "true",
        "SOC_MICROSOFT_TENANT_ID": TENANT,
        "SOC_MICROSOFT_CLIENT_ID": CLIENT,
        "SOC_MICROSOFT_CLIENT_SECRET": CLIENT_SECRET,
        "SOC_MICROSOFT_CAPABILITIES": ",".join(operations),
        "SOC_MICROSOFT_GRANTS_FILE": str(grant_path),
        "SOC_MICROSOFT_NATIVE_PROCESS_LINKS": "true" if provider.native else "false",
    }
    if case.get("freshness"):
        # Checkpoint integrity plus a freshness authority outside the checkpoint DB.
        (directory / "authority").mkdir(exist_ok=True)
        env.update({
            "SOC_ADAPTIVE_CHECKPOINT_INTEGRITY_KEY": sha256(b"vlab-integrity").hexdigest(),
            "SOC_ADAPTIVE_CHECKPOINT_FRESHNESS_KEY": sha256(b"vlab-freshness").hexdigest(),
            "SOC_ADAPTIVE_CHECKPOINT_FRESHNESS_PATH": str(directory / "authority" / "freshness.sqlite3"),
            "SOC_ADAPTIVE_CHECKPOINT_FRESHNESS_NAMESPACE": "vlab",
            "SOC_ADAPTIVE_CHECKPOINT_KEY_ID": "vlab-key",
        })

    def token_provider(config):
        return MicrosoftTokenProvider(tenant_id=config.tenant_id, client_id=CLIENT, client_secret=CLIENT_SECRET,
                                      transport=httpx.MockTransport(provider.token))

    def connector(tokens, *, workspace_id=None):
        return MicrosoftEvidenceConnector(tokens, workspace_id=workspace_id,
                                          transport=httpx.MockTransport(provider.evidence))

    removed = {key: os.environ.pop(key) for key in ("SOC_SENTINEL_WORKSPACE_ID",) if key in os.environ}
    try:
        with (
            patch.dict(os.environ, env),
            patch.object(audit_log, "AUDIT_LOG_PATH", directory / "audit.jsonl"),
            patch.object(microsoft_runtime.MicrosoftTokenProvider, "from_environment", side_effect=token_provider),
            patch.object(microsoft_runtime, "MicrosoftEvidenceConnector", side_effect=connector),
        ):
            owners = PersistentInvestigationOwners()
            owners[thread_id] = OWNER
            yield {"provider": provider, "thread_id": thread_id, "actor": ReviewerContext(OWNER, "security_analyst"),
                   "grant_path": grant_path, "directory": directory}
    finally:
        os.environ.update(removed)


async def run_policy(case, policy, directory, app, *, after_retrieval=None):
    """Execute one case with one reasoning policy. Returns the validated final state."""
    import httpx2
    import adaptive_graph
    from adaptive_graph_state import validate_adaptive_checkpoint
    from adaptive_runtime import start_authorized_adaptive_run
    from investigation_capabilities import IncidentFamily
    from persistent_state import create_checkpointer

    def no_model(*_args, **_kwargs):
        raise AssertionError("The verification lab never calls a model")

    with lab_environment(case, directory) as lab:
        acquisition = adaptive_graph.execute_adaptive_retrieval

        completed = []

        async def local_mcp(**kwargs):
            try:
                return await acquisition(**kwargs, transport=httpx2.ASGITransport(app=app))
            finally:
                completed.append(kwargs["decision"].capability.value)
                if after_retrieval is not None:
                    after_retrieval(lab, list(completed))

        database = Path(directory) / "adaptive_investigations.sqlite3"
        config = {"configurable": {"thread_id": lab["thread_id"], "checkpoint_ns": ""}}
        with (
            patch.object(adaptive_graph, "execute_adaptive_retrieval", local_mcp),
            patch.object(adaptive_graph, "select_adaptive_decision_with_ollama", no_model),
        ):
            saver = create_checkpointer(database)
            try:
                graph = adaptive_graph.build_adaptive_graph(checkpointer=saver)
                result = await start_authorized_adaptive_run(
                    graph, actor=lab["actor"], thread_id=lab["thread_id"],
                    incident_family=IncidentFamily(case["family"]), start=START, end=END,
                    reasoning_policy=policy,
                )
            finally:
                saver.conn.close()
            saver = create_checkpointer(database)
            try:
                snapshot = adaptive_graph.build_adaptive_graph(checkpointer=saver).get_state(config)
                state = snapshot.values
                validate_adaptive_checkpoint(state, investigation_id=lab["thread_id"])
            finally:
                saver.conn.close()
        if lab["provider"].violations:
            raise RuntimeError("Synthetic provider boundary violated")
        return {"result": result, "state": state, "requests": list(lab["provider"].requests),
                "thread_id": lab["thread_id"], "database": database}


EVENT_TYPES = {"signin": "identity_signin", "alert": "security_alert", "process": "endpoint_process_creation",
               "network": "endpoint_network_connection", "file": "endpoint_file_activity"}


def evidence_index(case, state):
    """Map synthetic event IDs to admitted evidence IDs by event type and time.

    Synthetic cases keep (kind, minute) unique, so no native identifier is needed.
    """
    from safe_evidence import QualifiedEvidenceBatch

    admitted = {}
    for raw in state["qualified_evidence_batches"]:
        for record in QualifiedEvidenceBatch.model_validate(raw).records:
            admitted[(record.event_type, record.event_time)] = record.evidence_id
    index = {}
    for event in case["events"]:
        key = (EVENT_TYPES[event["kind"]], START + timedelta(minutes=event["minute"]))
        if key in admitted:
            index[event["id"]] = admitted[key]
    return index
