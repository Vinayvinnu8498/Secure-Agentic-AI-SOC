"""Mock-provider acceptance through real MCP, LangGraph, persistence and review."""

import asyncio
import json
import os
import time
from datetime import timedelta

import httpx
import httpx2
import jwt

from email_evidence import HUNTING_COLUMNS as EMAIL_COLUMNS
from file_evidence import HUNTING_COLUMNS as FILE_COLUMNS
from process_evidence import HUNTING_COLUMNS as PROCESS_COLUMNS
from review_service import ReviewerContext
from test_mcp_tool_execution import execute_mcp_request
from test_microsoft_runtime import (
    ACTOR,
    END,
    START,
    TENANT,
    create_microsoft_mcp_token,
    environment,
)


OPERATIONS = {
    "entra_signins": "identity_signins",
    "entra_role_changes": "privilege_activity",
    "defender_email_events": "email_activity",
    "defender_process_events": "endpoint_processes",
    "defender_file_events": "file_activity",
    "defender_network_events": "network_activity",
}
ACCOUNT = "combined-analyst@example.test"
OTHER_ACCOUNT = "unrelated-analyst@example.test"
SIGNIN_IP = "192.0.2.71"
REMOTE_IP = "192.0.2.73"
DEVICE = "combined-private-device"
OTHER_DEVICE = "combined-unrelated-device"
IMAGE = "combined-private-image.exe"
PATH_KEY = "c" * 64
EMAIL_ID = "combined-private-message-id"


def _at(minute):
    return (START + timedelta(minutes=minute)).isoformat()


def _hunting_response(columns, rows):
    return httpx.Response(200, json={
        "schema": [{"name": name, "type": kind} for name, kind in columns.items()],
        "results": rows,
    })


def _network_row(minute, *, account=ACCOUNT, device=DEVICE):
    return {
        "Timestamp": _at(minute),
        "DeviceId": device,
        "ReportId": str(880000000000000 + minute),
        "ActionType": "ConnectionSuccess",
        "RemoteIP": REMOTE_IP,
        "RemotePort": "445",
        "Protocol": "Tcp",
        "InitiatingProcessFileName": IMAGE,
        "InitiatingProcessAccountUpn": account,
    }


def test_combined_investigation_correlates_six_authorized_capabilities(
    environment, monkeypatch, tmp_path,
):
    import adaptive_graph
    import audit_log
    import llm_client
    import main
    import microsoft_runtime
    from adaptive_graph_state import validate_adaptive_checkpoint
    from auth import JWT_ALGORITHM, JWT_AUDIENCE, JWT_ISSUER
    from fastapi.testclient import TestClient
    from mcp_server import mcp
    from microsoft_connectors import MicrosoftEvidenceConnector
    from network_evidence import HUNTING_COLUMNS as NETWORK_COLUMNS
    from persistent_state import create_checkpointer

    case = environment["thread_id"]
    grant = environment["grants"][case]
    grant_path = environment["grant_path"]
    monkeypatch.setenv("SOC_CORRELATION_KEY", bytes(range(32)).hex())
    monkeypatch.setenv("SOC_MICROSOFT_CAPABILITIES", ",".join(OPERATIONS))
    audit_path = tmp_path / "combined-audit.jsonl"
    monkeypatch.setattr(audit_log, "AUDIT_LOG_PATH", audit_path)
    monkeypatch.setattr(microsoft_runtime, "write_audit_event", audit_log.write_audit_event)
    requests, projections = [], []

    def provider(request):
        assert request.url.host == "graph.microsoft.com"
        assert request.headers["Authorization"] == "Bearer fixture-token"
        path = request.url.path
        if path == "/v1.0/auditLogs/signIns":
            requests.append("entra_signins")
            assert request.method == "GET"
            signins = [{
                "id": f"combined-signin-{minute}",
                "createdDateTime": _at(minute),
                "userPrincipalName": ACCOUNT,
                "ipAddress": SIGNIN_IP,
                "status": {"errorCode": 0 if minute == 128 else 50126},
            } for minute in (120, 121, 122, 123, 124, 128)]
            return httpx.Response(200, json={"value": signins})
        if path == "/v1.0/auditLogs/directoryAudits":
            requests.append("entra_role_changes")
            assert request.method == "GET"
            return httpx.Response(200, json={"value": [{
                "id": "combined-role-event",
                "category": "RoleManagement",
                "activityDisplayName": "Add member to role",
                "activityDateTime": _at(132),
                "result": "success",
                "initiatedBy": {"user": {"userPrincipalName": OTHER_ACCOUNT}},
                "targetResources": [
                    {"type": "User", "userPrincipalName": ACCOUNT},
                    {"type": "Role", "displayName": "Combined Fixture Role"},
                ],
            }]})
        assert path == "/v1.0/security/runHuntingQuery" and request.method == "POST"
        query = json.loads(request.content)
        assert query["Timespan"] == "2026-11-18T00:00:00Z/2026-11-18T12:00:00Z"
        table = query["Query"].split()[0]
        if table == "EmailEvents":
            requests.append("defender_email_events")
            return _hunting_response(EMAIL_COLUMNS, [{
                "Timestamp": _at(115),
                "NetworkMessageId": EMAIL_ID,
                "ReportId": "combined-private-email-id",
                "RecipientEmailAddress": ACCOUNT,
                "ThreatTypes": "Phish",
                "DeliveryAction": "Delivered",
            }])
        if table == "DeviceProcessEvents":
            requests.append("defender_process_events")
            return _hunting_response(PROCESS_COLUMNS, [{
                "Timestamp": _at(130),
                "DeviceId": DEVICE,
                "ReportId": "881000000000000",
                "ActionType": "ProcessCreated",
                "FileName": IMAGE,
            }])
        if table == "DeviceFileEvents":
            requests.append("defender_file_events")
            return _hunting_response(FILE_COLUMNS, [{
                "Timestamp": _at(136),
                "DeviceId": DEVICE,
                "ReportId": "882000000000000",
                "ActionType": "FileModified",
                "RequestProtocol": "SMB",
                "LabelPresence": "present",
                "PathKey": PATH_KEY,
            }])
        assert table == "DeviceNetworkEvents"
        requests.append("defender_network_events")
        return _hunting_response(NETWORK_COLUMNS, [
            _network_row(134, account=ACCOUNT.upper()),
            _network_row(135, account=OTHER_ACCOUNT, device=OTHER_DEVICE),
            _network_row(190),
        ])

    class FixtureConnector(MicrosoftEvidenceConnector):
        def __init__(self, token_provider, *, workspace_id=None):
            super().__init__(
                token_provider, workspace_id=workspace_id, transport=httpx.MockTransport(provider),
            )

    monkeypatch.setattr(microsoft_runtime, "MicrosoftEvidenceConnector", FixtureConnector)
    arguments = {
        "thread_id": case, "capability": "defender_network_events", "limit": 50,
        "start": START.isoformat(), "end": END.isoformat(),
    }

    def lookup(actor):
        token = create_microsoft_mcp_token(monkeypatch, actor)
        return asyncio.run(execute_mcp_request(token, "lookup_microsoft_evidence", arguments))

    assert lookup(ACTOR).is_error
    grant["capabilities"] = list(OPERATIONS)
    grant["tenant_id"] = "33333333-3333-4333-8333-333333333333"
    grant_path.write_text(json.dumps(environment["grants"]), encoding="utf-8")
    assert lookup(ACTOR).is_error
    grant["tenant_id"] = TENANT
    grant_path.write_text(json.dumps(environment["grants"]), encoding="utf-8")
    assert lookup(ReviewerContext("unrelated-owner", ACTOR.role)).is_error
    assert not requests and not environment["calls"]

    def choose(objectives, assessments, choices):
        projections.append([objectives, assessments, choices])
        return next((i for i, choice in enumerate(choices)
                     if choice["capability"] == "identity_signins"), 0)

    def focus(projection):
        projections.append(projection)
        return "review_role_activity"

    monkeypatch.setattr(adaptive_graph, "select_adaptive_decision_with_ollama", choose)
    monkeypatch.setattr(llm_client, "select_adaptive_synthesis_focus", focus)
    app = mcp.streamable_http_app()
    retrieve = adaptive_graph.execute_adaptive_retrieval

    async def local_retrieval(**kwargs):
        return await retrieve(**kwargs, transport=httpx2.ASGITransport(app=app))

    monkeypatch.setattr(adaptive_graph, "execute_adaptive_retrieval", local_retrieval)

    def headers(user):
        now = int(time.time())
        token = jwt.encode(
            dict(sub=user, role=ACTOR.role, iss=JWT_ISSUER, aud=JWT_AUDIENCE,
                 iat=now, nbf=now, exp=now + 300),
            os.environ["SOC_JWT_SECRET"],
            algorithm=JWT_ALGORITHM,
        )
        return {"Authorization": "Bearer " + token}

    endpoint = f"/alerts/agent/investigations/{case}/adaptive"

    async def run():
        async with mcp.session_manager.run():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=main.app), base_url="http://testserver",
            ) as client:
                body = {"incident_family": "combined", "start": START.isoformat(), "end": END.isoformat()}
                denied = await client.post(
                    endpoint, headers=headers(ACTOR.user_id), json=dict(body, max_retrievals=200),
                )
                assert denied.status_code == 422
                assert not requests and not environment["calls"]
                response = await client.post(
                    endpoint, headers=headers(ACTOR.user_id), json=body,
                )
                assert response.status_code == 200, response.text
                return response.json()

    result = asyncio.run(run())
    assert result["progress"]["record_count"] == 13, result
    assert result["progress"]["retrieval_count"] == 6
    assert set(requests) == OPERATIONS.keys()
    saver = create_checkpointer(tmp_path / "adaptive_investigations.sqlite3")
    try:
        graph = adaptive_graph.build_adaptive_graph(checkpointer=saver)
        state = graph.get_state({"configurable": {"thread_id": case, "checkpoint_ns": ""}}).values
        validate_adaptive_checkpoint(state, investigation_id=case)
        report = state["synthesis_report"]
        assert report["report_version"] == "1.6"
        assert report["requires_human_review"] is True
        assert {
            item["capability"] for item in report["retrieval_coverage"]
        } == set(OPERATIONS.values())
        facts = {fact["evidence_id"]: fact for fact in report["observed_facts"]}
        tenant = TENANT.replace("-", "")
        assert all(fact["source_namespace"].endswith("." + tenant) for fact in facts.values())
        selected_network = next(
            fact["evidence_id"] for fact in facts.values()
            if fact["event_type"] == "endpoint_network_connection" and fact["recorded_time"] == _at(134)
        )
        assert len(report["network_activity"]) == 3
        role_link, = report["role_associations"]
        email_link, = report["correlation"]["email_authentication_relationships"]
        auth_ids = set(email_link["authentication_evidence_ids"])
        assert facts[email_link["email_evidence_id"]]["event_type"] == "email_processing"
        assert set(role_link["evidence_ids"]) == auth_ids | {role_link["role_evidence_id"]}
        relationships = report["correlation"]["endpoint_activity_relationships"]
        assert len(relationships) == 3
        types = {
            "process_creation_and_network_connection": "endpoint_process_creation",
            "file_activity_and_network_connection": "endpoint_file_activity",
            "authentication_sequence_and_network_connection": "identity_signin",
        }
        assert {link["kind"] for link in relationships} == types.keys()
        for link in relationships:
            evidence_ids = link["evidence_ids"]
            assert selected_network in evidence_ids
            assert {facts[eid]["event_type"] for eid in evidence_ids} == {
                "endpoint_network_connection", types[link["kind"]],
            }
            if link["kind"] == "authentication_sequence_and_network_connection":
                assert auth_ids & set(evidence_ids)
            assert link["requires_human_review"] is True
            assert link["causation_established"] is False
        for flag in (
            "action_executed", "malicious_execution_established", "compromise_established",
            "causation_established", "data_exposure_established",
            "lateral_movement_established", "data_exfiltration_established",
        ):
            assert report[flag] is False
        assert projections and any(isinstance(item, dict) for item in projections)
        raw = json.dumps([state, projections]) + audit_path.read_text(encoding="utf-8")
        for private in (
            ACCOUNT, OTHER_ACCOUNT, SIGNIN_IP, REMOTE_IP, DEVICE, OTHER_DEVICE,
            IMAGE, PATH_KEY, EMAIL_ID, "Combined Fixture Role", "fixture-token", "fixture-secret",
        ):
            assert private not in raw
    finally:
        saver.conn.close()

    monkeypatch.setenv("SOC_MICROSOFT_CONNECTORS_ENABLED", "false")

    report_endpoint = endpoint + "/report"
    correlation_endpoint = endpoint.removesuffix("/adaptive") + "/correlation"
    with TestClient(main.app) as client:
        assert client.get(report_endpoint, headers=headers("unrelated-owner")).status_code == 404
        assert client.get(correlation_endpoint, headers=headers("unrelated-owner")).status_code == 404
        correlation_view = client.get(correlation_endpoint, headers=headers(ACTOR.user_id))
        assert correlation_view.status_code == 200, correlation_view.text
        assert correlation_view.json()["correlation"] == report["correlation"]
        response = client.get(report_endpoint, headers=headers(ACTOR.user_id))
        assert response.status_code == 200, response.text
        view = response.json()
        assert view["report"] == report
        data = {"decision": "approve", "report_sha256": view["report_sha256"]}
        approved = client.post(report_endpoint + "/review", headers=headers(ACTOR.user_id), json=data)
        assert approved.status_code == 200, approved.text
        assert approved.json()["action_executed"] is False
        persisted = client.get(report_endpoint, headers=headers(ACTOR.user_id)).json()
        assert persisted["analysis_status"] == "human_approved"
        assert persisted["report"]["lateral_movement_established"] is False
    assert len(requests) == 6
