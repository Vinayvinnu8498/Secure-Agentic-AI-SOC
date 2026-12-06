"""Directory-audit-only staging through authenticated MCP and persisted reports."""

import asyncio
from datetime import timedelta
import json

import httpx
import httpx2
from fastapi.testclient import TestClient

from microsoft_connectors import MicrosoftEvidenceConnector
from safe_evidence import QualifiedEvidenceBatch
from test_microsoft_cloud_preflight import SIGNING_KEY, reviewer_token
from test_microsoft_runtime import ACTOR, END, START, TENANT, environment


def test_directory_audit_only_stage(environment, monkeypatch, tmp_path):
    import adaptive_graph
    import audit_log
    import llm_client
    import main
    import microsoft_runtime
    from adaptive_graph_state import validate_adaptive_checkpoint
    from mcp_server import mcp
    from microsoft_cloud_preflight import run_preflight
    from persistent_state import create_checkpointer

    case_id = environment["thread_id"]
    capability = "entra_role_changes"
    initiator = "initiator@example.invalid"
    target = "target@example.invalid"
    display_name = "Fixture role display name"
    occurred_at = START + timedelta(minutes=5)
    audit_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("SOC_MICROSOFT_CAPABILITIES", capability)
    monkeypatch.setenv("SOC_JWT_SECRET", SIGNING_KEY)
    monkeypatch.setenv("SOC_CORRELATION_KEY", bytes(range(32)).hex())
    monkeypatch.setattr(audit_log, "AUDIT_LOG_PATH", audit_path)
    monkeypatch.setattr(microsoft_runtime, "write_audit_event", audit_log.write_audit_event)
    environment["grants"][case_id]["capabilities"] = [capability]
    environment["grant_path"].write_text(json.dumps(environment["grants"]), encoding="utf-8")

    requests = []

    def graph_provider(request):
        requests.append(request)
        assert request.method == "GET"
        assert request.url.host == "graph.microsoft.com"
        assert request.url.path == "/v1.0/auditLogs/directoryAudits"
        assert request.headers["Authorization"] == "Bearer fixture-token"
        assert "activityDateTime ge 2026-11-18T00:00:00Z" in request.url.params["$filter"]
        assert "activityDateTime le 2026-11-18T12:00:00Z" in request.url.params["$filter"]
        assert "activityDisplayName eq 'Add member to role'" in request.url.params["$filter"]
        return httpx.Response(200, json={"value": [{
            "id": "role-stage-fixture",
            "activityDateTime": occurred_at.isoformat(),
            "category": "RoleManagement",
            "activityDisplayName": "Add member to role",
            "result": "success",
            "initiatedBy": {"user": {"userPrincipalName": initiator}},
            "targetResources": [
                {"type": "User", "userPrincipalName": target},
                {"type": "Role", "displayName": display_name},
            ],
        }]})

    class FixtureConnector(MicrosoftEvidenceConnector):
        def __init__(self, token_provider, *, workspace_id=None):
            super().__init__(
                token_provider, workspace_id=workspace_id, transport=httpx.MockTransport(graph_provider),
            )

    monkeypatch.setattr(microsoft_runtime, "MicrosoftEvidenceConnector", FixtureConnector)
    token = reviewer_token()
    headers = {"Authorization": f"Bearer {token}"}
    preflight = asyncio.run(run_preflight(case_id, START, END, token))
    assert preflight["status"] == "configuration_checked"
    assert preflight["capabilities"][capability]["configuration"] == "authorized"
    assert preflight["capabilities"]["entra_signins"]["configuration"] == "not_configured"
    assert preflight["connectivity"]["graph"] == "not_run"
    assert not requests and not environment["calls"]

    projections = []

    def choose(objectives, assessments, choices):
        projections.append([objectives, assessments, choices])
        assert [choice["operation"] for choice in choices] == [capability]
        return 0

    def focus(projection):
        projections.append(projection)
        return "review_role_activity"

    monkeypatch.setattr(adaptive_graph, "select_adaptive_decision_with_ollama", choose)
    monkeypatch.setattr(llm_client, "select_adaptive_synthesis_focus", focus)
    mcp_app = mcp.streamable_http_app()
    retrieve = adaptive_graph.execute_adaptive_retrieval

    async def local_retrieval(**kwargs):
        return await retrieve(**kwargs, transport=httpx2.ASGITransport(app=mcp_app))

    monkeypatch.setattr(adaptive_graph, "execute_adaptive_retrieval", local_retrieval)
    endpoint = f"/alerts/agent/investigations/{case_id}/adaptive"

    async def run():
        async with mcp.session_manager.run():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=main.app), base_url="http://testserver",
            ) as client:
                response = await client.post(
                    endpoint, headers=headers,
                    json={"incident_family": "privilege", "start": START.isoformat(), "end": END.isoformat()},
                )
                assert response.status_code == 200, response.text
                return response.json()

    result = asyncio.run(run())
    assert result["progress"]["record_count"] == 1
    assert result["progress"]["retrieval_count"] == 1
    assert len(requests) == 1
    assert environment["calls"] == ["token"]

    persisted_db = tmp_path / "adaptive_investigations.sqlite3"
    assert persisted_db.is_file()
    saver = create_checkpointer(persisted_db)
    try:
        graph = adaptive_graph.build_adaptive_graph(checkpointer=saver)
        state = graph.get_state({"configurable": {"thread_id": case_id, "checkpoint_ns": ""}}).values
        validate_adaptive_checkpoint(state, investigation_id=case_id)
        batch, = state["qualified_evidence_batches"]
        record, = QualifiedEvidenceBatch.model_validate(batch).records
        assert record.case_id == case_id and record.event_time == occurred_at
        assert record.provenance.source_namespace == f"ms.entra_audit.{TENANT.replace('-', '')}"
        assert record.provenance.adapter_id == "microsoft.entra_role_changes.v1"
        assert record.provenance.acquisition_kind == "live_query"
        report = state["synthesis_report"]
        assert report["selected_focus"] == "review_role_activity"
        assert report["observed_facts"][0]["evidence_id"] == record.evidence_id
        assert report["role_activity"][0]["evidence_id"] == record.evidence_id
        assert report["role_activity"][0]["operation"] == "add_member"
        assert not report["role_associations"]
        assert report["action_executed"] is False and report["compromise_established"] is False
        assert len(projections) == 2
        raw = json.dumps([preflight, state, projections]) + audit_path.read_text(encoding="utf-8")
        for private in (initiator, target, display_name, "fixture-secret", "fixture-token", token):
            assert private not in raw
    finally:
        saver.conn.close()

    # The authenticated report path must reopen the persisted case without cloud access.
    monkeypatch.setenv("SOC_MICROSOFT_CONNECTORS_ENABLED", "false")
    with TestClient(main.app) as client:
        report_endpoint = endpoint + "/report"
        other = reviewer_token(subject="unauthorized-reviewer")
        assert client.get(report_endpoint, headers={"Authorization": f"Bearer {other}"}).status_code == 404
        reopened = client.get(report_endpoint, headers=headers)
        assert reopened.status_code == 200
        view = reopened.json()
        assert view["report"] == report
        assert view["report_review_pending"] is True
        assert view["review"] is None
    assert len(requests) == 1
