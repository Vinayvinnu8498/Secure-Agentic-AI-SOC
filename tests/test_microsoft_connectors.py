
import asyncio
from datetime import datetime, timezone

import httpx
import pytest

from microsoft_connectors import MicrosoftEvidenceConnector, ConnectorError
from microsoft_evidence import AuthorizedMicrosoftEvidence
from review_service import ReviewerContext
from safe_evidence import QualifiedEvidenceBatch


TENANT = "11111111-1111-4111-8111-111111111111"
WORKSPACE = "22222222-2222-4222-8222-222222222222"

START = datetime(2026, 11, 18, tzinfo=timezone.utc)
END = datetime(2026, 11, 19, tzinfo=timezone.utc)

ACTOR = ReviewerContext("analyst-test", "security_analyst")

CAPABILITIES = {
    "entra_signins",
    "sentinel_signins",
    "defender_alerts",
}


async def token_provider(audience):
    return "fixture-token"


def build_service(handler, allowed=CAPABILITIES):
    connector = MicrosoftEvidenceConnector(
        token_provider,
        workspace_id=WORKSPACE,
        transport=httpx.MockTransport(handler),
    )

    return AuthorizedMicrosoftEvidence(
        connector,
        tenant_id=TENANT,
        allowed_capabilities=allowed,
    )


@pytest.mark.parametrize(
    "capability,path,event_type,method",
    [
        (
            "entra_signins",
            "/v1.0/auditLogs/signIns",
            "identity_signin",
            "GET",
        ),
        (
            "sentinel_signins",
            f"/v1/workspaces/{WORKSPACE}/query",
            "identity_signin",
            "POST",
        ),
        (
            "defender_alerts",
            "/v1.0/security/alerts_v2",
            "security_alert",
            "GET",
        ),
    ],
)
def test_microsoft_connector(capability, path, event_type, method):

    requests = []

    def handler(request):
        requests.append(request)

        assert request.method == method
        assert request.url.path == path
        assert request.headers["Authorization"] == "Bearer fixture-token"

        if capability == "sentinel_signins":
            return httpx.Response(200, json={
                "tables": [{
                    "columns": [
                        {"name": "TimeGenerated"},
                        {"name": "Id"},
                        {"name": "UserPrincipalName"},
                        {"name": "IPAddress"},
                        {"name": "ResultType"},
                    ],
                    "rows": [[
                        "2026-11-18T08:00:00Z",
                        "fixture-001",
                        "test-user",
                        "198.51.100.24",
                        "0",
                    ]],
                }]
            })

        return httpx.Response(200, json={
            "value": [{
                "id": "fixture-001",
                "createdDateTime": "2026-11-18T08:00:00Z",
                "userPrincipalName": "test-user",
                "ipAddress": "198.51.100.24",
                "status": "active",
                "title": "Synthetic security alert",
                "severity": "medium",
            }]
        })

    service = build_service(handler)

    result = asyncio.run(service.retrieve(
        ACTOR,
        case_id="TEST-001",
        capability=capability,
        start=START,
        end=END,
    ))

    batch = QualifiedEvidenceBatch.model_validate(
        result["qualified_evidence"]
    )

    assert len(requests) == 1
    assert result["record_count"] == 1
    assert result["action_executed"] is False
    assert batch.case_id == "TEST-001"
    assert batch.records[0].event_type == event_type
    assert batch.records[0].source_event_id == "fixture-001"
    assert batch.records[0].evidence_id.startswith("E3-")
    assert batch.records[0].provenance.acquisition_kind == "live_query"


def deny_network(request):
    pytest.fail("Unauthorized request reached network")


def test_unauthorized_role():
    service = build_service(deny_network)

    with pytest.raises(PermissionError):
        asyncio.run(service.retrieve(
            ReviewerContext("viewer", "viewer"),
            case_id="TEST-001",
            capability="entra_signins",
            start=START,
            end=END,
        ))


def test_unauthorized_capability():
    service = build_service(
        deny_network,
        allowed={"entra_signins"},
    )

    with pytest.raises(PermissionError):
        asyncio.run(service.retrieve(
            ACTOR,
            case_id="TEST-001",
            capability="defender_alerts",
            start=START,
            end=END,
        ))


def test_invalid_query_range():
    service = build_service(deny_network)

    with pytest.raises(ValueError):
        asyncio.run(service.retrieve(
            ACTOR,
            case_id="TEST-001",
            capability="entra_signins",
            start=END,
            end=START,
        ))


def test_provider_access_denied():
    service = build_service(
        lambda request: httpx.Response(403)
    )

    with pytest.raises(ConnectorError):
        asyncio.run(service.retrieve(
            ACTOR,
            case_id="TEST-001",
            capability="entra_signins",
            start=START,
            end=END,
        ))


def test_out_of_range_evidence():
    service = build_service(
        lambda request: httpx.Response(200, json={
            "value": [{
                "id": "outside-window",
                "createdDateTime": "2026-11-17T08:00:00Z",
            }]
        })
    )

    with pytest.raises(ValueError):
        asyncio.run(service.retrieve(
            ACTOR,
            case_id="TEST-001",
            capability="entra_signins",
            start=START,
            end=END,
        ))


def test_empty_provider_response():
    service = build_service(
        lambda request: httpx.Response(200, json={"value": []})
    )

    result = asyncio.run(service.retrieve(
        ACTOR,
        case_id="TEST-001",
        capability="entra_signins",
        start=START,
        end=END,
    ))

    assert result["record_count"] == 0
    assert result["qualified_evidence"] is None
    assert result["action_executed"] is False

@pytest.fixture(autouse=True)
def correlation_test_key(monkeypatch):

    import secrets

    monkeypatch.setenv(
        "SOC_CORRELATION_KEY",
        secrets.token_hex(32),
    )
