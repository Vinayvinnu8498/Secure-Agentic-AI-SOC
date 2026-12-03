
import asyncio
import json
from datetime import datetime, timezone, timedelta
from uuid import uuid4

import httpx
import pytest
import audit_log

from microsoft_connectors import (
    MicrosoftEvidenceConnector,
    ConnectorError,
)


@pytest.mark.parametrize("payload", [
    {"value": [], "error": {"code": "PartialError"}},
    {"value": [], "partialError": {"code": "Incomplete"}},
    {"value": [], "@odata.nextLink": True},
    {"value": [], "@odata.nextLink": ""},
    {"value": [], "padding": "x" * 2_100_000},
])
def test_unsafe_provider_response_rejected(payload):

    async def token_provider(audience):
        return "fixture-token"

    connector = MicrosoftEvidenceConnector(
        token_provider,
        transport=httpx.MockTransport(
            lambda request: httpx.Response(
                200, json=payload
            )
        ),
    )

    end = datetime.now(timezone.utc)

    with pytest.raises(ConnectorError):
        asyncio.run(
            connector.retrieve(
                "entra_signins",
                start=end - timedelta(hours=1),
                end=end,
                limit=50,
            )
        )


def test_sentinel_query_and_schema_boundary():

    async def token_provider(audience):
        return "fixture-token"

    def handler(request):
        body = json.loads(request.content)

        assert "TimeGenerated >= datetime(" in body["query"]
        assert "TimeGenerated < datetime(" in body["query"]

        return httpx.Response(
            200,
            json={
                "tables": [{
                    "columns": [{"name": "UnexpectedColumn"}],
                    "rows": [],
                }]
            },
        )

    connector = MicrosoftEvidenceConnector(
        token_provider,
        workspace_id=str(uuid4()),
        transport=httpx.MockTransport(handler),
    )

    end = datetime.now(timezone.utc)

    with pytest.raises(ConnectorError):
        asyncio.run(
            connector.retrieve(
                "sentinel_signins",
                start=end - timedelta(hours=1),
                end=end,
                limit=50,
            )
        )


def test_persistent_audit_correlation(monkeypatch, tmp_path):

    log_path = tmp_path / "audit.jsonl"

    monkeypatch.setattr(
        audit_log, "AUDIT_LOG_PATH", log_path
    )

    request_id = str(uuid4())
    thread_id = str(uuid4())

    for outcome in ("requested", "authorized", "completed"):

        metadata = {
            "request_id": request_id,
            "capability": "entra_signins",
        }

        if outcome == "completed":
            metadata["record_count"] = 1

        audit_log.write_audit_event(
            event_type="microsoft_evidence_" + outcome,
            outcome=outcome,
            thread_id=thread_id,
            actor_id="test-analyst",
            tool_name="lookup_microsoft_evidence",
            microsoft_metadata=metadata,
        )

    events = [
        json.loads(line)
        for line in log_path.read_text(
            encoding="utf-8"
        ).splitlines()
    ]

    assert len(events) == 3

    assert {
        event["request_id"] for event in events
    } == {request_id}

    assert {
        event["thread_id"] for event in events
    } == {thread_id}

    assert events[-1]["record_count"] == 1


@pytest.mark.parametrize("metadata", [
    None,
    {},
    {"request_id": "invalid", "capability": "entra_signins"},
    {"request_id": str(uuid4()), "capability": "unapproved"},
    {
        "request_id": str(uuid4()),
        "capability": "entra_signins",
        "record_count": 1,
    },
    {
        "request_id": str(uuid4()),
        "capability": "entra_signins",
        "secret": "forbidden",
    },
])
def test_invalid_audit_metadata_rejected(
    monkeypatch, tmp_path, metadata
):
    log_path = tmp_path / "audit.jsonl"

    monkeypatch.setattr(
        audit_log, "AUDIT_LOG_PATH", log_path
    )

    with pytest.raises(ValueError):
        audit_log.write_audit_event(
            event_type="microsoft_evidence_requested",
            outcome="requested",
            tool_name="lookup_microsoft_evidence",
            microsoft_metadata=metadata,
        )

    assert not log_path.exists()
