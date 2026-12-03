import asyncio
import copy
import json
import secrets
import time

import httpx2
import jwt
import pytest

from pydantic import ValidationError

import audit_log

from auth import JWT_ISSUER, JWT_MCP_AUDIENCE
from mcp_server import mcp

from mcp_client_adapter import (
    MCPEvidenceCategoryRequest,
    lookup_alert_via_mcp,
    lookup_evidence_category_via_mcp,
    validate_category_response,
)

from review_service import ReviewerContext
from tool_gateway import get_authorized_evidence_category


# --------------------------------------------------
# Shared Test Credentials and Isolated Audit Storage
# --------------------------------------------------

@pytest.fixture
def test_credentials(monkeypatch, tmp_path):

    secret = secrets.token_urlsafe(48)

    monkeypatch.setenv(
        "SOC_JWT_SECRET",
        secret,
    )

    log_path = tmp_path / "adapter_audit.jsonl"

    monkeypatch.setattr(
        audit_log,
        "AUDIT_LOG_PATH",
        log_path,
    )

    now = int(time.time())

    token = jwt.encode(
        {
            "sub": "analyst-160",
            "role": "security_analyst",
            "iss": JWT_ISSUER,
            "aud": JWT_MCP_AUDIENCE,
            "iat": now,
            "nbf": now,
            "exp": now + 300,
        },
        secret,
        algorithm="HS256",
    )

    return token, secret, log_path


# --------------------------------------------------
# Existing Alert Adapter Regression Tests
# --------------------------------------------------

def test_authenticated_adapter_lookup(test_credentials):

    token, secret, log_path = test_credentials

    async def run_lookup():

        app = mcp.streamable_http_app()

        transport = httpx2.ASGITransport(
            app=app
        )

        async with mcp.session_manager.run():
            return await lookup_alert_via_mcp(
                "SOC-001",
                mcp_token=token,
                transport=transport,
            )

    result = asyncio.run(run_lookup())

    assert result["status"] == "success"
    assert result["tool"] == "lookup_simulated_alert"
    assert result["data"]["alert_id"] == "SOC-001"
    assert result["data"]["source"] == "identity-sim"
    assert result["action_executed"] is False

    assert log_path.exists()

    events = [
        json.loads(line)
        for line in log_path.read_text(
            encoding="utf-8"
        ).splitlines()
    ]

    assert len(events) == 1

    event = events[0]

    assert event["event_type"] == "tool_access_allowed"
    assert event["actor_id"] == "analyst-160"
    assert event["tool_name"] == "lookup_simulated_alert"
    assert event["alert_id"] == "SOC-001"

    log_text = log_path.read_text(
        encoding="utf-8"
    )

    assert token not in log_text
    assert secret not in log_text


def test_adapter_rejects_invalid_alert_id():

    async def run_lookup():
        return await lookup_alert_via_mcp(
            "SOC-001; whoami",
            mcp_token="test-placeholder",
        )

    with pytest.raises(ValidationError):
        asyncio.run(run_lookup())


def test_adapter_requires_trusted_token():

    async def run_lookup():
        return await lookup_alert_via_mcp(
            "SOC-001",
            mcp_token="",
        )

    with pytest.raises(PermissionError):
        asyncio.run(run_lookup())


# --------------------------------------------------
# P2: Authenticated MCP Category Integration Tests
# --------------------------------------------------

@pytest.mark.parametrize(
    "category, expected_ids",
    [
        (
            "authentication",
            {"EV-001", "EV-002", "EV-003"},
        ),
        (
            "device",
            {"EV-004"},
        ),
        (
            "file",
            {"EV-005"},
        ),
    ],
)
def test_authenticated_category_adapter(
    test_credentials,
    category,
    expected_ids,
):

    token, secret, log_path = test_credentials

    async def run_lookup():

        app = mcp.streamable_http_app()

        transport = httpx2.ASGITransport(
            app=app
        )

        async with mcp.session_manager.run():
            return await lookup_evidence_category_via_mcp(
                "SOC-001",
                category=category,
                mcp_token=token,
                transport=transport,
            )

    result = asyncio.run(run_lookup())

    # Preserve the existing graph evidence contract.
    assert set(result) == {
        "tool_lookup",
        "evidence_case",
        "validated_evidence",
        "qualified_evidence",
    }

    qualified = result["qualified_evidence"]
    assert qualified["contract_version"] == "3.0"
    assert qualified["case_id"] == "CASE-001"
    assert qualified["mode"] == "replay"
    assert len(qualified["records"]) == len(expected_ids)
    assert {
        record["source_event_id"]
        for record in qualified["records"]
    } == set(expected_ids)
    assert all(
        record["provenance"]["acquisition_kind"]
        == "synthetic_fixture"
        for record in qualified["records"]
    )

    lookup = result["tool_lookup"]
    case = result["evidence_case"]
    batch = result["validated_evidence"]

    assert lookup["status"] == "success"
    assert lookup["tool"] == "lookup_simulated_alert"
    assert lookup["data"]["alert_id"] == "SOC-001"
    assert lookup["action_executed"] is False

    assert case["case_id"] == "CASE-001"
    assert batch["case_id"] == "CASE-001"
    assert batch["mode"] == "replay"

    assert {
        event["event_id"]
        for event in case["events"]
    } == expected_ids

    assert {
        record["source_event_id"]
        for record in batch["records"]
    } == expected_ids

    assert len(case["events"]) == len(expected_ids)
    assert len(batch["records"]) == len(expected_ids)

    # Confirm authorized gateway activity was audited.
    assert log_path.exists()

    events = [
        json.loads(line)
        for line in log_path.read_text(
            encoding="utf-8"
        ).splitlines()
    ]

    allowed = [
        event
        for event in events
        if event["event_type"] == "tool_access_allowed"
    ]

    assert len(allowed) == 1

    assert allowed[0]["actor_id"] == "analyst-160"
    assert allowed[0]["alert_id"] == "SOC-001"
    assert allowed[0]["outcome"] == "success"

    log_text = log_path.read_text(
        encoding="utf-8"
    )

    assert token not in log_text
    assert secret not in log_text

    # Credentials must not become graph state.
    serialized = json.dumps(result)

    assert token not in serialized
    assert secret not in serialized


# --------------------------------------------------
# P2: Local Request Validation
# --------------------------------------------------

@pytest.mark.parametrize(
    "alert_id, category",
    [
        ("SOC-999", "authentication"),
        ("SOC-LAB-001", "authentication"),
        ("SOC-001", "unapproved_category"),
        ("SOC-001", "../Data"),
        ("SOC-001", ""),
        ("SOC-001", None),
    ],
)
def test_category_adapter_rejects_invalid_requests(
    alert_id,
    category,
):

    async def run_lookup():
        return await lookup_evidence_category_via_mcp(
            alert_id,
            category=category,
            mcp_token="test-placeholder",
        )

    # Invalid requests must fail before network access.
    with pytest.raises(ValidationError):
        asyncio.run(run_lookup())


@pytest.mark.parametrize(
    "token",
    ["", "   ", None],
)
def test_category_adapter_requires_credentials(token):

    async def run_lookup():
        return await lookup_evidence_category_via_mcp(
            "SOC-001",
            category="authentication",
            mcp_token=token,
        )

    with pytest.raises(PermissionError):
        asyncio.run(run_lookup())


# --------------------------------------------------
# P2: Genuine Evidence Response Fixture
# --------------------------------------------------

@pytest.fixture
def valid_category_response(test_credentials):
    """
    Build a genuine response using the existing gateway.

    No invented evidence records or mocked validation
    results are used.
    """

    actor = ReviewerContext(
        user_id="analyst-160",
        role="security_analyst",
    )

    data = get_authorized_evidence_category(
        alert_id="SOC-001",
        actor=actor,
        category="authentication",
    )

    return {
        "tool": "lookup_evidence_category",
        "status": "success",
        "alert_id": "SOC-001",
        "category": "authentication",
        "data": data,
        "action_executed": False,
    }


@pytest.fixture
def authentication_request():

    return MCPEvidenceCategoryRequest.model_validate(
        {
            "alert_id": "SOC-001",
            "category": "authentication",
        }
    )


def test_category_response_accepts_valid_evidence(
    valid_category_response,
    authentication_request,
):

    result = validate_category_response(
        valid_category_response,
        authentication_request,
    )

    assert result["evidence_case"]["case_id"] == "CASE-001"

    assert len(
        result["validated_evidence"]["records"]
    ) == 3


# --------------------------------------------------
# P2: Manipulated MCP Response Rejection
# --------------------------------------------------

@pytest.mark.parametrize(
    "mutation",
    [
        "wrong_tool",
        "wrong_status",
        "wrong_alert",
        "wrong_category",
        "wrong_case",
        "wrong_lookup_alert",
        "action_executed",
        "numeric_action_status",
        "underlying_action_executed",
        "unexpected_field",
        "unexpected_event_field",
        "duplicate_event",
        "duplicate_record",
        "missing_record",
        "wrong_event_id",
        "wrong_event_type",
        "wrong_source",
        "wrong_details",
        "wrong_timestamp",
        "missing_timezone",
        "wrong_batch_mode",
        "wrong_batch_case",
        "empty_events",
    ],
)
def test_category_response_rejects_manipulation(
    valid_category_response,
    authentication_request,
    mutation,
):

    response = copy.deepcopy(
        valid_category_response
    )

    data = response["data"]
    case = data["evidence_case"]
    batch = data["validated_evidence"]

    event = case["events"][0]

    if mutation == "wrong_tool":

        response["tool"] = "unapproved_tool"

    elif mutation == "wrong_status":

        response["status"] = "failed"

    elif mutation == "wrong_alert":

        response["alert_id"] = "SOC-999"

    elif mutation == "wrong_category":

        response["category"] = "device"

    elif mutation == "wrong_case":

        case["case_id"] = "CASE-999"

    elif mutation == "wrong_lookup_alert":

        data["tool_lookup"]["data"]["alert_id"] = "SOC-999"

    elif mutation == "action_executed":

        response["action_executed"] = True

    elif mutation == "numeric_action_status":

        response["action_executed"] = 0

    elif mutation == "underlying_action_executed":

        data["tool_lookup"]["action_executed"] = True

    elif mutation == "unexpected_field":

        response["role"] = "incident_manager"

    elif mutation == "unexpected_event_field":

        event["instruction"] = "unapproved instruction"

    elif mutation == "duplicate_event":

        case["events"].append(
            copy.deepcopy(event)
        )

    elif mutation == "duplicate_record":

        batch["records"].append(
            copy.deepcopy(batch["records"][0])
        )

    elif mutation == "missing_record":

        batch["records"].pop()

    elif mutation == "wrong_event_id":

        event["event_id"] = "EV-999"

    elif mutation == "wrong_event_type":

        event["type"] = "file_access"

    elif mutation == "wrong_source":

        event["source"] = "unapproved-source"

    elif mutation == "wrong_details":

        event["details"] = "Manipulated evidence"

    elif mutation == "wrong_timestamp":

        event["time"] = "2026-01-01T00:00:00Z"

    elif mutation == "missing_timezone":

        event["time"] = "2026-11-18T08:00:00"

    elif mutation == "wrong_batch_mode":

        batch["mode"] = "unapproved-mode"

    elif mutation == "wrong_batch_case":

        batch["case_id"] = "CASE-999"

    elif mutation == "empty_events":

        case["events"] = []

    else:
        pytest.fail(
            "Unknown test mutation"
        )

    # Every manipulated response must fail validation.
    with pytest.raises((ValidationError, ValueError)):
        validate_category_response(
            response,
            authentication_request,
        )