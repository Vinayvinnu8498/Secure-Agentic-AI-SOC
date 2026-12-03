
import asyncio
from datetime import datetime, timedelta, timezone

import pytest

from review_service import ReviewerContext
from microsoft_evidence_gateway import (
    EvidenceGrant,
    MicrosoftEvidenceGateway,
)


START = datetime(2026, 11, 18, tzinfo=timezone.utc)
END = START + timedelta(hours=12)


class FixtureService:
    def __init__(self):
        self.calls = 0

    async def retrieve(self, actor, **query):
        self.calls += 1

        return {
            "capability": query["capability"],
            "record_count": 0,
            "qualified_evidence": None,
            "truncated": False,
            "action_executed": False,
        }


def setup_gateway(expired=False, audit_available=True):
    service = FixtureService()
    events = []

    grant = EvidenceGrant(
        case_id="TEST-001",
        owner_id="analyst-001",
        capabilities=frozenset({"entra_signins"}),
        start=START,
        end=END,
        expires_at=datetime.now(timezone.utc) + timedelta(
            hours=-1 if expired else 1
        ),
    )

    def audit(event):
        events.append(event)
        return audit_available

    gateway = MicrosoftEvidenceGateway(
        service=service,
        grant_lookup=lambda case_id: (
            grant if case_id == "TEST-001" else None
        ),
        audit_writer=audit,
    )

    return gateway, service, events


def retrieve(gateway, user="analyst-001",
             role="security_analyst",
             case="TEST-001",
             capability="entra_signins",
             start=START, end=END):

    return asyncio.run(gateway.retrieve(
        ReviewerContext(user, role),
        case_id=case,
        capability=capability,
        start=start,
        end=end,
    ))


def test_authorized_retrieval():
    gateway, service, events = setup_gateway()

    result = retrieve(gateway)

    assert service.calls == 1
    assert result["action_executed"] is False

    assert [event["outcome"] for event in events] == [
        "requested",
        "authorized",
        "completed",
    ]

    assert len({event["request_id"] for event in events}) == 1


@pytest.mark.parametrize("overrides", [
    {"user": "different-analyst"},
    {"role": "viewer"},
    {"case": "unapproved-case"},
    {"capability": "defender_alerts"},
    {"start": START - timedelta(hours=1)},
    {"end": END + timedelta(hours=1)},
])
def test_unauthorized_query(overrides):
    gateway, service, events = setup_gateway()

    with pytest.raises(PermissionError):
        retrieve(gateway, **overrides)

    assert service.calls == 0
    assert events[-1]["outcome"] == "denied"


def test_expired_grant():
    gateway, service, events = setup_gateway(expired=True)

    with pytest.raises(PermissionError):
        retrieve(gateway)

    assert service.calls == 0


def test_audit_failure_blocks_retrieval():
    gateway, service, events = setup_gateway(
        audit_available=False
    )

    with pytest.raises(PermissionError):
        retrieve(gateway)

    assert service.calls == 0


def test_completion_audit_failure_blocks_evidence_release():
    gateway, service, events = setup_gateway()

    gateway._audit_writer = lambda event: (
        event["outcome"] != "completed"
    )

    with pytest.raises(PermissionError):
        retrieve(gateway)

    assert service.calls == 1
