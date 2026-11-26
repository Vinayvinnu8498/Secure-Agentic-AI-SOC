"""Authenticated lab workspace history must be owner scoped and read-only."""

import secrets
import time
from types import SimpleNamespace
from uuid import uuid4

import jwt
import pytest
from fastapi.testclient import TestClient

import main
from auth import JWT_ALGORITHM, JWT_AUDIENCE, JWT_ISSUER
from lab_remediation import LabActor, LabRemediationService
from persistent_state import PersistentInvestigationOwners


@pytest.fixture
def workspace(monkeypatch, tmp_path):
    secret = secrets.token_urlsafe(48)
    monkeypatch.setenv("SOC_JWT_SECRET", secret)
    owners = PersistentInvestigationOwners(tmp_path / "investigations.sqlite3")
    own_id, other_id = str(uuid4()), str(uuid4())
    owners[own_id] = "analyst-a"
    owners[other_id] = "analyst-b"
    monkeypatch.setattr(main, "INVESTIGATION_OWNERS", owners)

    def fake_state(config):
        thread_id = config["configurable"]["thread_id"]
        return SimpleNamespace(
            next=(),
            values={
                "alert": {"alert_id": "SOC-001", "source": "identity-sim"},
                "analysis_status": "human_approved", "priority": "P2",
                "requires_human_review": False, "guardrail_blocked": False,
                "action_executed": False, "ai_analysis": "PROTECTED REPORT CONTENT",
            },
        )

    monkeypatch.setattr(main.soc_graph, "get_state", fake_state)
    service = LabRemediationService(tmp_path / "lab.sqlite3")
    main.app.dependency_overrides[main.get_lab_remediation_service] = lambda: service

    def headers(subject, role="security_analyst"):
        now = int(time.time())
        token = jwt.encode(
            {"sub": subject, "role": role, "iss": JWT_ISSUER, "aud": JWT_AUDIENCE,
             "iat": now, "nbf": now, "exp": now + 300},
            secret, algorithm=JWT_ALGORITHM,
        )
        return {"Authorization": "Bearer " + token}

    yield service, own_id, other_id, headers
    main.app.dependency_overrides.clear()


def test_workspace_session_requires_authentication(workspace):
    with TestClient(main.app) as client:
        assert client.get("/lab/workspace/session").status_code == 401
        resp = client.get("/lab/workspace/session", headers=workspace[3]("analyst-a"))
        assert resp.status_code == 200
        assert resp.json() == {"user_id": "analyst-a", "role": "security_analyst"}


def test_history_scoped_to_owner_and_excludes_protected_report(workspace):
    _, own_id, other_id, headers = workspace
    with TestClient(main.app) as client:
        response = client.get("/lab/workspace/investigations", headers=headers("analyst-a"))
        assert response.status_code == 200
        data = response.json()
        assert len(data["investigations"]) == 1
        assert data["investigations"][0]["thread_id"] == own_id
        assert other_id not in response.text
        assert "PROTECTED REPORT CONTENT" not in response.text
        assert response.headers["cache-control"].startswith("no-store")


def test_lab_proposals_and_ledger_scope(workspace):
    service, own_id, other_id, headers = workspace
    first = service.create_proposal(
        case_id="SOC-001", thread_id=own_id, target_id="lab-account-001",
        request_id=str(uuid4()), actor=LabActor("analyst-a", "security_analyst"),
    )
    second = service.create_proposal(
        case_id="SOC-001", thread_id=other_id, target_id="lab-account-001",
        request_id=str(uuid4()), actor=LabActor("analyst-b", "security_analyst"),
    )
    with TestClient(main.app) as client:
        own = client.get("/lab/remediation/proposals", headers=headers("analyst-a"))
        assert own.status_code == 200
        assert [p["proposal_id"] for p in own.json()["proposals"]] == [first["proposal_id"]]
        denied = client.get(
            f"/lab/remediation/proposals/{second['proposal_id']}/events",
            headers=headers("analyst-a"),
        )
        assert denied.status_code == 404
        manager = client.get(
            "/lab/remediation/proposals", headers=headers("manager", "incident_manager")
        )
        assert manager.status_code == 200
        assert len(manager.json()["proposals"]) == 2
        ledger = client.get(
            f"/lab/remediation/proposals/{first['proposal_id']}/events",
            headers=headers("analyst-a"),
        )
        assert ledger.status_code == 200
        assert ledger.json()["events"][0]["event_type"] == "proposed"
        assert ledger.json()["events"][0]["actor_id"] == "analyst-a"
