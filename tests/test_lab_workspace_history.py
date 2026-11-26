"""History visibility for the local lab; no model calls or remediation."""

from pathlib import Path
from uuid import uuid4

import pytest

from lab_remediation import LabActor, LabRemediationService
from persistent_state import PersistentInvestigationOwners


def test_investigation_history_owner_scoped(tmp_path: Path):
    owners = PersistentInvestigationOwners(tmp_path / "state.sqlite3")
    first = str(uuid4())
    other = str(uuid4())
    newest = str(uuid4())
    owners[first] = "analyst-1"
    owners[other] = "analyst-2"
    owners[newest] = "analyst-1"
    assert owners.list_owned("analyst-1") == [newest, first]
    assert owners.list_owned("analyst-2") == [other]
    assert owners.list_owned("analyst-1", limit=1) == [newest]
    with pytest.raises(ValueError):
        owners.list_owned("analyst-1", limit=10000)


def test_lab_proposal_history_filters_requester_and_manager(tmp_path: Path):
    service = LabRemediationService(tmp_path / "lab.sqlite3")
    analyst1 = LabActor("analyst-1", "security_analyst")
    analyst2 = LabActor("analyst-2", "security_analyst")
    manager = LabActor("manager-1", "incident_manager")
    one = service.create_proposal(case_id="SOC-001", thread_id=str(uuid4()), target_id="lab-account-001", request_id=str(uuid4()), actor=analyst1)
    two = service.create_proposal(case_id="SOC-001", thread_id=str(uuid4()), target_id="lab-account-001", request_id=str(uuid4()), actor=analyst2)
    assert [x["proposal_id"] for x in service.list_proposals(actor=analyst1)] == [one["proposal_id"]]
    assert [x["proposal_id"] for x in service.list_proposals(actor=analyst2)] == [two["proposal_id"]]
    assert {x["proposal_id"] for x in service.list_proposals(actor=manager)} == {one["proposal_id"], two["proposal_id"]}
    with pytest.raises(ValueError):
        service.list_proposals(actor=manager, limit=1000)
