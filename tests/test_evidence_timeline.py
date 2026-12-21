"""P8 1b: the evidence timeline shows only admitted evidence, only to the investigation's owner."""

import json
import secrets
import time
from types import SimpleNamespace
from uuid import uuid4

import jwt
import pytest
from fastapi.testclient import TestClient

import main
from auth import JWT_ALGORITHM, JWT_AUDIENCE, JWT_ISSUER
from evidence_timeline import FIELDS, MAX_EVENTS, MAX_TEXT, project_timeline

def synthetic_case():
    from pathlib import Path
    case = json.loads((Path(__file__).resolve().parents[1] / "Data" / "synthetic_case_001.json").read_text())
    case["events"][0]["raw_payload"] = "should never be returned"
    case["internal_note"] = "should never be returned"
    return case


# ---------------- projection ----------------

def test_only_the_five_fields_and_the_gaps_are_kept():
    timeline = project_timeline(synthetic_case())
    assert [e["event_id"] for e in timeline["events"]] == ["EV-001", "EV-002", "EV-003", "EV-004", "EV-005"]
    assert all(set(e) == set(FIELDS) for e in timeline["events"])
    assert "should never be returned" not in json.dumps(timeline)
    assert len(timeline["known_gaps"]) == 4 and timeline["truncated"] is False


def test_size_limits_and_bad_rows():
    case = {"events": [{"event_id": f"EV-{i}", "details": "x" * (MAX_TEXT + 50)} for i in range(MAX_EVENTS + 5)]
            + ["not a dict"], "known_gaps": ["gap", 7, ""]}
    case["events"].insert(0, {"details": "no id"})
    timeline = project_timeline(case)
    assert len(timeline["events"]) == MAX_EVENTS - 1          # first slot held the row with no id
    assert len(timeline["events"][0]["details"]) == MAX_TEXT + 1
    assert timeline["truncated"] is True
    assert timeline["known_gaps"] == ["gap"]


@pytest.mark.parametrize("bad", [None, {}, {"events": "x"}, []])
def test_unusable_case_is_refused(bad):
    with pytest.raises(ValueError):
        project_timeline(bad)


# ---------------- endpoint ----------------

@pytest.fixture()
def api(monkeypatch):
    secret = secrets.token_urlsafe(48)
    monkeypatch.setenv("SOC_JWT_SECRET", secret)
    thread = str(uuid4())
    with main.INVESTIGATION_OWNER_LOCK:
        main.INVESTIGATION_OWNERS[thread] = "analyst-a"
    state = {"alert": {"alert_id": "SOC-001"}, "guardrail_blocked": False,
             "validated_evidence_case": synthetic_case()}
    monkeypatch.setattr(main.soc_graph, "get_state", lambda config: SimpleNamespace(values=state, next=()))

    def headers(user, role="security_analyst"):
        now = int(time.time())
        token = jwt.encode({"sub": user, "role": role, "iss": JWT_ISSUER, "aud": JWT_AUDIENCE,
                            "iat": now, "nbf": now, "exp": now + 300}, secret, algorithm=JWT_ALGORITHM)
        return {"Authorization": "Bearer " + token}

    return SimpleNamespace(client=TestClient(main.app), thread=thread, state=state, headers=headers,
                           url=f"/alerts/agent/investigations/{thread}/evidence")


def test_owner_gets_the_admitted_timeline_uncached(api):
    r = api.client.get(api.url, headers=api.headers("analyst-a"))
    assert r.status_code == 200
    assert r.headers["cache-control"] == "no-store, private"
    body = r.json()
    assert body["alert_id"] == "SOC-001" and len(body["events"]) == 5
    assert "should never be returned" not in r.text


def test_anyone_else_is_refused(api):
    assert api.client.get(api.url).status_code == 401
    assert api.client.get(api.url, headers=api.headers("analyst-b")).status_code == 404
    assert api.client.get("/alerts/agent/investigations/not-a-uuid/evidence",
                          headers=api.headers("analyst-a")).status_code == 404


@pytest.mark.parametrize("change", [
    {"guardrail_blocked": True},                     # quarantined run
    {"guardrail_blocked": None},                     # unknown state counts as blocked
    {"validated_evidence_case": None},               # no admitted evidence
])
def test_no_timeline_unless_evidence_was_admitted(api, change):
    api.state.update(change)
    r = api.client.get(api.url, headers=api.headers("analyst-a"))
    assert r.status_code == 409
    assert "EV-00" not in r.text


def test_dashboard_builds_the_timeline_safely():
    from pathlib import Path
    page = (Path(__file__).resolve().parents[1] / "dashboard.html").read_text(encoding="utf-8")
    loader = page.split("// ---------------- Evidence timeline (P8 1b)")[1].split("async function investigateAlert")[0]
    assert "innerHTML" not in loader and "textContent" in loader
    assert "/evidence" in loader and "r.status === 409" in loader
    assert 'byId("evidence-timeline").hidden = true;' in page          # cleared when a new run starts
    assert 'id="signin-mode"' in page
    # A quarantine can happen after the model ran (rejected output), so the page must not claim it never did.
    assert "nothing reached the AI" not in page
