"""P10b: command-line agent API (fake model, in-memory checkpoints; no Ollama)."""
import json
import secrets
import time

import jwt
import pytest
from fastapi.testclient import TestClient
from langgraph.checkpoint.memory import MemorySaver

import audit_log
import command_line_agent as agent
import command_line_agent_runs as runs
import main
from auth import JWT_ALGORITHM, JWT_AUDIENCE, JWT_ISSUER


def fake(masked):
    bad = any(w in masked for w in ("IEX", "MiniDump", "save HKLM", "urlcache", "[SECRET_1]", "Security.evtx",
                                    "--connect"))
    return {"verdict": "suspicious" if bad else "not_suspicious", "techniques": [],
            "reasons": [masked.split()[0]] if bad else []}


@pytest.fixture
def api(monkeypatch, tmp_path):
    secret = secrets.token_urlsafe(48)
    monkeypatch.setenv("SOC_JWT_SECRET", secret)
    audit = tmp_path / "audit.jsonl"
    monkeypatch.setattr(audit_log, "AUDIT_LOG_PATH", audit)
    monkeypatch.setattr(runs, "_GRAPH", agent.build_graph(MemorySaver(), ask=fake))
    runs._ACTIVE.clear()

    def headers(sub, role="security_analyst"):
        now = int(time.time())
        claims = {"sub": sub, "role": role, "iss": JWT_ISSUER, "aud": JWT_AUDIENCE, "iat": now, "nbf": now,
                  "exp": now + 600}
        return {"Authorization": "Bearer " + jwt.encode(claims, secret, algorithm=JWT_ALGORITHM)}

    with TestClient(main.app) as client:
        yield client, headers, audit


def wait_done(client, run_id, h):
    for _ in range(200):
        body = client.get(f"/lab/command-line-agent/runs/{run_id}", headers=h).json()
        if body["status"] != "running":
            return body
        time.sleep(0.05)
    raise AssertionError("run did not finish")


def events(audit):
    return [json.loads(line) for line in audit.read_text(encoding="utf-8").splitlines()]


def test_start_read_and_decide_a_run(api):
    client, headers, audit = api
    h = headers("analyst-a")
    started = client.post("/lab/command-line-agent/runs", headers=h)
    assert started.status_code == 202 and started.headers["cache-control"] == "no-store"
    body = wait_done(client, started.json()["run_id"], h)
    assert body["status"] == "awaiting_human_review" and body["awaiting_decision"] is True
    assert body["report"]["counts"]["ai_only"] == 2 and "takes no action" in body["notice"]
    assert any(t["step"] == "escalate" for t in body["trace"])
    decided = client.post(f"/lab/command-line-agent/runs/{body['run_id']}/decision", headers=h,
                          json={"decision": "approve", "reason": "Two lines need host containment review"})
    assert decided.status_code == 200 and decided.json()["status"] == "approved"
    again = client.post(f"/lab/command-line-agent/runs/{body['run_id']}/decision", headers=h,
                        json={"decision": "reject", "reason": "x"})
    assert again.status_code == 409
    kinds = [(e["event_type"], e["outcome"], e["tool_name"]) for e in events(audit)]
    assert ("command_line_agent_started", "pending", "command_line_agent") in kinds
    assert ("command_line_agent_completed", "completed", "command_line_agent") in kinds
    assert ("command_line_agent_decided", "success", "command_line_agent") in kinds


def test_other_analysts_and_viewers_cannot_see_or_decide(api):
    client, headers, _ = api
    run_id = client.post("/lab/command-line-agent/runs", headers=headers("analyst-a")).json()["run_id"]
    wait_done(client, run_id, headers("analyst-a"))
    assert client.get(f"/lab/command-line-agent/runs/{run_id}", headers=headers("analyst-b")).status_code == 404
    assert client.post(f"/lab/command-line-agent/runs/{run_id}/decision", headers=headers("analyst-b"),
                       json={"decision": "approve", "reason": "x"}).status_code == 404
    assert client.post("/lab/command-line-agent/runs", headers=headers("v", "soc_viewer")).status_code == 403
    assert client.get("/lab/command-line-agent/runs/not-a-uuid", headers=headers("analyst-a")).status_code == 404


def test_decision_body_is_strict(api):
    client, headers, _ = api
    h = headers("analyst-a")
    run_id = client.post("/lab/command-line-agent/runs", headers=h).json()["run_id"]
    wait_done(client, run_id, h)
    for bad in ({"decision": "close", "reason": "x"}, {"decision": "approve", "reason": ""},
                {"decision": "approve", "reason": "x", "extra": 1}, {"decision": "approve", "reason": "   "}):
        assert client.post(f"/lab/command-line-agent/runs/{run_id}/decision", headers=h, json=bad).status_code == 422


def test_a_run_is_visible_to_its_owner_before_its_first_step(api, monkeypatch):
    client, headers, _ = api
    import threading
    gate = threading.Event()
    real = agent.load_node

    def slow_load(state):
        gate.wait(5)
        return real(state)
    monkeypatch.setattr(runs, "_GRAPH", None)
    monkeypatch.setattr(agent, "load_node", slow_load)
    monkeypatch.setattr(runs, "_checkpointer", lambda: MemorySaver())
    monkeypatch.setattr(agent.adviser, "call_ollama", lambda masked, timeout=60: fake(masked))
    h = headers("analyst-a")
    run_id = client.post("/lab/command-line-agent/runs", headers=h).json()["run_id"]
    early = client.get(f"/lab/command-line-agent/runs/{run_id}", headers=h)
    assert early.status_code == 200 and early.json()["status"] == "running"
    assert client.get(f"/lab/command-line-agent/runs/{run_id}", headers=headers("analyst-b")).status_code == 404
    gate.set()
    assert wait_done(client, run_id, h)["status"] == "awaiting_human_review"


def test_one_run_at_a_time(api):
    client, headers, _ = api
    runs._ACTIVE.add("busy")
    try:
        assert client.post("/lab/command-line-agent/runs", headers=headers("analyst-a")).status_code == 409
    finally:
        runs._ACTIVE.discard("busy")


def test_a_run_stopped_mid_way_is_reported_as_interrupted_not_resumed(api, monkeypatch):
    client, headers, _ = api
    h = headers("analyst-a")
    monkeypatch.setattr(agent, "MAX_AI_CALLS", 12)
    run_id = client.post("/lab/command-line-agent/runs", headers=h).json()["run_id"]
    wait_done(client, run_id, h)
    graph = runs.graph()
    config = runs._config(run_id)
    graph.update_state(config, {"status": "running"})  # simulate an API stop before the report
    assert client.get(f"/lab/command-line-agent/runs/{run_id}", headers=h).json()["status"] == "interrupted"
