"""P10: bounded command-line agent for SOC-003 (fake model; no Ollama)."""
import json

import pytest
from langgraph.checkpoint.memory import MemorySaver
from langgraph.types import Command

import command_line_agent as agent

PRIVATE = ["Autumn2026!", "jdoe", "svc_backup", "fs-hr01", "203.0.113", "update-check.example.net", "nas02"]


def fake(masked):
    bad = any(w in masked for w in ("IEX", "MiniDump", "save HKLM", "urlcache", "[SECRET_1]", "Security.evtx",
                                    "--connect"))
    return {"verdict": "suspicious" if bad else "not_suspicious", "techniques": [],
            "reasons": [masked.split()[0]] if bad else []}


def run(ask=fake, thread="t1", owner="analyst-a"):
    graph = agent.build_graph(MemorySaver(), ask=ask)
    config = {"configurable": {"thread_id": thread}}
    graph.invoke({"owner": owner}, config)
    return graph, config, graph.get_state(config).values


def test_full_run_pauses_for_the_analyst_with_a_rule_written_report():
    graph, config, state = run()
    assert state["status"] == "awaiting_human_review" and graph.get_state(config).next == ("human_review",)
    report = state["report"]
    assert report["counts"] == {"lines": 12, "flagged": 8, "rules": 6, "ai": 7, "ai_only": 2}
    assert report["priority"] == "high" and report["stop_reason"] == "all lines reviewed"
    for row in report["flagged"]:
        line = row["command_line"]
        assert all(quote in line for quote in row["ai_quotes"])
    assert {r["event_id"] for r in report["flagged"] if r["flagged_by"] == "AI only"} == {"PR-011", "PR-012"}


def test_agent_chooses_its_order_and_escalates_on_an_ai_only_flag():
    _, _, state = run()
    steps = [(t["step"], t.get("line")) for t in state["trace"]]
    reviews = [line for step, line in steps if step == "review"]
    assert reviews[:4] == ["PR-001", "PR-002", "PR-008", "PR-009"]  # the rules' misses go to the AI first
    escalation = next(t for t in state["trace"] if t["step"] == "escalate")
    assert escalation["line"] == "PR-011" and "PR-010" in escalation["result"]
    assert reviews.index("PR-010") == reviews.index("PR-011") + 1


def test_budget_stops_the_agent_and_the_report_says_what_was_not_reviewed(monkeypatch):
    monkeypatch.setattr(agent, "MAX_AI_CALLS", 3)
    _, _, state = run()
    report = state["report"]
    assert state["ai_calls"] == 3 and report["stop_reason"] == "AI call limit reached"
    assert len(report["unreviewed_by_ai"]) == 9


def test_model_down_gives_a_rules_only_report_not_a_failure():
    def down(masked):
        raise OSError("connection refused")
    _, _, state = run(ask=down)
    report = state["report"]
    assert state["status"] == "awaiting_human_review"
    assert len(report["no_ai_opinion"]) == 12 and report["counts"]["ai"] == 0 and report["counts"]["flagged"] == 6


def test_tampered_case_file_is_quarantined(tmp_path, monkeypatch):
    changed = tmp_path / "case.json"
    changed.write_text(agent.evidence.SOC003_CASE.read_text(encoding="utf-8").replace("08:02:11", "08:02:12"),
                       encoding="utf-8")
    monkeypatch.setattr(agent.evidence, "SOC003_CASE", changed)
    _, _, state = run()
    assert state["status"] == "quarantined" and state["quarantine_reason"] == "EVIDENCE_INTEGRITY_FAILED"
    assert state.get("report") is None


def test_only_the_owner_can_decide_and_the_decision_must_be_valid():
    graph, config, _ = run()
    with pytest.raises(PermissionError):
        graph.invoke(Command(resume={"decision": "approve", "reviewer": "analyst-b", "reason": "ok"}), config)
    graph2, config2, _ = run(thread="t2")
    with pytest.raises(ValueError):
        graph2.invoke(Command(resume={"decision": "close", "reviewer": "analyst-a", "reason": "x"}), config2)
    graph3, config3, _ = run(thread="t3")
    graph3.invoke(Command(resume={"decision": "reject", "reviewer": "analyst-a", "reason": "Lab test"}), config3)
    final = graph3.get_state(config3).values
    assert final["status"] == "rejected" and final["decision"]["reason"] == "Lab test"


def test_saved_state_holds_masked_text_only():
    graph, config, _ = run()
    history = json.dumps([snapshot.values for snapshot in graph.get_state_history(config)], default=str)
    for value in PRIVATE:
        assert value not in history, value


def test_first_model_call_gets_a_longer_limit_for_model_loading(monkeypatch):
    seen = []

    def record(masked, timeout):
        seen.append(timeout)
        return fake(masked)
    monkeypatch.setattr(agent.adviser, "call_ollama", record)
    graph = agent.build_graph(MemorySaver())
    graph.invoke({"owner": "analyst-a"}, {"configurable": {"thread_id": "warm"}})
    assert seen[0] == agent.FIRST_CALL_TIMEOUT == 180 and set(seen[1:]) == {agent.CALL_TIMEOUT}
