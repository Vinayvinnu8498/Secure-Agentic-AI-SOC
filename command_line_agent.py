"""P10: bounded command-line triage agent for the synthetic lab case SOC-003 (design: docs/P10_COMMAND_LINE_AGENT.md).

The agent decides its own next steps from what it observes, inside fixed limits. The model never chooses a tool
or an action: it only gives a verdict on one masked line; code-enforced policy decides what happens next.

  load ──► plan ──► review ◄──┐        (one AI call per review step)
   │                  │  └────┘ loop while the queue has lines and budget remains
   └─► quarantine     └─► report ──► human_review (pause) ──► finalize

Checkpoints hold masked text only; the raw line is read from the pinned case file at the moment of each model call
and never stored.
"""
import hashlib
import json
import time
from datetime import datetime
from typing import Any, TypedDict

from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt

import command_line_adviser as adviser
import command_line_evidence as evidence

CASE_SHA256 = "6302f468b63ad7ccac5a940615c171c005f747ae0280f9b666d4bce0404fc0e9"
MAX_AI_CALLS = 12
AI_BUDGET_SECONDS = 420.0
RELATED_WINDOW_SECONDS = 30 * 60
POLICY_VERSION = "cmdline-agent-1.0"
FIRST_CALL_TIMEOUT = 180
CALL_TIMEOUT = 60


class AgentState(TypedDict, total=False):
    owner: str
    status: str
    quarantine_reason: str | None
    events: list[dict[str, Any]]
    queue: list[str]
    trace: list[dict[str, Any]]
    ai_calls: int
    ai_seconds: float
    stop_reason: str | None
    report: dict[str, Any] | None
    decision: dict[str, Any] | None


def _seconds(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def _raw_lines():
    raw = evidence.SOC003_CASE.read_bytes().replace(b"\r\n", b"\n")
    if hashlib.sha256(raw).hexdigest() != CASE_SHA256:
        raise evidence.CommandLineEvidenceError("SOC-003 case file changed since it was pinned")
    return {e["event_id"]: e["command_line"] for e in json.loads(raw)["events"]}


def load_node(state: AgentState) -> dict:
    try:
        _raw_lines()
        case = evidence.load_soc003_events()
    except (evidence.CommandLineEvidenceError, OSError, ValueError, KeyError) as exc:
        return {"status": "quarantined", "quarantine_reason": "EVIDENCE_INTEGRITY_FAILED",
                "trace": [{"step": "load", "result": "quarantined", "detail": type(exc).__name__}]}
    events = [{"event_id": e["event_id"], "time": e["time"], "command_line": e["command_line"],
               "rule_matches": e["rule_matches"], "rules_flag": bool(e["rule_matches"]), "ai": None}
              for e in case["events"]]
    flagged = sum(e["rules_flag"] for e in events)
    return {"status": "running", "quarantine_reason": None, "events": events, "ai_calls": 0, "ai_seconds": 0.0,
            "trace": [{"step": "load", "result": f"{len(events)} lines admitted (masked); rules flagged {flagged}"}]}


def plan_node(state: AgentState) -> dict:
    events = state["events"]
    unflagged = [e["event_id"] for e in events if not e["rules_flag"]]
    flagged = [e["event_id"] for e in events if e["rules_flag"]]
    queue = unflagged + flagged  # policy: lines the rules missed get the AI first; flagged ones are corroboration
    return {"queue": queue, "trace": state["trace"] + [{
        "step": "plan", "result": f"AI queue: {len(unflagged)} lines the rules missed first, "
                                  f"then {len(flagged)} rule-flagged lines; budget {MAX_AI_CALLS} calls / "
                                  f"{int(AI_BUDGET_SECONDS)} s"}]}


def make_review_node(ask):
    def review_node(state: AgentState) -> dict:
        queue, events = list(state["queue"]), [dict(e) for e in state["events"]]
        event_id = queue.pop(0)
        index = next(i for i, e in enumerate(events) if e["event_id"] == event_id)
        raw = _raw_lines()[event_id]
        started = time.monotonic()
        result = adviser.advise(raw, ask=ask)
        spent = time.monotonic() - started
        if result["model_input"] not in (None, events[index]["command_line"]):
            return {"status": "quarantined", "quarantine_reason": "MASKING_MISMATCH",
                    "trace": state["trace"] + [{"step": "review", "line": event_id, "result": "quarantined"}]}
        flag = adviser.ai_flags(result)
        events[index]["ai"] = {"status": result["status"], "flag": flag, "reasons": result["reasons"]}
        trace = state["trace"] + [{"step": "review", "line": event_id,
                                   "result": ("AI flagged" if flag else "AI: not flagged")
                                   if result["status"] == "answered" else "no AI opinion",
                                   "reasons": result["reasons"]}]
        if flag and not events[index]["rules_flag"]:
            # Policy: an AI-only flag pulls nearby lines (same case, within 30 minutes) to the front of the queue.
            when = _seconds(events[index]["time"])
            related = [e["event_id"] for e in events if e["event_id"] in queue
                       and abs(_seconds(e["time"]) - when) <= RELATED_WINDOW_SECONDS]
            if related:
                queue = related + [q for q in queue if q not in related]
                trace.append({"step": "escalate", "line": event_id,
                              "result": "AI-only flag: reviewing nearby lines next: " + ", ".join(related)})
        return {"events": events, "queue": queue, "trace": trace, "ai_calls": state["ai_calls"] + 1,
                "ai_seconds": round(state["ai_seconds"] + spent, 3)}
    return review_node


def route_after_review(state: AgentState) -> str:
    if state.get("status") == "quarantined":
        return "quarantine"
    return "review" if _can_continue(state) else "report"


def _can_continue(state):
    return bool(state["queue"]) and state["ai_calls"] < MAX_AI_CALLS and state["ai_seconds"] < AI_BUDGET_SECONDS


def route_after_plan(state: AgentState) -> str:
    return "review" if _can_continue(state) else "report"


def route_after_load(state: AgentState) -> str:
    return "quarantine" if state.get("status") == "quarantined" else "plan"


def report_node(state: AgentState) -> dict:
    """Rule-written report. No model text except the exact quoted fragments, which exist in the masked line."""
    events = state["events"]
    rows = []
    for e in events:
        ai = e["ai"] or {}
        if not (e["rules_flag"] or ai.get("flag")):
            continue
        source = "rules and AI" if e["rules_flag"] and ai.get("flag") else "rules" if e["rules_flag"] else "AI only"
        rows.append({"event_id": e["event_id"], "time": e["time"], "command_line": e["command_line"],
                     "flagged_by": source, "rules": [f'{m["title"]} ({m["author"]})' for m in e["rule_matches"]],
                     "ai_quotes": ai.get("reasons", [])})
    ai_only = sum(r["flagged_by"] == "AI only" for r in rows)
    priority = "high" if ai_only >= 1 or len(rows) >= 3 else "medium" if rows else "low"
    unreviewed = [e["event_id"] for e in events if e["ai"] is None]
    no_opinion = [e["event_id"] for e in events if e["ai"] and e["ai"]["status"] != "answered"]
    stop = ("all lines reviewed" if not state["queue"] else
            "AI call limit reached" if state["ai_calls"] >= MAX_AI_CALLS else "AI time budget used")
    report = {
        "policy_version": POLICY_VERSION, "priority": priority, "flagged": rows,
        "counts": {"lines": len(events), "flagged": len(rows), "rules": sum(e["rules_flag"] for e in events),
                   "ai": sum(bool(e["ai"] and e["ai"]["flag"]) for e in events), "ai_only": ai_only},
        "unreviewed_by_ai": unreviewed, "no_ai_opinion": no_opinion, "stop_reason": stop,
        "summary": (f"{len(rows)} of {len(events)} command lines need analyst review "
                    f"({ai_only} flagged only by the AI). Priority {priority}."),
        "limits": "Synthetic lab case; the AI is advice and its flags need an analyst's judgement; "
                  "no action is taken by this agent.",
    }
    return {"report": report, "stop_reason": stop, "status": "awaiting_human_review",
            "trace": state["trace"] + [{"step": "report", "result": f"{stop}; priority {priority}"}]}


def human_review_node(state: AgentState) -> dict:
    decision = interrupt({"message": "Analyst decision required", "allowed_decisions": ["approve", "reject"]})
    if (type(decision) is not dict or set(decision) != {"decision", "reviewer", "reason"}
            or decision["decision"] not in {"approve", "reject"}
            or type(decision["reviewer"]) is not str or type(decision["reason"]) is not str
            or not 1 <= len(decision["reason"].strip()) <= 300):
        raise ValueError("Invalid analyst decision")
    if decision["reviewer"] != state["owner"]:
        raise PermissionError("Only the analyst who started this run can decide it")
    status = "approved" if decision["decision"] == "approve" else "rejected"
    return {"decision": {"decision": decision["decision"], "reviewer": decision["reviewer"],
                         "reason": decision["reason"].strip()}, "status": status,
            "trace": state["trace"] + [{"step": "human_review", "result": status}]}


def quarantine_node(state: AgentState) -> dict:
    return {"status": "quarantined", "report": None}


def build_graph(checkpointer, ask=None):
    if ask is None:
        # The first call of a run may include loading the model on a CPU (live check P10d: the first line got
        # "no AI opinion" at a 60 s limit). Allow 180 s for the first call, 60 s after that.
        calls = {"n": 0}

        def ask(masked):
            calls["n"] += 1
            return adviser.call_ollama(masked, timeout=FIRST_CALL_TIMEOUT if calls["n"] == 1 else CALL_TIMEOUT)
    builder = StateGraph(AgentState)
    builder.add_node("load", load_node)
    builder.add_node("plan", plan_node)
    builder.add_node("review", make_review_node(ask))
    builder.add_node("report", report_node)
    builder.add_node("human_review", human_review_node)
    builder.add_node("quarantine", quarantine_node)
    builder.add_edge(START, "load")
    builder.add_conditional_edges("load", route_after_load, {"plan": "plan", "quarantine": "quarantine"})
    builder.add_conditional_edges("plan", route_after_plan, {"review": "review", "report": "report"})
    builder.add_conditional_edges("review", route_after_review,
                                  {"review": "review", "report": "report", "quarantine": "quarantine"})
    builder.add_edge("report", "human_review")
    builder.add_edge("human_review", END)
    builder.add_edge("quarantine", END)
    return builder.compile(checkpointer=checkpointer)
