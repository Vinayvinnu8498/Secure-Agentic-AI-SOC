"""P10b: start, read and decide SOC-003 command-line agent runs (docs/P10_COMMAND_LINE_AGENT.md).

A run executes in one background thread (one run at a time). Its LangGraph checkpoints go to the same persistent
state store as other investigations, so a run that reached analyst review survives an API restart. A run that
was still in progress when the API stopped is reported as interrupted, never resumed silently.
Only the analyst who started a run can see or decide it; others get "not found".
"""
import threading
from uuid import UUID, uuid4

from langgraph.types import Command

import command_line_agent as agent

_LOCK = threading.Lock()
_ACTIVE = set()
_STARTED_BY = {}  # run_id -> owner, known from the moment a run starts (before its first checkpoint)
_GRAPH = None
_CHECKPOINTER = None
_WORKER_FAILED = set()


class RunBusy(RuntimeError):
    pass


class RunNotFound(LookupError):
    pass


class RunNotDecidable(RuntimeError):
    pass


def _checkpointer():
    global _CHECKPOINTER
    if _CHECKPOINTER is None:
        from persistent_state import create_checkpointer

        _CHECKPOINTER = create_checkpointer()
    return _CHECKPOINTER


def graph():
    global _GRAPH
    if _GRAPH is None:
        _GRAPH = agent.build_graph(_checkpointer())
    return _GRAPH


def _config(run_id):
    return {"configurable": {"thread_id": "cmdline-agent:" + run_id}}


def _valid(run_id):
    try:
        return type(run_id) is str and str(UUID(run_id, version=4)) == run_id
    except ValueError:
        return False


def start(owner, on_finish=None):
    with _LOCK:
        if _ACTIVE:
            raise RunBusy("A command-line agent run is already in progress")
        run_id = str(uuid4())
        _ACTIVE.add(run_id)
        _STARTED_BY[run_id] = owner

    def work():
        try:
            graph().invoke({"owner": owner}, _config(run_id))
        except Exception:
            _WORKER_FAILED.add(run_id)
        finally:
            with _LOCK:
                _ACTIVE.discard(run_id)
            if on_finish:
                on_finish(run_id, view(run_id, owner, _internal=True))

    threading.Thread(target=work, name=f"cmdline-agent-{run_id[:8]}", daemon=True).start()
    return run_id


def view(run_id, owner, _internal=False):
    if not _valid(run_id):
        raise RunNotFound(run_id)
    snapshot = graph().get_state(_config(run_id))
    values = snapshot.values or {}
    if not values and run_id in _ACTIVE and _STARTED_BY.get(run_id) == owner:
        # Started, but the first step has not been saved yet.
        return {"run_id": run_id, "status": "running", "policy_version": agent.POLICY_VERSION,
                "quarantine_reason": None, "trace": [], "ai_calls": 0, "report": None, "decision": None,
                "awaiting_decision": False,
                "notice": "The agent takes no action. Its report needs an analyst's decision."}
    if values.get("owner") != owner:
        raise RunNotFound(run_id)
    status = values.get("status", "running")
    if run_id in _WORKER_FAILED:
        status = "failed"
    elif status == "running" and run_id not in _ACTIVE:
        status = "interrupted"
    return {"run_id": run_id, "status": status, "policy_version": agent.POLICY_VERSION,
            "quarantine_reason": values.get("quarantine_reason"), "trace": values.get("trace", []),
            "ai_calls": values.get("ai_calls", 0), "report": values.get("report"),
            "decision": values.get("decision"), "awaiting_decision": snapshot.next == ("human_review",),
            "notice": "The agent takes no action. Its report needs an analyst's decision."}


def decide(run_id, owner, decision, reason):
    current = view(run_id, owner)
    if not current["awaiting_decision"] or current["status"] != "awaiting_human_review":
        raise RunNotDecidable("This run is not waiting for a decision")
    graph().invoke(Command(resume={"decision": decision, "reviewer": owner, "reason": reason}), _config(run_id))
    return view(run_id, owner)
