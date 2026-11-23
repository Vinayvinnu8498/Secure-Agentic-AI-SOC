"""Regression tests for restart recovery of checkpoint + review ownership."""

import asyncio
from uuid import uuid4
from typing import NotRequired, TypedDict

import pytest
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt

from persistent_state import (
    PersistentInvestigationOwners,
    create_checkpointer,
)


class ReviewState(TypedDict):
    case: str
    action_executed: bool
    decision: NotRequired[str]


def _review_graph(checkpointer):
    def request_review(state: ReviewState):
        decision = interrupt("Approve or reject simulated report?")
        return {"decision": decision, "action_executed": False}

    graph = StateGraph(ReviewState)
    graph.add_node("review", request_review)
    graph.add_edge(START, "review")
    graph.add_edge("review", END)
    return graph.compile(checkpointer=checkpointer)


def test_owner_survives_fresh_registry_and_blocks_other_analyst(tmp_path):
    path = tmp_path / "investigations.sqlite3"
    thread_id = str(uuid4())
    original = PersistentInvestigationOwners(path)
    original[thread_id] = "analyst-1"

    reopened = PersistentInvestigationOwners(path)
    assert reopened.get(thread_id) == "analyst-1"
    assert reopened.get(thread_id) != "analyst-2"
    assert reopened.get(str(uuid4())) is None
    with pytest.raises(PermissionError):
        reopened[thread_id] = "analyst-2"
    assert reopened.get(thread_id) == "analyst-1"

    with pytest.raises(ValueError):
        reopened["bad-id"] = "analyst-1"


def test_paused_review_can_resume_after_new_graph_and_connection(tmp_path):
    path = tmp_path / "investigations.sqlite3"
    thread_id = str(uuid4())
    config = {"configurable": {"thread_id": thread_id}}
    original = create_checkpointer(path)
    graph = _review_graph(original)

    started = graph.invoke({"case": "synthetic", "action_executed": False}, config)
    assert "__interrupt__" in started
    assert graph.get_state(config).next == ("review",)

    # Simulate process restart: a new connection and newly compiled graph.
    restarted = create_checkpointer(path)
    recovered_graph = _review_graph(restarted)
    recovered = recovered_graph.get_state(config)
    assert recovered.next == ("review",)
    assert recovered.values["case"] == "synthetic"

    result = recovered_graph.invoke(Command(resume="reject"), config)
    assert result["decision"] == "reject"
    assert result["action_executed"] is False
    assert recovered_graph.get_state(config).next == ()


def test_async_mcp_style_route_can_resume_after_restart(tmp_path):
    path = tmp_path / "investigations.sqlite3"
    thread_id = str(uuid4())
    config = {"configurable": {"thread_id": thread_id}}

    async def run():
        graph = _review_graph(create_checkpointer(path))
        started = await graph.ainvoke(
            {"case": "synthetic-mcp", "action_executed": False}, config
        )
        assert "__interrupt__" in started

        recovered_graph = _review_graph(create_checkpointer(path))
        snapshot = await recovered_graph.aget_state(config)
        assert snapshot.next == ("review",)
        assert snapshot.values["case"] == "synthetic-mcp"

        result = await recovered_graph.ainvoke(Command(resume="reject"), config)
        assert result["decision"] == "reject"
        assert result["action_executed"] is False

    asyncio.run(run())
