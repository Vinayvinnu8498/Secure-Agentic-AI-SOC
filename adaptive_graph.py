from investigation_priority import select_traced_decision

from investigation_correlation import (
    correlate_identity_and_alerts,
)


import asyncio
from typing import NotRequired, TypedDict

from langgraph.graph import StateGraph, START, END
from langgraph.runtime import Runtime

from review_service import ReviewerContext

from adaptive_graph_state import (
    AdaptiveGraphState,
    validate_adaptive_checkpoint,
)

from adaptive_investigation import (
    InvestigationPlan,
    InvestigationProgress,
    RetrievalDecision,
    EvidenceCapability,
    StopReason,
    mandatory_stop_reason,
)

from adaptive_engine import (
    build_decision_inventory,
    model_assessments,
)

from investigation_capabilities import CapabilityBinding

from investigation_evaluation import (
    RetrievalObservation,
    EvidenceOutcome,
    evaluate_retrieval,
    advance_progress,
)

from adaptive_retrieval import execute_adaptive_retrieval

from microsoft_runtime import resolve_authorized_planning_scope

from llm_client import (
    select_adaptive_decision_with_ollama,
    privacy_audit_context,
)

from datetime import datetime


class AdaptiveRuntimeContext(TypedDict):
    actor: ReviewerContext
    thread_id: str
    start: datetime
    end: datetime
    deterministic_only: NotRequired[bool]


def validated_state(state, runtime):

    context = runtime.context

    scope = state.get("execution_scope")

    if scope is not None:
        if scope != {
            "owner_id": context["actor"].user_id,
            "start": context["start"].isoformat(),
            "end": context["end"].isoformat(),
        }:
            raise PermissionError("Investigation execution scope mismatch")

    validate_adaptive_checkpoint(
        state,
        investigation_id=context["thread_id"],
    )

    # Refuse a restored older (or edited) mid-investigation checkpoint, and
    # record this checkpoint's progress once it extends the authenticated head.
    from adaptive_progress_authority import check_progress

    check_progress(state, investigation_id=context["thread_id"], advance=True)

    plan = InvestigationPlan.model_validate(
        state["plan"]
    )

    progress = InvestigationProgress.model_validate(
        state["progress"]
    )

    return context, plan, progress


async def planning_node(
    state: AdaptiveGraphState,
    runtime: Runtime[AdaptiveRuntimeContext],
):

    context, plan, progress = validated_state(
        state, runtime
    )

    reason = mandatory_stop_reason(plan, progress)

    if reason is not None:
        return {
            "stop_reason": reason.value,
            "selected_decision": None,
            "selected_decision_trace": None,
            "selected_binding": None,
        }

    try:
        bindings = resolve_authorized_planning_scope(
            context["actor"],
            context["thread_id"],
            start=context["start"],
            end=context["end"],
        )

        current_capabilities = frozenset(
            binding.capability for binding in bindings
        )

        if not plan.authorized_capabilities <= current_capabilities:
            raise PermissionError("Authorization changed")

        native_enabled = False
        if state.get("reasoning_policy") == "verification_driven":
            from microsoft_connector_config import MicrosoftConnectorConfig

            # Read-only operator setting. It decides whether admitted endpoint
            # records can carry native process-instance fields; it never grants
            # a capability or changes a provider request.
            config = MicrosoftConnectorConfig.from_environment()
            native_enabled = bool(config is not None and config.native_process_links)

    except Exception:
        return {
            "stop_reason": StopReason.POLICY_REJECTED.value,
            "selected_decision": None,
            "selected_decision_trace": None,
            "selected_binding": None,
        }

    inventory = build_decision_inventory(
        plan, progress, bindings
    )

    if not inventory:
        return {
            "stop_reason":
                StopReason.CAPABILITIES_EXHAUSTED.value,
            "selected_decision": None,
            "selected_decision_trace": None,
            "selected_binding": None,
        }

    observations = [
        RetrievalObservation.model_validate(item)
        for item in state["observations"]
    ]

    choices = [
        {
            "choice": index,
            "objective": decision.objective.value,
            "capability": decision.capability.value,
            "operation": binding.operation,
        }
        for index, (decision, binding)
        in enumerate(inventory)
    ]

    plan_update = {}

    try:
        with privacy_audit_context(
            thread_id=context["thread_id"],
            actor_id=context["actor"].user_id,
        ):
            policy = state.get("reasoning_policy")
            guided = None
            if policy == "verification_driven":
                from investigation_discrimination import plan_step

                # Deterministic: no model call. The snapshot is recomputed from
                # this evidence prefix whenever the checkpoint is validated.
                step = plan_step(state, choices, native_enabled=native_enabled)
                plan_update = {"verification_plan": [*state.get("verification_plan", []), step["snapshot"]]}
                if step["stop_reason"] is not None:
                    return {
                        **plan_update,
                        "stop_reason": step["stop_reason"],
                        "selected_decision": None,
                        "selected_decision_trace": None,
                        "selected_binding": None,
                    }
                guided = step["choice_index"], step["trace"]
            elif policy == "evidence_guided" and state["qualified_evidence_batches"]:
                from investigation_reasoning_evidence import select_question_retrieval

                guided = select_question_retrieval(state, choices, investigation_id=context["thread_id"],
                                                   correlation=state["correlation"])
            if guided is not None:
                selected, trace = guided
            else:
                assessments = model_assessments(plan, observations, batches=state["qualified_evidence_batches"],
                                                investigation_id=context["thread_id"])
            if guided is None and policy in {"selective", "evidence_guided"}:
                from investigation_selective import choose_selective, has_attributed_process_connection

                family = state.get("focus_family", state["incident_family"])
                remaining = plan.budget.max_retrievals - progress.retrieval_count
                selected, trace = await asyncio.to_thread(
                    choose_selective, select_adaptive_decision_with_ollama, assessments, choices,
                    family=family,
                    decisions=state["decisions"], deterministic_only=(policy == "evidence_guided"
                        or context.get("deterministic_only", False)),
                    remaining_retrievals=remaining,
                    attributed_process_connection=(
                        family == "network" and remaining == 1 and has_attributed_process_connection(state)
                    ),
                )
            elif guided is None:
                selected, trace = await asyncio.to_thread(
                    select_traced_decision, select_adaptive_decision_with_ollama,
                    [objective.value for objective in plan.objectives], assessments, choices,
                    deterministic_only=context.get("deterministic_only", False),
                )

        if (
            type(selected) is not int
            or not 0 <= selected < len(inventory)
        ):
            raise ValueError("Invalid planner decision")

    except Exception:
        updated = InvestigationProgress.model_validate({
            **progress.model_dump(),
            "planner_decisions":
                progress.planner_decisions + 1,
        })

        return {
            "progress": updated.model_dump(mode="json"),
            "stop_reason": StopReason.PLANNER_FAILURE.value,
            "selected_decision": None,
            "selected_decision_trace": None,
            "selected_binding": None,
        }

    decision, binding = inventory[selected]

    return {
        **plan_update,
        "selected_decision": decision.model_dump(mode="json"),
        "selected_decision_trace": trace,
        "selected_binding": {
            "capability": binding.capability.value,
            "provider": binding.provider,
            "operation": binding.operation,
        },
    }


async def retrieval_node(
    state: AdaptiveGraphState,
    runtime: Runtime[AdaptiveRuntimeContext],
):

    context, plan, progress = validated_state(
        state, runtime
    )

    decision = RetrievalDecision.model_validate(
        state["selected_decision"]
    )

    raw_binding = state["selected_binding"]

    binding = CapabilityBinding(
        capability=EvidenceCapability(
            raw_binding["capability"]
        ),
        provider=raw_binding["provider"],
        operation=raw_binding["operation"],
    )

    decisions = [
        *state["decisions"],
        {
            "objective": decision.objective.value,
            "capability": decision.capability.value,
            "operation": binding.operation,
            "decision_trace": state["selected_decision_trace"],
        },
    ]

    observations = list(state["observations"])
    batches = list(state["qualified_evidence_batches"])

    reason = None

    try:
        result = await execute_adaptive_retrieval(
            actor=context["actor"],
            thread_id=context["thread_id"],
            start=context["start"],
            end=context["end"],
            plan=plan,
            progress=progress,
            decision=decision,
            binding=binding,
        )

        observation = evaluate_retrieval(
            decision,
            result,
            case_id=context["thread_id"],
        )

        previous_ids = {
            identifier
            for item in observations
            for identifier in item["evidence_ids"]
        }

        if previous_ids.intersection(
            observation.evidence_ids
        ):
            raise ValueError("Duplicate investigation evidence")

        updated = advance_progress(
            plan, progress, decision, observation
        )

        observations.append(
            observation.model_dump(mode="json")
        )

        if result["qualified_evidence"] is not None:
            batches.append(result["qualified_evidence"])

    except Exception as error:
        observation = RetrievalObservation(
            objective=decision.objective,
            capability=decision.capability,
            outcome=EvidenceOutcome.UNAVAILABLE,
            record_count=0,
            evidence_ids=(),
            truncated=False,
        )

        updated = advance_progress(
            plan, progress, decision, observation
        )

        observations.append(
            observation.model_dump(mode="json")
        )

        reason = (
            StopReason.POLICY_REJECTED
            if isinstance(error, PermissionError)
            else StopReason.EVIDENCE_UNAVAILABLE
        )

    changes = {
        "progress": updated.model_dump(mode="json"),
        "decisions": decisions,
        "observations": observations,
        "qualified_evidence_batches": batches,
        "correlation": correlate_identity_and_alerts(
            batches,
            investigation_id=context["thread_id"],
        ),
        "selected_decision": None,
        "selected_decision_trace": None,
        "selected_binding": None,
        "stop_reason": reason.value if reason else None,
    }

    validate_adaptive_checkpoint(
        {**state, **changes},
        investigation_id=context["thread_id"],
    )

    return changes


async def finalize_node(
    state: AdaptiveGraphState,
    runtime: Runtime[AdaptiveRuntimeContext],
):

    context, _, _ = validated_state(state, runtime)

    if state["stop_reason"] is None:
        raise ValueError("Investigation termination required")

    from investigation_synthesis import synthesize
    from adaptive_checkpoint_integrity import checkpoint_integrity_update

    try:
        report = await asyncio.to_thread(
            synthesize, state, actor=context["actor"], investigation_id=context["thread_id"],
            deterministic_only=context.get("deterministic_only", False)
            or state.get("reasoning_policy") in {"selective", "evidence_guided", "verification_driven"},
        )
        seal = await asyncio.to_thread(checkpoint_integrity_update, state, report=report)
        synthesis = {"synthesis_report": report, **seal}
    except Exception:
        # Retrieval already completed. Fail closed for reporting without
        # erasing evidence or changing the existing termination reason.
        synthesis = {"synthesis_failure": "contract_or_audit_unavailable"}
    return {
        **synthesis,
        "requires_human_review": True,
        "conclusion_established": False,
        "action_executed": False,
    }


def route_after_planning(state):
    if state.get("stop_reason") is not None:
        return "finalize"

    return "retrieve"


def route_after_retrieval(state):
    if state.get("stop_reason") is not None:
        return "finalize"

    return "plan"


def build_adaptive_graph(*, checkpointer):

    if checkpointer is None:
        raise ValueError("Persistent checkpointer required")

    from adaptive_checkpoint_integrity import require_distinct_freshness_database

    require_distinct_freshness_database(checkpointer)

    builder = StateGraph(
        AdaptiveGraphState,
        context_schema=AdaptiveRuntimeContext,
    )

    builder.add_node("plan", planning_node)
    builder.add_node("retrieve", retrieval_node)
    builder.add_node("finalize", finalize_node)

    builder.add_edge(START, "plan")

    builder.add_conditional_edges(
        "plan",
        route_after_planning,
        {
            "retrieve": "retrieve",
            "finalize": "finalize",
        },
    )

    builder.add_conditional_edges(
        "retrieve",
        route_after_retrieval,
        {
            "plan": "plan",
            "finalize": "finalize",
        },
    )

    builder.add_edge("finalize", END)

    return builder.compile(checkpointer=checkpointer)
