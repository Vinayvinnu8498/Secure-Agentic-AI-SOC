from investigation_priority import select_traced_decision

from investigation_correlation import (
    correlate_identity_and_alerts,
)


import asyncio

from adaptive_investigation import (
    InvestigationProgress,
    RetrievalDecision,
    StopReason,
    OBJECTIVE_CAPABILITIES,
    eligible_capabilities,
    mandatory_stop_reason,
    authorize_retrieval,
)

from investigation_capabilities import (
    build_investigation_plan,
)

from investigation_evaluation import (
    EvidenceOutcome,
    RetrievalObservation,
    assess_objectives,
    evaluate_retrieval,
    advance_progress,
)

from microsoft_runtime import (
    resolve_authorized_planning_scope,
)

from adaptive_retrieval import (
    execute_adaptive_retrieval,
)

from llm_client import (
    select_adaptive_decision_with_ollama,
    privacy_audit_context,
)


def build_decision_inventory(plan, progress, bindings):

    eligible = eligible_capabilities(plan, progress)

    remaining = (
        plan.budget.max_records - progress.record_count
    )

    if remaining <= 0:
        return ()

    choices = []

    for objective in plan.objectives:

        for binding in bindings:

            if (
                binding.capability not in eligible
                or binding.capability not in
                    OBJECTIVE_CAPABILITIES[objective]
            ):
                continue

            decision = RetrievalDecision(
                objective=objective,
                capability=binding.capability,
                record_limit=min(50, remaining),
            )

            authorize_retrieval(
                plan, progress, decision
            )

            choices.append((decision, binding))

    return tuple(choices)


def model_assessments(
    plan,
    observations,
    *,
    batches=None,
    investigation_id=None,
):

    # Send controlled metadata only.
    # Raw evidence, tenant identifiers and credentials
    # must never enter the planning prompt.

    assessments = [
        item.model_dump(mode="json")
        for item in assess_objectives(
            plan, tuple(observations)
        )
    ]

    if batches is not None:
        from investigation_signals import (
            extract_security_signals,
            summarize_security_signals,
        )

        if not investigation_id:
            raise ValueError("Investigation identity required")

        signals = extract_security_signals(
            batches,
            investigation_id=investigation_id,
        )

        summary = summarize_security_signals(signals)

        from investigation_correlation import (
            summarize_correlation_for_planner,
        )

        correlation = correlate_identity_and_alerts(
            batches,
            investigation_id=investigation_id,
        )

        correlation_summary = (
            summarize_correlation_for_planner(correlation)
        )

        for assessment in assessments:
            assessment["security_signals"] = summary
            assessment["correlation_signals"] = correlation_summary

    return assessments


async def run_adaptive_investigation(
    *,
    actor,
    thread_id,
    incident_family,
    start,
    end,
    budget=None,
    transport=None,
):

    bindings = resolve_authorized_planning_scope(
        actor,
        thread_id,
        start=start,
        end=end,
    )

    plan = build_investigation_plan(
        incident_family=incident_family,
        bindings=bindings,
        budget=budget,
    )

    progress = InvestigationProgress()

    observations = []
    batches = []
    decisions = []
    seen_evidence_ids = set()

    stop_reason = None

    while stop_reason is None:

        stop_reason = mandatory_stop_reason(
            plan, progress
        )

        if stop_reason is not None:
            break

        inventory = build_decision_inventory(
            plan, progress, bindings
        )

        if not inventory:
            stop_reason = StopReason.CAPABILITIES_EXHAUSTED
            break

        options = [
            {
                "choice": index,
                "objective": decision.objective.value,
                "capability": decision.capability.value,
                "operation": binding.operation,
            }
            for index, (decision, binding)
            in enumerate(inventory)
        ]

        try:
            with privacy_audit_context(
                thread_id=thread_id,
                actor_id=actor.user_id,
            ):
                selected, trace = await asyncio.to_thread(
                    select_traced_decision,
                    select_adaptive_decision_with_ollama,
                    [
                        objective.value
                        for objective in plan.objectives
                    ],
                    model_assessments(
                        plan,
                        observations,
                        batches=batches,
                        investigation_id=thread_id,
                    ),
                    options,
                )

            if (
                type(selected) is not int
                or not 0 <= selected < len(inventory)
            ):
                raise ValueError("Invalid planner selection")

        except Exception:
            progress = progress.model_copy(update={
                "planner_decisions":
                    progress.planner_decisions + 1,
            })

            stop_reason = StopReason.PLANNER_FAILURE
            break

        decision, binding = inventory[selected]

        decisions.append({
            "objective": decision.objective.value,
            "capability": decision.capability.value,
            "operation": binding.operation,
            "decision_trace": trace,
        })

        try:
            result = await execute_adaptive_retrieval(
                actor=actor,
                thread_id=thread_id,
                start=start,
                end=end,
                plan=plan,
                progress=progress,
                decision=decision,
                binding=binding,
                transport=transport,
            )

            observation = evaluate_retrieval(
                decision,
                result,
                case_id=thread_id,
            )

            identifiers = set(observation.evidence_ids)

            if identifiers & seen_evidence_ids:
                raise ValueError("Duplicate investigation evidence")

            next_progress = advance_progress(
                plan,
                progress,
                decision,
                observation,
            )

            # Commit accepted evidence to the local run state
            # only after all checks succeed.
            if result["qualified_evidence"] is not None:
                batches.append(result["qualified_evidence"])

            seen_evidence_ids.update(identifiers)
            observations.append(observation)
            progress = next_progress

        except PermissionError:
            progress = progress.model_copy(update={
                "planner_decisions":
                    progress.planner_decisions + 1,
                "retrieval_count":
                    progress.retrieval_count + 1,
                "attempted_capabilities":
                    progress.attempted_capabilities
                    | {decision.capability},
            })

            stop_reason = StopReason.POLICY_REJECTED
            break

        except Exception:
            observation = RetrievalObservation(
                objective=decision.objective,
                capability=decision.capability,
                outcome=EvidenceOutcome.UNAVAILABLE,
                record_count=0,
                evidence_ids=(),
                truncated=False,
            )

            progress = advance_progress(
                plan,
                progress,
                decision,
                observation,
            )

            observations.append(observation)

            stop_reason = StopReason.EVIDENCE_UNAVAILABLE
            break

    result = {
        "thread_id": thread_id,
        "incident_family": incident_family.value,
        "plan": plan.model_dump(mode="json"),
        "progress": progress.model_dump(mode="json"),
        "decisions": decisions,
        "observations": [
            item.model_dump(mode="json")
            for item in observations
        ],
        "objective_assessments": model_assessments(
            plan, observations
        ),
        "qualified_evidence_batches": batches,
        "correlation": correlate_identity_and_alerts(
            batches,
            investigation_id=thread_id,
        ),
        "stop_reason": stop_reason.value,
        "requires_human_review": True,
        "conclusion_established": False,
        "action_executed": False,
    }

    from investigation_synthesis import synthesize
    report_state = {**result, "investigation_id": thread_id,
        "execution_scope": {"owner_id": actor.user_id, "start": start.isoformat(), "end": end.isoformat()}}
    try:
        result["synthesis_report"] = await asyncio.to_thread(
            synthesize, report_state, actor=actor, investigation_id=thread_id)
    except Exception:
        result["synthesis_failure"] = "contract_or_audit_unavailable"
    return result
