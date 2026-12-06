
# Security investigation heuristics, not attack probabilities.
# Only previously authorized retrieval choices are considered.

SIGNAL_PRIORITIES = {
    "provider_phishing_verdict": {
        "identity_signins": 30,
        "endpoint_alerts": 10,
    },
    "failed_signin": {
        "identity_signins": 30,
        "privilege_activity": 20,
        "endpoint_alerts": 10,
    },
    "credential_access_alert": {
        "identity_signins": 30,
        "privilege_activity": 20,
    },
    "execution_alert": {
        "endpoint_processes": 40,
        "endpoint_alerts": 30,
        "identity_signins": 10,
    },
    "privilege_escalation_alert": {
        "privilege_activity": 30,
        "identity_signins": 20,
        "endpoint_alerts": 10,
    },
    "lateral_movement_alert": {
        "network_activity": 30,
        "endpoint_alerts": 20,
        "identity_signins": 20,
    },
    "exfiltration_alert": {
        "file_activity": 30,
        "network_activity": 30,
    },
}



CORRELATION_PRIORITIES = {
    "failed_signins_followed_by_success": {
        "endpoint_alerts": 30,
        "privilege_activity": 30,
        "network_activity": 20,
    },
    "related_defender_alert": {
        "privilege_activity": 20,
        "network_activity": 20,
    },
}


def priority_scores(assessments, choices):

    observed_signals = set()

    for assessment in assessments:

        summary = assessment.get("security_signals", {})
        counts = summary.get("signal_counts", {})

        for signal, count in counts.items():

            if (
                signal in SIGNAL_PRIORITIES
                and type(count) is int
                and count > 0
            ):
                observed_signals.add(signal)

    observed_correlations = {
        signal
        for assessment in assessments
        for signal, value in assessment.get(
            "correlation_signals", {}
        ).items()
        if signal in CORRELATION_PRIORITIES
        and value is True
    }

    scores = []

    for choice in choices:

        capability = choice["capability"]

        score = sum(
            SIGNAL_PRIORITIES[signal].get(capability, 0)
            for signal in sorted(observed_signals)
        )

        score += sum(
            CORRELATION_PRIORITIES[signal].get(
                capability, 0
            )
            for signal in sorted(observed_correlations)
        )

        scores.append(score)

    return scores


def select_prioritized_decision(
    planner,
    objectives,
    assessments,
    choices,
):

    if not choices:
        raise ValueError("No eligible retrieval choices")

    # Preserve existing planner validation for a single choice.
    if len(choices) == 1:
        return planner(objectives, assessments, choices)

    scores = priority_scores(assessments, choices)

    highest = max(scores)

    eligible_indexes = [
        index
        for index, score in enumerate(scores)
        if score == highest
    ]

    # A unique evidence-supported priority cannot be
    # overridden by model positional bias.
    if highest > 0 and len(eligible_indexes) == 1:
        return eligible_indexes[0]

    # If priorities are equal, allow bounded model selection.
    if len(eligible_indexes) == len(choices):
        return planner(objectives, assessments, choices)

    # Restrict the model to equally highest-ranked choices.
    # Retain original indexes for authorization and execution.
    restricted_choices = []

    for local_index, original_index in enumerate(eligible_indexes):

        choice = dict(choices[original_index])

        for key in ("choice", "index", "choice_index"):
            if key in choice:
                choice[key] = local_index

        restricted_choices.append(choice)

    selected = planner(
        objectives,
        assessments,
        restricted_choices,
    )

    if (
        type(selected) is not int
        or not 0 <= selected < len(restricted_choices)
    ):
        raise ValueError("Invalid prioritized planner decision")

    return eligible_indexes[selected]


PRIORITY_POLICY_VERSION = "1.1"


def select_traced_decision(
    planner,
    objectives,
    assessments,
    choices,
    *,
    deterministic_only=False,
):

    scores = priority_scores(assessments, choices)

    if not scores:
        raise ValueError("No eligible retrieval choices")

    highest = max(scores)

    eligible_count = sum(
        score == highest for score in scores
    )

    if deterministic_only:
        selected = scores.index(highest)
    else:
        selected = select_prioritized_decision(
            planner,
            objectives,
            assessments,
            choices,
        )

    if (
        type(selected) is not int
        or not 0 <= selected < len(choices)
    ):
        raise ValueError("Invalid traced planner decision")

    capability = choices[selected]["capability"]

    supporting_signals = set()

    for assessment in assessments:

        counts = assessment.get(
            "security_signals", {}
        ).get("signal_counts", {})

        for signal, count in counts.items():

            if (
                type(count) is int
                and count > 0
                and SIGNAL_PRIORITIES.get(
                    signal, {}
                ).get(capability, 0) > 0
            ):
                supporting_signals.add(signal)


    for assessment in assessments:

        for signal, value in assessment.get(
            "correlation_signals", {}
        ).items():

            if (
                value is True
                and CORRELATION_PRIORITIES.get(
                    signal, {}
                ).get(capability, 0) > 0
            ):
                supporting_signals.add(signal)

    if len(choices) == 1:
        decision_source = "deterministic_single_option" if deterministic_only else "ollama_single_option"

    elif highest > 0 and eligible_count == 1:
        decision_source = "deterministic_priority"

    else:
        decision_source = "deterministic_tiebreak" if deterministic_only else "ollama_tiebreak"

    return selected, {
        "decision_source": decision_source,
        "priority_score": scores[selected],
        "supporting_signals": sorted(supporting_signals),
        "candidate_count": len(choices),
        "highest_priority_candidate_count": eligible_count,
        "policy_version": PRIORITY_POLICY_VERSION,
    }
