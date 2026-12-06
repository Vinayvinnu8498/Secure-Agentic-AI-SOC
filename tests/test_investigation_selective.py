from adaptive_graph_state import validate_decision_trace
from investigation_selective import choose_selective


def choose(capabilities):
    return [
        {"choice": i, "objective": "validate_alert", "capability": name, "operation": name}
        for i, name in enumerate(capabilities)
    ]


def assessments(signals):
    return [{
        "objective": "validate_alert",
        "security_signals": {"signal_counts": signals},
        "observed_capabilities": ["network_activity"],
        "unresolved_capabilities": ["endpoint_processes", "file_activity"],
        "unavailable_capabilities": [],
    }]


def test_selective_first_fetch_uses_incident_anchor_without_model():
    def unavailable(*args):
        raise AssertionError("Cold start must not call the model")

    choices = choose(["identity_signins", "network_activity", "file_activity"])
    selected, trace = choose_selective(
        unavailable, [], choices, family="data_exposure", decisions=[], deterministic_only=False,
    )
    assert choices[selected]["capability"] == "file_activity"
    assert trace["decision_source"] == "domain_priority"
    validate_decision_trace(trace, "file_activity")


def test_tie_invokes_model_once_with_bounded_compact_choices():
    calls = []

    def planner(objectives, metadata, eligible):
        calls.append((metadata, eligible))
        return 1

    choices = choose(["endpoint_processes", "file_activity", "privilege_activity"])
    metadata = assessments({"network_connection_success_reported": 1})
    history = [{"capability": "network_activity"}]
    selected, trace = choose_selective(
        planner, metadata, choices, family="network", decisions=history, deterministic_only=False,
    )
    # The high-ranked process source is the only candidate for this family.
    assert choices[selected]["capability"] == "endpoint_processes"
    assert not calls
    selected, trace = choose_selective(
        planner, metadata, choices, family="combined", decisions=history, deterministic_only=False,
    )
    assert choices[selected]["capability"] == "file_activity"
    assert trace["decision_source"] == "selective_ollama"
    assert len(calls[0][0]) == 1
    assert [x["capability"] for x in calls[0][1]] == ["endpoint_processes", "file_activity"]
    validate_decision_trace(trace, "file_activity")
    choose_selective(
        planner, metadata, choices, family="combined",
        decisions=[*history, {"decision_trace": trace}], deterministic_only=False,
    )
    assert len(calls) == 1


def test_invalid_selective_proposal_falls_back_to_authorized_candidate():
    choices = choose(["endpoint_processes", "file_activity"])
    selected, trace = choose_selective(
        lambda *_: 100, assessments({"network_connection_success_reported": 1}), choices,
        family="combined", decisions=[{}], deterministic_only=False,
    )
    assert selected == 0
    assert trace["decision_source"] == "selective_fallback"
    validate_decision_trace(trace, "endpoint_processes")


def test_last_network_slot_with_attributed_process_connection_pivots_to_identity():
    choices = choose(["file_activity", "identity_signins"])
    metadata = assessments({"network_connection_success_reported": 1})

    def disallowed(*args):
        raise AssertionError("The supported identity pivot must be deterministic")

    args = dict(family="network", decisions=[{}], deterministic_only=True, remaining_retrievals=1)
    without_link, _ = choose_selective(disallowed, metadata, choices, **args)
    selected, trace = choose_selective(disallowed, metadata, choices, **args, attributed_process_connection=True)
    assert without_link == 0
    assert selected == 1
    validate_decision_trace(trace, "identity_signins")
    # The corroboration signal cannot enlarge the authorized inventory.
    confined, _ = choose_selective(disallowed, metadata, choices[:1], **args, attributed_process_connection=True)
    assert confined == 0
