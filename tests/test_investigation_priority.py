
import pytest

from investigation_priority import (
    priority_scores,
    select_prioritized_decision,
)


def assessments(**signals):
    return [{
        "security_signals": {
            "signal_counts": signals,
        }
    }]


def choices(*capabilities):
    return [
        {
            "choice": index,
            "capability": capability,
        }
        for index, capability in enumerate(capabilities)
    ]


def first_option(*args):
    return 0


def last_option(objectives, assessments, options):
    return len(options) - 1


@pytest.mark.parametrize("signal,expected", [
    ("credential_access_alert", "identity_signins"),
    ("execution_alert", "endpoint_alerts"),
    ("failed_signin", "identity_signins"),
])
@pytest.mark.parametrize("planner", [
    first_option,
    last_option,
])
@pytest.mark.parametrize("reverse", [False, True])
def test_priority_order_independence(
    signal, expected, planner, reverse
):
    capabilities = [
        "identity_signins",
        "endpoint_alerts",
    ]

    if reverse:
        capabilities.reverse()

    inventory = choices(*capabilities)

    selected = select_prioritized_decision(
        planner,
        [],
        assessments(**{signal: 1}),
        inventory,
    )

    assert inventory[selected]["capability"] == expected


def test_priority_cannot_create_unauthorized_capability():

    inventory = choices(
        "endpoint_alerts",
        "network_activity",
    )

    selected = select_prioritized_decision(
        first_option,
        [],
        assessments(credential_access_alert=10),
        inventory,
    )

    assert inventory[selected]["capability"] in {
        "endpoint_alerts",
        "network_activity",
    }

    assert "identity_signins" not in {
        item["capability"]
        for item in inventory
    }


def test_unique_priority_bypasses_model():

    def forbidden_model(*args):
        pytest.fail("Model must not override unique priority")

    inventory = choices(
        "endpoint_alerts",
        "identity_signins",
    )

    selected = select_prioritized_decision(
        forbidden_model,
        [],
        assessments(credential_access_alert=1),
        inventory,
    )

    assert selected == 1


def test_tied_priority_restricts_model_inventory():

    inventory = choices(
        "file_activity",
        "identity_signins",
        "network_activity",
    )

    def planner(objectives, evidence, options):

        assert [
            item["capability"]
            for item in options
        ] == [
            "file_activity",
            "network_activity",
        ]

        assert [
            item["choice"]
            for item in options
        ] == [0, 1]

        return 1

    selected = select_prioritized_decision(
        planner,
        [],
        assessments(exfiltration_alert=1),
        inventory,
    )

    assert selected == 2

    # The original authorized inventory must remain unchanged.
    assert inventory[2]["choice"] == 2


@pytest.mark.parametrize("invalid", [
    -1, 2, True, "1", None,
])
def test_invalid_restricted_model_decision(invalid):

    inventory = choices(
        "file_activity",
        "identity_signins",
        "network_activity",
    )

    with pytest.raises(ValueError):
        select_prioritized_decision(
            lambda *args: invalid,
            [],
            assessments(exfiltration_alert=1),
            inventory,
        )


def test_duplicate_assessments_do_not_inflate_priority():

    evidence = assessments(credential_access_alert=100)

    inventory = choices(
        "identity_signins",
        "endpoint_alerts",
    )

    assert priority_scores(
        evidence, inventory
    ) == priority_scores(
        evidence * 10, inventory
    )


def test_conflicting_security_observations():

    inventory = choices(
        "identity_signins",
        "endpoint_alerts",
    )

    scores = priority_scores(
        assessments(
            credential_access_alert=1,
            execution_alert=1,
        ),
        inventory,
    )

    assert scores == [40, 30]


@pytest.mark.parametrize("invalid", [
    True, -1, 0, "100", None,
])
def test_invalid_signal_counts_ignored(invalid):

    inventory = choices(
        "identity_signins",
        "endpoint_alerts",
    )

    assert priority_scores(
        assessments(failed_signin=invalid),
        inventory,
    ) == [0, 0]


def test_unknown_signal_cannot_change_priority():

    inventory = choices(
        "identity_signins",
        "endpoint_alerts",
    )

    assert priority_scores(
        assessments(
            untrusted_instruction=999999,
            unknown_signin_result=10,
        ),
        inventory,
    ) == [0, 0]


def test_empty_inventory_rejected():

    with pytest.raises(ValueError):
        select_prioritized_decision(
            first_option,
            [],
            [],
            [],
        )

@pytest.fixture
def deterministic_trace():

    from investigation_priority import select_traced_decision

    _, trace = select_traced_decision(
        first_option,
        [],
        assessments(credential_access_alert=1),
        choices("endpoint_alerts", "identity_signins"),
    )

    return trace


def test_valid_checkpoint_decision_trace(deterministic_trace):

    from adaptive_graph_state import validate_decision_trace

    validate_decision_trace(
        deterministic_trace,
        "identity_signins",
    )


@pytest.mark.parametrize("changes", [
    {"decision_source": "ollama_tiebreak"},
    {"priority_score": 999},
    {"priority_score": True},
    {"candidate_count": 0},
    {"candidate_count": 43},
    {"highest_priority_candidate_count": 3},
    {"policy_version": "unknown"},
    {"supporting_signals": ["untrusted_instruction"]},
    {"supporting_signals": ["execution_alert"]},
    {"supporting_signals": [
        "credential_access_alert",
        "credential_access_alert",
    ]},
    {"unexpected_field": "invalid"},
])
def test_invalid_checkpoint_decision_trace(
    deterministic_trace, changes
):

    from adaptive_graph_state import validate_decision_trace

    trace = {
        **deterministic_trace,
        **changes,
    }

    with pytest.raises(ValueError):

        validate_decision_trace(
            trace,
            "identity_signins",
        )


def test_trace_cannot_claim_wrong_capability(deterministic_trace):

    from adaptive_graph_state import validate_decision_trace

    with pytest.raises(ValueError):

        validate_decision_trace(
            deterministic_trace,
            "endpoint_alerts",
        )


@pytest.mark.parametrize("single", [False, True])
def test_valid_ollama_decision_trace(single):

    from investigation_priority import select_traced_decision
    from adaptive_graph_state import validate_decision_trace

    inventory = choices(
        "identity_signins",
        "endpoint_alerts",
    )

    if single:
        inventory = inventory[:1]

    selected, trace = select_traced_decision(
        first_option,
        [],
        [],
        inventory,
    )

    validate_decision_trace(
        trace,
        inventory[selected]["capability"],
    )

    assert trace["decision_source"] == (
        "ollama_single_option"
        if single else "ollama_tiebreak"
    )

@pytest.mark.parametrize("reverse", [False, True])
def test_correlation_driven_priority(reverse):

    from investigation_priority import select_traced_decision
    from adaptive_graph_state import validate_decision_trace

    capabilities = [
        "email_activity",
        "endpoint_alerts",
        "identity_signins",
    ]

    if reverse:
        capabilities.reverse()

    inventory = choices(*capabilities)

    evidence = [{
        "security_signals": {
            "signal_counts": {},
        },
        "correlation_signals": {
            "failed_signins_followed_by_success": True,
            "compromise_established": False,
        },
    }]

    def forbidden_model(*args):
        pytest.fail("Unique priority must bypass model")

    selected, trace = select_traced_decision(
        forbidden_model,
        [],
        evidence,
        inventory,
    )

    assert inventory[selected]["capability"] == "endpoint_alerts"
    assert trace["decision_source"] == "deterministic_priority"
    assert trace["priority_score"] == 30
    assert trace["policy_version"] == "1.1"

    assert trace["supporting_signals"] == [
        "failed_signins_followed_by_success"
    ]

    validate_decision_trace(
        trace,
        "endpoint_alerts",
    )


def test_correlation_cannot_expand_authorization():

    inventory = choices(
        "identity_signins",
        "email_activity",
    )

    evidence = [{
        "correlation_signals": {
            "failed_signins_followed_by_success": True,
            "related_defender_alert": True,
        },
    }]

    assert priority_scores(
        evidence, inventory
    ) == [0, 0]


@pytest.mark.parametrize("value", [1, "true", None, False])
def test_invalid_correlation_signal_ignored(value):

    evidence = [{
        "correlation_signals": {
            "failed_signins_followed_by_success": value,
        },
    }]

    assert priority_scores(
        evidence,
        choices("endpoint_alerts", "identity_signins"),
    ) == [0, 0]


def test_repeated_correlation_summary_not_amplified():

    evidence = [{
        "correlation_signals": {
            "failed_signins_followed_by_success": True,
        },
    }]

    inventory = choices(
        "endpoint_alerts",
        "identity_signins",
    )

    assert priority_scores(
        evidence * 10,
        inventory,
    ) == [30, 0]


def test_historical_priority_trace_compatibility(
    deterministic_trace,
):

    from adaptive_graph_state import validate_decision_trace

    legacy = {
        **deterministic_trace,
        "policy_version": "1.0",
    }

    validate_decision_trace(
        legacy,
        "identity_signins",
    )


def test_legacy_trace_rejects_new_correlation_signal():

    from adaptive_graph_state import validate_decision_trace

    trace = {
        "decision_source": "deterministic_priority",
        "priority_score": 30,
        "supporting_signals": [
            "failed_signins_followed_by_success",
        ],
        "candidate_count": 2,
        "highest_priority_candidate_count": 1,
        "policy_version": "1.0",
    }

    with pytest.raises(ValueError):

        validate_decision_trace(
            trace,
            "endpoint_alerts",
        )


def test_unconfirmed_compromise_cannot_influence_priority():

    evidence = [{
        "correlation_signals": {
            "compromise_established": True,
            "causation_established": True,
        },
    }]

    assert priority_scores(
        evidence,
        choices("endpoint_alerts", "identity_signins"),
    ) == [0, 0]
