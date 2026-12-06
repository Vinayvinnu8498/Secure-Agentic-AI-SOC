"""Compare bounded explanations using admitted observations and scoped counterevidence."""

from collections import defaultdict


_RELATIONSHIP_HYPOTHESES = {
    "process_creation_and_network_connection": (
        "possible_process_network_activity_association",
        ("independent_process_instances_with_same_image",),
        ("unique_process_instance", "network_connection_initiator"),
    ),
    "file_activity_and_network_connection": (
        "possible_file_network_activity_association",
        ("routine_file_service_traffic", "independent_file_operation_on_same_device"),
        ("remote_session_identity", "file_transfer_observation", "transfer_authorization"),
    ),
    "authentication_sequence_and_network_connection": (
        "possible_authentication_network_activity_association",
        ("independent_activity_under_same_reported_account",),
        ("verified_account_owner", "session_to_connection_link", "remote_session_identity"),
    ),
    "observations_at_same_reported_path_on_device": (
        "possible_file_operation_sequence",
        ("distinct_file_objects_reused_same_path",),
        ("file_object_identity", "verified_operation_order"),
    ),
}

_COUNTEROBSERVATIONS = (
    ("network_activity", "action", "failure", "connection_success",
     "provider_reported_connection_failure"),
    ("role_activity", "result", "failure", "role_operation_success",
     "provider_reported_role_operation_failure"),
    ("email_activity", "delivery_action", "blocked", "message_delivery",
     "provider_reported_message_block"),
)


def _citations(values, records):
    identifiers = sorted(set(values))
    if not identifiers or any(identifier not in records for identifier in identifiers):
        raise ValueError("Hypothesis review citation lacks admitted evidence")
    return identifiers


def _comparison(kind, alternatives, identifiers, gaps, counterevidence):
    candidates = [
        {
            "kind": candidate,
            "compatible_evidence_ids": identifiers,
            "assessment": "compatible_with_observations_not_established",
        }
        for candidate in (kind, *alternatives)
    ]
    return {
        "hypotheses": candidates,
        "counterevidence_ids": counterevidence,
        "missing_evidence": sorted(set(gaps)),
        "conclusion_established": False,
        "requires_human_review": True,
    }


def _coverage_gaps(report):
    objective_scopes = defaultdict(set)
    for objective in report["objective_coverage"]:
        for capability in objective["unresolved_capabilities"]:
            objective_scopes[capability].add(objective["objective"])

    outcomes = {entry["capability"]: entry["outcome"] for entry in report["retrieval_coverage"]}
    gap_kinds = {
        "empty": "queried_no_observation",
        "partial": "partial_retrieval",
        "unavailable": "retrieval_unavailable",
    }
    return [
        {
            "capability": capability,
            "objectives": sorted(objectives),
            "status": gap_kinds.get(outcomes.get(capability), "authorized_without_observation"),
        }
        for capability, objectives in sorted(objective_scopes.items())
    ]


def _counterevidence(report, records):
    findings = []
    for conflict in report["unresolved_conflicts"]:
        findings.append({
            "proposition": "consistent_reported_authentication_outcome",
            "interpretation": "opposing_reported_outcomes_same_entity_time",
            "evidence_ids": _citations(conflict["evidence_ids"], records),
            "event_equivalence_established": False,
        })
    for disagreement in report["contradicting_evidence"]:
        findings.append({
            "proposition": "alert_lists_authentication_account",
            "interpretation": "listed_accounts_do_not_match",
            "evidence_ids": _citations(disagreement["evidence_ids"], records),
        })
    for key, field, observed, scope, interpretation in _COUNTEROBSERVATIONS:
        identifiers = [event["evidence_id"] for event in report.get(key, []) if event[field] == observed]
        if identifiers:
            findings.append({
                "proposition": scope,
                "interpretation": interpretation,
                "evidence_ids": _citations(identifiers, records),
            })
    return findings


def build_hypothesis_review(report, records):
    """Derive the review from a compiled report and its admitted evidence inventory."""
    comparisons = []
    for hypothesis in report["hypotheses"]:
        citations = _citations(hypothesis["supporting_evidence_ids"], records)
        contrary = hypothesis["contradicting_evidence_ids"] + hypothesis.get("potential_counterevidence_ids", [])
        comparisons.append({
            "source_hypothesis_id": hypothesis["id"],
            **_comparison(
                hypothesis["kind"], hypothesis["alternative_explanations"], citations,
                hypothesis["missing_evidence"], _citations(contrary, records) if contrary else [],
            ),
        })

    correlation = report["correlation"]
    # Include the observed relationship metadata while retaining its narrow
    # evidentiary scope. Shared device or path references leave session and
    # object equivalence open.
    for relation in (
        *correlation.get("endpoint_activity_relationships", []),
        *correlation.get("file_path_relationships", []),
    ):
        relationship = relation.get("kind") or relation["relationship"]
        kind, alternatives, gaps = _RELATIONSHIP_HYPOTHESES[relationship]
        comparisons.append({
            "source_relationship_kind": relationship,
            **_comparison(kind, alternatives, _citations(relation["evidence_ids"], records), gaps, []),
        })

    return {
        "version": "1.0",
        "competing_hypotheses": comparisons,
        "counterevidence": _counterevidence(report, records),
        "coverage_gaps": _coverage_gaps(report),
    }
