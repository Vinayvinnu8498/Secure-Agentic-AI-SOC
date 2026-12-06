"""Incident-aware selection among already authorized retrieval options."""

from investigation_priority import priority_scores


DOMAIN_ORDER = {
    "identity": ("identity_signins", "endpoint_alerts", "network_activity", "privilege_activity"),
    "email": ("email_activity", "identity_signins", "endpoint_alerts"),
    "privilege": ("privilege_activity", "identity_signins"),
    "endpoint": ("endpoint_processes", "network_activity", "endpoint_alerts", "file_activity"),
    "data_exposure": ("file_activity", "network_activity", "endpoint_alerts"),
    "network": ("network_activity", "endpoint_processes", "identity_signins", "file_activity"),
}
ACTIVITY_FOLLOWUPS = {
    "process_creation_reported": {"network_activity": 30, "file_activity": 10},
    "network_connection_success_reported": {"endpoint_processes": 20, "file_activity": 20},
    "network_connection_failure_reported": {"endpoint_processes": 20, "file_activity": 20},
    "file_creation_reported": {"network_activity": 20, "endpoint_processes": 10},
    "file_modification_reported": {"network_activity": 20, "endpoint_processes": 10},
    "file_deletion_reported": {"network_activity": 20, "endpoint_processes": 10},
}
TRACE_VERSION = "2.0-selective"
TRACE_SOURCES = {"domain_priority", "selective_tiebreak", "selective_ollama", "selective_fallback"}


def has_attributed_process_connection(state):
    """Use an admitted process/connection link to justify an identity pivot."""
    from network_evidence import validate_network_record
    from safe_evidence import QualifiedEvidenceBatch

    connections = {
        link["network_evidence_id"]
        for link in state.get("correlation", {}).get("endpoint_activity_relationships", [])
        if link["kind"] == "process_creation_and_network_connection"
    }
    if not connections:
        return False
    for raw in state["qualified_evidence_batches"]:
        for record in QualifiedEvidenceBatch.model_validate(raw).records:
            if record.evidence_id in connections:
                details = validate_network_record(record)
                if details["action"] == "success" and details["account_entity"] is not None:
                    return True
    return False


def choose_selective(
    planner, assessments, choices, *, family, decisions, deterministic_only,
    remaining_retrievals=None, attributed_process_connection=False,
):
    if not choices:
        raise ValueError("No authorized retrieval options")
    domain = DOMAIN_ORDER.get(family, ())
    scores = priority_scores(assessments, choices)
    signals = next((a["security_signals"]["signal_counts"] for a in assessments if "security_signals" in a), {})
    correlations = next((a["correlation_signals"] for a in assessments if "correlation_signals" in a), {})
    if domain and not decisions:
        anchor = domain[0]
        candidates = [index for index, choice in enumerate(choices) if choice["capability"] == anchor]
        if candidates:
            return candidates[0], _trace("domain_priority", len(choices), len(candidates))

    by_operation = {}
    for index, choice in enumerate(choices):
        by_operation.setdefault(choice["operation"], index)
    if family == "network" and remaining_retrievals == 1 and attributed_process_connection:
        identity = next((index for index in by_operation.values()
                         if choices[index]["capability"] == "identity_signins"), None)
        if identity is not None:
            return identity, _trace("domain_priority", len(choices), 1)
    ranks = {}
    for index in by_operation.values():
        capability = choices[index]["capability"]
        domain_weight = max(0, 30 - domain.index(capability) * 5) if capability in domain else 0
        followup = max((weights.get(capability, 0) for signal, weights in ACTIVITY_FOLLOWUPS.items()
                        if signals.get(signal, 0) > 0), default=0)
        ranks[index] = scores[index] + domain_weight + followup
    ordered = sorted(ranks, key=lambda index: (-ranks[index], index))
    selected = ordered[0]
    eligible = [index for index in ordered if ranks[selected] - ranks[index] <= 5]
    source = "domain_priority" if len(eligible) == 1 else "selective_tiebreak"
    if (
        not deterministic_only and signals and len(eligible) > 1
        and (remaining_retrievals is None or remaining_retrievals < len(by_operation))
        and not any(item.get("decision_trace", {}).get("decision_source") in
                    {"selective_ollama", "selective_fallback"} for item in decisions)
    ):
        candidates = [dict(choices[index], choice=position) for position, index in enumerate(eligible)]
        coverage = [{
            key: assessment[key]
            for key in ("objective", "observed_capabilities", "unresolved_capabilities", "unavailable_capabilities")
        } for assessment in assessments if assessment["observed_capabilities"] or assessment["unavailable_capabilities"]]
        compact = [{"coverage": coverage, "security_signals": signals, "correlation_signals": correlations}]
        try:
            proposal = planner([item["objective"] for item in candidates], compact, candidates)
            if type(proposal) is not int or not 0 <= proposal < len(eligible):
                raise ValueError("Invalid bounded selective proposal")
            selected = eligible[proposal]
            source = "selective_ollama"
        except Exception:
            source = "selective_fallback"
    return selected, _trace(source, len(choices), len(eligible))


def _trace(source, count, eligible):
    # Selective ranks combine scope and observed activity. These are separate
    # from the legacy additive signal score, which this trace leaves at zero.
    return {
        "decision_source": source,
        "priority_score": 0,
        "supporting_signals": [],
        "candidate_count": count,
        "highest_priority_candidate_count": eligible,
        "policy_version": TRACE_VERSION,
    }
