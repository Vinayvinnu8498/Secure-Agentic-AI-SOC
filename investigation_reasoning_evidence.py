"""Project admitted evidence onto the bounded reasoning vocabulary."""

from collections import defaultdict

from investigation_evidence_reasoning import KNOWN_SIGNALS, QUESTIONS, RETRIEVAL_QUESTIONS, RULES, reason_review
from investigation_signals import classify_signin, extract_security_signals, parse_details
from investigation_correlation import SOURCE_NAMESPACE, correlate_identity_and_alerts
from privilege_evidence import role_associations
from safe_evidence import QualifiedEvidenceBatch


TRACE_VERSION = "3.0-evidence-guided"
NETWORK_RELATIONS = {
    "process_creation_and_network_connection": "process_network_link",
    "file_activity_and_network_connection": "file_network_link",
    "authentication_sequence_and_network_connection": "authentication_network_link",
}


def authentication_conflicts(records):
    outcomes = defaultdict(list)
    for record in records:
        if record.event_type != "identity_signin":
            continue
        source = SOURCE_NAMESPACE.fullmatch(record.provenance.source_namespace)
        if source is None:
            continue
        details = parse_details(record.details)
        account, ip = details.get("account_entity"), details.get("ip_entity")
        outcome = classify_signin(record, details).value
        if account and ip and outcome in {"successful_signin", "failed_signin"}:
            key = (source.group(1) or source.group(2), account, ip, record.event_time)
            outcomes[key].append((record.evidence_id, outcome))
    return [sorted(eid for eid, _ in entries) for entries in outcomes.values()
            if len({outcome for _, outcome in entries}) > 1]


def observations_from_evidence(batches, *, investigation_id, correlation):
    batches = tuple(QualifiedEvidenceBatch.model_validate(raw) for raw in batches)
    records = {r.evidence_id: r for batch in batches for r in batch.records}
    observations = set()

    def add(signal, ids):
        for eid in ids:
            if eid not in records:
                raise ValueError("Reasoning citation missing from admitted evidence")
            observations.add((eid, signal))

    for signal in extract_security_signals(batches, investigation_id=investigation_id):
        if signal.signal.value in KNOWN_SIGNALS:
            add(signal.signal.value, [signal.evidence_id])
    for record in records.values():
        if record.event_type == "endpoint_file_activity":
            add("file_activity", [record.evidence_id])
        elif record.event_type == "email_processing":
            action = parse_details(record.details)["delivery_action"]
            if action in {"blocked", "delivered"}:
                add("message_" + action, [record.evidence_id])

    authentication = correlation["authentication"]["findings"]
    for finding in authentication:
        add("authentication_sequence", finding["supporting_evidence_ids"])
    for ids in authentication_conflicts(records.values()):
        add("authentication_outcome_conflict", ids)
    for relation in correlation["cross_source_relationships"]:
        add("account_alert_link", [*relation["authentication_evidence_ids"], relation["alert_evidence_id"]])
    for relation in correlation.get("email_authentication_relationships", []):
        add("email_authentication_link", [relation["email_evidence_id"], *relation["authentication_evidence_ids"]])
    role_records = [r for r in records.values() if r.event_type == "directory_role_membership"]
    for relation in role_associations(role_records, authentication, records):
        add("role_authentication_link", relation["evidence_ids"])
    for relation in correlation.get("endpoint_activity_relationships", []):
        add(NETWORK_RELATIONS[relation["kind"]], relation["evidence_ids"])
    for relation in correlation.get("file_path_relationships", []):
        add("file_path_reuse", relation["evidence_ids"])
    return [{"id": eid, "signal": signal} for eid, signal in sorted(observations)]


def _reviews(family, observations, available_questions):
    if family not in RULES and family != "combined":
        return []
    if family != "combined":
        return [reason_review(family, observations, available_questions)]
    reviews = [reason_review(name, observations, available_questions) for name in RULES]
    return [review for review in reviews if review["observations"]]


def reasoning_reviews(state, *, investigation_id, correlation, available_questions=tuple(QUESTIONS)):
    observations = observations_from_evidence(state["qualified_evidence_batches"],
        investigation_id=investigation_id, correlation=correlation)
    return _reviews(state["incident_family"], observations, available_questions)


def validate_question_basis(family, observations, trace, capability):
    if trace is None or trace["policy_version"] != TRACE_VERSION:
        return
    questions = (next(question for question, value in RETRIEVAL_QUESTIONS.items() if value == capability),)
    allowable_reasons = {
        item["reason"] for review in _reviews(family, observations, questions)
        for item in review["question_candidates"]
    }
    if trace["supporting_signals"][0] not in allowable_reasons:
        raise ValueError("Evidence question lacks prior admitted support")


def reasoning_history(state, *, investigation_id):
    """Rebuild evidence transitions and validate the basis of guided retrievals."""
    batches = iter(state["qualified_evidence_batches"])
    history, arrived = [], []
    observations = []
    temporal = None
    incomplete = False
    decisions = state["decisions"]
    family = state["incident_family"]

    for index, coverage in enumerate(state["observations"]):
        if index >= len(decisions):
            raise ValueError("Missing reasoning decision")
        decision = decisions[index]
        validate_question_basis(family, observations, decision.get("decision_trace"), decision["capability"])
        if coverage["evidence_ids"]:
            raw = next(batches, None)
            if raw is None:
                raise ValueError("Missing reasoning evidence batch")
            batch = QualifiedEvidenceBatch.model_validate(raw)
            if {record.evidence_id for record in batch.records} != set(coverage["evidence_ids"]):
                raise ValueError("Reasoning evidence arrival order mismatch")
            arrived.append(batch)
            correlation = correlate_identity_and_alerts(arrived, investigation_id=investigation_id)
            observations = observations_from_evidence(arrived, investigation_id=investigation_id, correlation=correlation)
        from investigation_temporal_evidence import temporal_review

        incomplete = incomplete or coverage["truncated"] or coverage["outcome"] == "unavailable"
        if temporal is None or coverage["evidence_ids"] or (incomplete and not temporal["coverage_limited"]):
            temporal = temporal_review((record for batch in arrived for record in batch.records),
                                       investigation_id=investigation_id, incomplete=incomplete,
                                       version=state.get("temporal_policy_version", "1.0"))
        history.append({"after_retrieval": index + 1, "capability": coverage["capability"],
            "outcome": coverage["outcome"], "reviews": _reviews(family, observations, tuple(QUESTIONS)),
            "temporal_assessment": temporal["assessment"], "temporal_priority_anchor": temporal["priority_anchor"]})
    if next(batches, None) is not None:
        raise ValueError("Unobserved reasoning evidence batch")
    for decision in decisions[len(state["observations"]):]:
        validate_question_basis(family, observations, decision.get("decision_trace"), decision["capability"])
    return history


def select_question_retrieval(state, choices, *, investigation_id, correlation):
    # The inventory is already constructed from the intersection of the active
    # owner grant, objectives, adapter registry and remaining planner budget.
    by_capability = {}
    for index, choice in enumerate(choices):
        by_capability.setdefault(choice["capability"], index)
    questions = tuple(key for key, capability in RETRIEVAL_QUESTIONS.items() if capability in by_capability)
    reviews = reasoning_reviews(state, investigation_id=investigation_id, correlation=correlation,
                                available_questions=questions)
    for review in reviews:
        if review["policy_question"] is not None:
            candidate = review["question_candidates"][0]
            return by_capability[RETRIEVAL_QUESTIONS[candidate["question"]]], {
                "decision_source": "evidence_question", "priority_score": 0,
                "supporting_signals": [candidate["reason"]], "candidate_count": len(choices),
                "highest_priority_candidate_count": len(review["question_candidates"]), "policy_version": TRACE_VERSION,
            }
    return None


def validate_reasoning_trace(trace, capability):
    count, highest = trace["candidate_count"], trace["highest_priority_candidate_count"]
    signals = trace["supporting_signals"]
    if (trace["decision_source"] != "evidence_question" or type(trace["priority_score"]) is not int
            or trace["priority_score"] != 0 or type(count) is not int or type(highest) is not int
            or not 1 <= highest <= count <= 42 or type(signals) is not list or len(signals) != 1
            or type(signals[0]) is not str
            or not any(signal == signals[0] and any(RETRIEVAL_QUESTIONS.get(q) == capability for q in questions)
                       for rules in RULES.values() for signal, _, questions in rules)):
        raise ValueError("Invalid evidence question retrieval trace")
