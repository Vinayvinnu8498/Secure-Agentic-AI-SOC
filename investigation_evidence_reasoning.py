"""Versioned reasoning over admitted observations and a closed question inventory."""

from collections import defaultdict
import re

from investigation_followup_advice import QUESTIONS as ANALYST_QUESTIONS


QUESTIONS = {
    **ANALYST_QUESTIONS,
    "authentication_result": "Verify the reported authentication result and failure cause.",
    "reported_delivery": "Verify the reported delivery disposition for the message.",
    "reported_role_activity": "Verify the reported role operation and its outcome.",
    "execution_context": "Verify the observed process and surrounding endpoint activity.",
    "file_operation": "Verify the reported file operation and its object.",
    "connection_context": "Verify the reported connection and its outcome.",
}

# Only questions that the current acquisition adapters can actually inform. A
# provider observation still leaves authorization, user intent and root cause open.
RETRIEVAL_QUESTIONS = {
    "authentication_result": "identity_signins",
    "reported_delivery": "email_activity",
    "reported_role_activity": "privilege_activity",
    "execution_context": "endpoint_processes",
    "file_operation": "file_activity",
    "connection_context": "network_activity",
}

# The first question in a tier is the deterministic choice. A model may prefer
# another independently justified question in the same tier. An outcome never
# verifies an attack or the absence of one.
RULES = {
    "identity": (
        ("authentication_outcome_conflict", "conflict", ("event_equivalence", "authentication_result")),
        ("account_alert_link", "link", ("execution_context", "verified_account_owner")),
        ("authentication_sequence", "link", ("verified_account_owner", "authentication_result", "reported_role_activity")),
        ("successful_signin", "activity", ("verified_account_owner", "authentication_result")),
        ("failed_signin", "contrary", ("authentication_result",)),
    ),
    "email": (
        ("email_authentication_link", "link", ("user_interaction", "verified_account_owner", "authentication_result", "execution_context")),
        ("message_removed", "contrary", ("user_interaction", "reported_delivery")),
        ("message_blocked", "contrary", ("reported_delivery", "sender_intent")),
        ("message_delivered", "activity", ("user_interaction", "sender_intent", "authentication_result")),
        ("provider_phishing_verdict", "context", ("reported_delivery", "sender_intent")),
    ),
    "privilege": (
        ("role_authentication_link", "link", ("authorized_change", "verified_actor", "authentication_result")),
        ("directory_role_change_failed", "contrary", ("reported_role_activity", "verified_actor")),
        ("directory_role_add_reported", "activity", ("authorized_change", "verified_actor", "authentication_result")),
        ("directory_role_remove_reported", "activity", ("authorized_change", "verified_actor", "authentication_result")),
    ),
    "endpoint": (
        ("process_network_link", "link", ("process_instance", "remote_session", "authentication_result", "file_operation")),
        ("execution_alert", "context", ("execution_context", "process_instance")),
        ("process_creation_reported", "activity", ("process_instance", "connection_context", "file_operation")),
    ),
    "data_exposure": (
        ("file_network_link", "link", ("transfer_observation", "remote_session", "execution_context")),
        ("file_path_reuse", "context", ("object_equivalence", "file_operation")),
        ("exfiltration_alert", "context", ("transfer_observation", "file_operation", "connection_context")),
        ("file_activity", "activity", ("connection_context", "object_equivalence")),
    ),
    "network": (
        ("authentication_network_link", "link", ("remote_session", "verified_account_owner", "execution_context")),
        ("process_network_link", "link", ("process_instance", "remote_session", "authentication_result")),
        ("network_connection_failure_reported", "contrary", ("connection_context", "remote_session")),
        ("network_connection_success_reported", "activity", ("remote_session", "execution_context", "file_operation")),
    ),
}

EXPLANATIONS = {
    "identity": ("related_authentication_activity", "legitimate_retries_or_independent_signins"),
    "email": ("message_and_account_activity_related", "independent_message_and_account_activity"),
    "privilege": ("role_activity_and_authentication_related", "authorized_or_independent_directory_activity"),
    "endpoint": ("endpoint_observations_related", "routine_or_independent_endpoint_activity"),
    "data_exposure": ("file_and_network_activity_related", "routine_file_activity_or_independent_connection"),
    "network": ("connection_and_other_activity_related", "routine_or_independent_network_connection"),
}

KNOWN_SIGNALS = {signal for rules in RULES.values() for signal, _, _ in rules}
EVIDENCE_ID = re.compile(r"[A-Za-z0-9_-]{1,96}", re.ASCII)
MAX_OBSERVATIONS = 400 * len(KNOWN_SIGNALS)


def reason_review(family, observations, available_questions):
    if type(family) is not str or family not in RULES:
        raise ValueError("Unsupported reasoning family")
    if (type(observations) is not list or len(observations) > MAX_OBSERVATIONS
            or type(available_questions) not in (list, tuple) or len(available_questions) > len(QUESTIONS)
            or any(type(key) is not str or key not in QUESTIONS for key in available_questions)
            or len(set(available_questions)) != len(available_questions)):
        raise ValueError("Invalid reasoning inventory")
    evidence = defaultdict(set)
    for item in observations:
        if (type(item) is not dict or item.keys() != {"id", "signal"}
                or type(item["id"]) is not str or not EVIDENCE_ID.fullmatch(item["id"])
                or type(item["signal"]) is not str or item["signal"] not in KNOWN_SIGNALS):
            raise ValueError("Invalid reasoning observation")
        evidence[item["signal"]].add(item["id"])

    reasons = [
        {"signal": signal, "kind": kind, "evidence_ids": sorted(evidence[signal])}
        for signal, kind, _ in RULES[family] if evidence[signal]
    ]
    links = [item for item in reasons if item["kind"] == "link"]
    counter = [item for item in reasons if item["kind"] in {"conflict", "contrary"}]
    if family == "identity" and links:
        # An authentication sequence includes failed attempts as part of its
        # definition. Those outcomes do not challenge the observed sequence.
        counter = [item for item in counter if item["kind"] == "conflict"]
    activities = [item for item in reasons if item["kind"] == "activity"]
    if not reasons:
        assessment = "insufficient_evidence"
    elif any(item["kind"] == "conflict" for item in counter) or (counter and (links or activities)):
        assessment = "inconclusive"
    elif links:
        assessment = "association_observed"
    elif counter:
        assessment = "counterevidence_observed"
    else:
        assessment = "inconclusive"

    candidates = []
    for signal, _, questions in RULES[family]:
        if evidence[signal]:
            selected = [key for key in questions if key in available_questions]
            if selected:
                candidates = [{"question": key, "reason": signal} for key in selected]
                break
    explanations = []
    if reasons:
        associated, independent = EXPLANATIONS[family]
        explanations = [
            {"explanation": associated, "status": ("provisional_support" if links and not counter else
                "mixed_observations" if links else "insufficient_linkage"),
             "support_ids": sorted({eid for item in links for eid in item["evidence_ids"]}),
             "limiting_ids": sorted({eid for item in counter for eid in item["evidence_ids"]})},
            {"explanation": independent, "status": "remains_possible", "support_ids": [], "limiting_ids": []},
        ]
    return {
        "version": "1.0", "family": family, "assessment": assessment, "observations": reasons,
        "explanations": explanations, "question_candidates": candidates,
        "policy_question": candidates[0]["question"] if candidates else None,
        "uncertainty": "insufficient_observations" if not reasons else (
            "further_verification_required" if candidates else "verification_inventory_exhausted"),
        "conclusion_established": False, "requires_human_review": True, "action_executed": False,
    }


def verify_proposal(review, proposal):
    """Verify a model's structured citation independently of its own output."""
    return (
        type(proposal) is dict and proposal.keys() == {"question", "reason"}
        and all(type(value) is str for value in proposal.values())
        and proposal in review["question_candidates"]
    )


def advise(review, selector):
    candidates = review["question_candidates"]
    policy = review["policy_question"]
    result = {
        "status": "deterministic_only" if policy else "no_supported_question",
        "policy_question": policy, "independent_model_question": None, "selected_question": policy,
        "verified": False, "requires_human_review": True, "action_executed": False,
    }
    if selector is None or len(candidates) < 2:
        return result
    # The selector receives a new closed projection. It cannot mutate the
    # verifier's inventory, and never receives evidence IDs or record contents.
    projection = {
        "family": review["family"], "assessment": review["assessment"],
        "observations": [{"signal": item["signal"], "kind": item["kind"]} for item in review["observations"]],
        "explanations": [{"explanation": item["explanation"], "status": item["status"]} for item in review["explanations"]],
        "candidates": [{**item, "description": QUESTIONS[item["question"]]} for item in candidates],
    }
    try:
        proposal = selector(projection)
    except Exception:
        return {**result, "status": "model_unavailable"}
    if not verify_proposal(review, proposal):
        question = proposal.get("question") if type(proposal) is dict else None
        safe_question = question if type(question) is str and question in QUESTIONS else None
        return {**result, "status": "model_rejected", "independent_model_question": safe_question}
    question = proposal["question"]
    # Matching an admitted reason verifies the proposal's scope, not its
    # usefulness. The independent ranking stays advisory until a model clears
    # the matched effectiveness gate.
    return {**result, "status": "model_verified", "independent_model_question": question,
            "verified": True}
