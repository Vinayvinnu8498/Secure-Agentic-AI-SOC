"""Source-native verification-driven investigation planning (P5 adaptive investigation).

The existing temporal review and verification readiness are rebuilt at every
planning step from the evidence admitted *before* that step. They become an
investigation-time hypothesis ledger: which competing explanations remain
viable, which a provider report already separated, and which authorized,
not-yet-queried source could still separate them with a source-native field.

Retrievals are ranked by the decisive questions they can discriminate:

1. source-native discrimination (a native process-instance field that can
   match or exclude specific candidates),
2. the existing evidence-guided verification question,
3. counterpart linkage (entity and time only; forms candidates, cannot
   separate them),
4. objective coverage for objectives without any attempted source.

The investigation stops when every objective has an attempted source and no
remaining authorized retrieval can change any hypothesis. Each planning
snapshot is persisted and later recomputed from the evidence prefix that was
available at decision time; a trace that depends on later evidence, a
different authorization or a forged status fails validation.

No model, provider request, grant or remediation is involved. A provider
report never establishes causation, event equivalence or intent, and the
absence of a native match never establishes independent activity.
"""

from collections import defaultdict
from datetime import timedelta
import hashlib
import json

from adaptive_investigation import OBJECTIVE_CAPABILITIES, InvestigationObjective, InvestigationPlan
from investigation_correlation import correlate_identity_and_alerts
from investigation_evaluation import RetrievalObservation
from investigation_selective import DOMAIN_ORDER
from investigation_signals import parse_details
from investigation_temporal_evidence import EVENT_KIND, SERVICE_PORTS, _attributes, temporal_review
from investigation_temporal_reasoning import BASES
from investigation_verification import LIMITATIONS, NATIVE_BASIS, NETWORK, PROCESS, verification_readiness
from safe_evidence import QualifiedEvidenceBatch


POLICY = "verification_driven"
TRACE_VERSION = "4.0-verification-driven"
PLAN_VERSION = "1.2"
# 1.0: original ledger. 1.1 adds cross-source clock tolerance. 1.2 (2026-12-11):
# an objective counts as covered only once one of its sources returned a record,
# and a run that found no record at all stops as no_evidence_found, never as
# sufficient_evidence (unknown-family runs stopped after one empty source).
# Each run keeps the version it started with, so stored snapshots always
# recompute exactly.
SUPPORTED_PLAN_VERSIONS = ("1.0", "1.1", "1.2")
# Events from different source systems (Entra, Defender, Sentinel) carry
# different clocks. Within this window their order is not treated as known.
CLOCK_TOLERANCE_SECONDS = 120
MAX_CLOCK_PAIRS = 200
REPORT_VERSION = "1.0"
TEMPORAL_VERSION = "1.1"

KIND_CAPABILITY = {
    "authentication": "identity_signins", "alert": "endpoint_alerts", "email": "email_activity",
    "privilege": "privilege_activity", "process": "endpoint_processes", "file": "file_activity",
    "network": "network_activity",
}
NATIVE_ADAPTERS = {PROCESS: "microsoft.defender_process_events.v2", NETWORK: "microsoft.defender_network_events.v2"}
LEGACY_ADAPTERS = {PROCESS: "microsoft.defender_process_events.v1", NETWORK: "microsoft.defender_network_events.v1"}
FALLBACK_ORDER = (
    "identity_signins", "endpoint_alerts", "endpoint_processes", "network_activity",
    "file_activity", "privilege_activity", "email_activity",
)
SELECTION_BASES = ("source_native_discrimination", "evidence_question", "counterpart_linkage", "objective_coverage")
POLICY_STOPS = ("sufficient_evidence", "discrimination_exhausted", "no_evidence_found")
MAX_ANCHORS = 50
MAX_QUESTIONS = 128

# Provider relationship -> hypothesis status. Statuses name what a source
# reported; none of them is a finding of causation or intent.
CANDIDATE_STATUS = {
    "provider_reported_instance_match": "provider_reported_match",
    "provider_reported_distinct_instances": "provider_reported_distinct",
    "matching_instance_conflicting_time_order": "provider_reported_conflict",
    "entity_and_time_only": "viable_entity_time_only",
    "limiting_reported_outcome": "limited_by_reported_outcome",
}
HYPOTHESIS_STATUSES = frozenset({*CANDIDATE_STATUS.values(), "viable", "not_supported_by_provider_report",
                                 "awaiting_counterpart_retrieval", "counterpart_source_not_authorized",
                                 "order_not_established"})
RESOLUTIONS = {
    # resolution: decisive (still needs an answer an analyst would act on)
    "discriminated_by_provider_report": False,
    "observed_candidates_excluded_by_provider_report": False,
    "limited_by_reported_outcomes": False,
    "conflict_requires_reconciliation": True,
    "coverage_limited": True,
    "unresolved_native_fields_unavailable": True,
    "unresolved_without_source_native_verifier": True,
    "awaiting_counterpart_retrieval": True,
    # Outside the approved scope: preserved as a coverage gap, never queried.
    "counterpart_source_not_authorized": False,
    # Plan 1.1: a cross-source candidate recorded at or after the anchor, but
    # within clock tolerance, may still be the predecessor. No retrieval can
    # settle the order, so the explanation stays open.
    "order_not_established_within_clock_tolerance": True,
}
UNCERTAINTY = {
    "discriminated_by_provider_report": "provider_report_does_not_establish_causation_or_event_equivalence",
    "observed_candidates_excluded_by_provider_report": "absence_of_native_match_does_not_establish_independent_activity",
    "limited_by_reported_outcomes": "reported_failure_or_block_limits_but_does_not_exclude_association",
    "conflict_requires_reconciliation": "conflicting_provider_reports_require_reconciliation",
    "coverage_limited": "incomplete_retrieval_coverage_may_omit_candidates",
    "unresolved_native_fields_unavailable": "native_identity_fields_absent_for_some_candidates",
    "unresolved_without_source_native_verifier": "entity_and_time_proximity_is_not_identity",
    "awaiting_counterpart_retrieval": "counterpart_source_not_yet_queried",
    "counterpart_source_not_authorized": "counterpart_source_outside_authorized_scope",
    "order_not_established_within_clock_tolerance": "cross_source_clock_tolerance_prevents_ordering",
}
CLOCK_ANNOTATION_UNCERTAINTY = "cross_source_order_within_clock_tolerance"


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                     ensure_ascii=True, allow_nan=False).encode("ascii")).hexdigest()


# --------------------------------------------------------------------------
# Evidence prefix available at a decision
# --------------------------------------------------------------------------

def evidence_prefix(state, retrieval_count):
    """Observations and admitted records available after `retrieval_count` retrievals."""
    raw_observations = state["observations"]
    if type(retrieval_count) is not int or not 0 <= retrieval_count <= len(raw_observations):
        raise ValueError("Verification plan evidence prefix out of range")
    observations = [RetrievalObservation.model_validate(item) for item in raw_observations[:retrieval_count]]
    batches = state["qualified_evidence_batches"]
    used, records, raw_used = 0, [], []
    for observation in observations:
        if not observation.evidence_ids:
            continue
        if used >= len(batches):
            raise ValueError("Verification plan evidence batch missing")
        batch = QualifiedEvidenceBatch.model_validate(batches[used])
        if batch.case_id != state["investigation_id"]:
            raise ValueError("Verification plan evidence identity mismatch")
        if {record.evidence_id for record in batch.records} != set(observation.evidence_ids):
            raise ValueError("Verification plan evidence arrival mismatch")
        records.extend(batch.records)
        raw_used.append(batches[used])
        used += 1
    return observations, records, raw_used


# --------------------------------------------------------------------------
# Hypothesis ledger
# --------------------------------------------------------------------------

def _record_bases(record, kind, data):
    """Linkage bases the record can participate in (same rules as temporal_review)."""
    bases = set()
    _, accounts = _attributes(record, kind, data)
    if any(accounts):
        bases.update(basis for basis, (earlier, later, _, _) in BASES.items()
                     if basis.startswith("account_") and kind in (earlier, later))
    if kind in {"process", "network"} and data.get("image_entity") and data.get("device_entity"):
        bases.add("device_image")
    if (kind == "network" and data.get("protocol") == "tcp" and data.get("remote_port") in SERVICE_PORTS.values()
            and data.get("device_entity")):
        bases.add("device_service")
    if kind == "file" and data.get("request_protocol") in SERVICE_PORTS and data.get("device_entity"):
        bases.add("device_service")
    return bases


def _native_anchor(record, data, native_enabled):
    return (native_enabled and record.event_type in NATIVE_ADAPTERS
            and record.provenance.adapter_id == NATIVE_ADAPTERS[record.event_type]
            and bool(data.get("device_entity")) and bool(data.get("process_instance_entity")))


def _group_question(group):
    candidates = group["candidates"]
    hypotheses = [{"hypothesis": "observed_predecessor", "evidence_id": item["evidence_id"],
                   "status": CANDIDATE_STATUS[item["relationship"]]} for item in candidates]
    statuses = [item["status"] for item in hypotheses]
    matches = statuses.count("provider_reported_match")
    viable = statuses.count("viable_entity_time_only")
    distinct = statuses.count("provider_reported_distinct")
    conflict = "provider_reported_conflict" in statuses
    independent = "viable"
    if conflict or matches > 1:
        resolution = "conflict_requires_reconciliation"
    elif group["coverage_limited"]:
        resolution = "coverage_limited"
    elif matches == 1:
        resolution = "discriminated_by_provider_report"
        independent = "not_supported_by_provider_report"
    elif viable:
        resolution = ("unresolved_native_fields_unavailable"
                      if group["native_fields_in_authorized_bounded_read"]
                      else "unresolved_without_source_native_verifier")
    elif distinct:
        resolution = "observed_candidates_excluded_by_provider_report"
    else:
        resolution = "limited_by_reported_outcomes"
    hypotheses.append({"hypothesis": "independent_or_unobserved_activity", "evidence_id": None,
                       "status": independent})
    return {
        "question_id": f"{group['basis']}:{group['anchor_evidence_id']}",
        "origin": "admitted_comparison", "basis": group["basis"],
        "anchor_evidence_ids": [group["anchor_evidence_id"]], "anchor_count": 1,
        "hypotheses": hypotheses, "resolution": resolution, "decisive": RESOLUTIONS[resolution],
        "verifier": {"capability": None, "strength": None, "authorized": None, "queried": True},
        "worst_case_hypotheses_eliminated": 0,
        "semantic_limit": LIMITATIONS[group["basis"]], "uncertainty": UNCERTAINTY[resolution],
        "causation_established": False, "event_equivalence_established": False,
    }


def _prospective_questions(records, *, attempted, authorized, relevant, native_enabled, grouped_anchors):
    """Questions whose counterpart evidence source has not been queried yet."""
    pending = defaultdict(set)
    for record in records:
        kind = EVENT_KIND.get(record.event_type)
        if kind is None:
            continue
        data = parse_details(record.details)
        native = _native_anchor(record, data, native_enabled)
        bases = _record_bases(record, kind, data)
        if native:
            counterpart = "network_activity" if kind == "process" else "endpoint_processes"
            direction = "successor" if kind == "process" else "predecessor"
            if counterpart not in attempted and counterpart in relevant:
                pending[(NATIVE_BASIS, direction, counterpart, "source_native")].add(record.evidence_id)
            bases.discard("device_image")
        for basis in sorted(bases):
            earlier, later, _, _ = BASES[basis]
            for direction, other in (("predecessor", earlier), ("successor", later)):
                if kind != (later if direction == "predecessor" else earlier) or earlier == later:
                    continue
                counterpart = KIND_CAPABILITY[other]
                if (counterpart in attempted or counterpart not in relevant
                        or (basis, record.evidence_id) in grouped_anchors):
                    continue
                pending[(basis, direction, counterpart, "entity_and_time_only")].add(record.evidence_id)
    questions = []
    for (basis, direction, capability, strength), anchors in sorted(pending.items()):
        is_authorized = capability in authorized
        resolution = "awaiting_counterpart_retrieval" if is_authorized else "counterpart_source_not_authorized"
        status = "awaiting_counterpart_retrieval" if is_authorized else "counterpart_source_not_authorized"
        anchor_ids = sorted(anchors)
        questions.append({
            "question_id": f"prospective:{basis}:{direction}:{capability}",
            "origin": "unobserved_counterpart", "basis": basis,
            "anchor_evidence_ids": anchor_ids[:MAX_ANCHORS], "anchor_count": len(anchor_ids),
            "hypotheses": [
                {"hypothesis": "counterpart_" + direction, "evidence_id": None, "status": status},
                {"hypothesis": "independent_or_unobserved_activity", "evidence_id": None, "status": "viable"},
            ],
            "resolution": resolution, "decisive": RESOLUTIONS[resolution],
            "verifier": {"capability": capability, "strength": strength, "authorized": is_authorized,
                         "queried": False},
            # A native field partitions every reported candidate from the anchor
            # in the worst case. Entity and time proximity eliminates none.
            "worst_case_hypotheses_eliminated": len(anchor_ids) if strength == "source_native" and is_authorized else 0,
            "semantic_limit": LIMITATIONS.get(basis, LIMITATIONS[NATIVE_BASIS]),
            "uncertainty": UNCERTAINTY[resolution],
            "causation_established": False, "event_equivalence_established": False,
        })
    return questions


def _account_events(records):
    events = []
    for record in records:
        kind = EVENT_KIND.get(record.event_type)
        if kind is None:
            continue
        _, accounts = _attributes(record, kind, parse_details(record.details))
        for account in sorted({value for value in accounts if value}):
            events.append((account, kind, record))
    return events


def _clock_analysis(records):
    """Cross-source account pairs whose order falls inside clock tolerance.

    Returns (annotations, near_misses): annotations map an admitted group
    question to predecessors that precede the anchor only within tolerance;
    near misses are candidates recorded at or after the anchor within
    tolerance, which strict ordering would silently drop.
    """
    tolerance = timedelta(seconds=CLOCK_TOLERANCE_SECONDS)
    events = _account_events(records)
    annotations, near_misses, count = defaultdict(set), defaultdict(set), 0
    for basis, (earlier, later, _, _) in BASES.items():
        if not basis.startswith("account_"):
            continue
        for account, kind, anchor in events:
            if kind != later:
                continue
            for other_account, other_kind, candidate in events:
                if (other_kind != earlier or other_account != account
                        or candidate.source_system == anchor.source_system
                        or candidate.evidence_id == anchor.evidence_id):
                    continue
                delta = anchor.event_time - candidate.event_time
                if abs(delta) > tolerance:
                    continue
                if count >= MAX_CLOCK_PAIRS:
                    return annotations, near_misses, True
                count += 1
                key = (basis, anchor.evidence_id)
                (annotations if delta > timedelta(0) else near_misses)[key].add(candidate.evidence_id)
    return annotations, near_misses, False


def _clock_question(basis, anchor, candidates):
    resolution = "order_not_established_within_clock_tolerance"
    return {
        "question_id": f"clock_tolerance:{basis}:{anchor}",
        "origin": "clock_tolerance", "basis": basis,
        "anchor_evidence_ids": [anchor], "anchor_count": 1,
        "hypotheses": [{"hypothesis": "possible_predecessor_order_unestablished", "evidence_id": item,
                        "status": "order_not_established"} for item in sorted(candidates)]
        + [{"hypothesis": "independent_or_unobserved_activity", "evidence_id": None, "status": "viable"}],
        "resolution": resolution, "decisive": RESOLUTIONS[resolution],
        "verifier": {"capability": None, "strength": None, "authorized": None, "queried": True},
        "worst_case_hypotheses_eliminated": 0,
        "semantic_limit": LIMITATIONS[basis], "uncertainty": UNCERTAINTY[resolution],
        "clock_tolerance_evidence_ids": sorted(candidates),
        "causation_established": False, "event_equivalence_established": False,
    }


def build_ledger(state, retrieval_count, *, native_enabled, version=PLAN_VERSION):
    """Hypothesis ledger from the evidence available after `retrieval_count` retrievals."""
    plan = InvestigationPlan.model_validate(state["plan"])
    observations, records, _ = evidence_prefix(state, retrieval_count)
    authorized = frozenset(capability.value for capability in plan.authorized_capabilities)
    attempted = frozenset(item.capability.value for item in observations)
    coverage = [{"capability": item.capability.value, "outcome": item.outcome.value} for item in observations]
    incomplete = any(item.truncated or item.outcome.value == "unavailable" for item in observations)
    review = temporal_review(records, investigation_id=state["investigation_id"], incomplete=incomplete,
                             version=TEMPORAL_VERSION)
    readiness = verification_readiness({"investigation_id": state["investigation_id"], "temporal_review": review,
                                        "retrieval_coverage": coverage}, records,
                                       allowed_capabilities=authorized, native_enabled=native_enabled)
    questions = [_group_question(group) for group in readiness["groups"]]
    grouped = {(group["basis"], group["anchor_evidence_id"]) for group in readiness["groups"]}
    # device_image groups are folded into the native inventory by readiness.
    grouped.update(("device_image", anchor) for basis, anchor in list(grouped) if basis == NATIVE_BASIS)
    relevant = set()
    for objective in plan.objectives:
        relevant |= {capability.value for capability in OBJECTIVE_CAPABILITIES[objective]}
    questions.extend(_prospective_questions(records, attempted=attempted, authorized=authorized,
                                            relevant=relevant, native_enabled=native_enabled,
                                            grouped_anchors=grouped))
    clock_truncated = False
    if version not in SUPPORTED_PLAN_VERSIONS:
        raise ValueError("Unsupported verification plan version")
    if version != "1.0":
        annotations, near_misses, clock_truncated = _clock_analysis(records)
        for question in questions:
            anchor = question["anchor_evidence_ids"][0]
            question["clock_tolerance_evidence_ids"] = (
                sorted(annotations.get((question["basis"], anchor), ()))
                if question["origin"] == "admitted_comparison" else [])
        questions.extend(_clock_question(basis, anchor, candidates)
                         for (basis, anchor), candidates in sorted(near_misses.items()))
    questions.sort(key=lambda item: item["question_id"])
    truncated = len(questions) > MAX_QUESTIONS
    ledger = {"version": version, "retrieval_count": retrieval_count,
              "evidence_ids": sorted(record.evidence_id for record in records),
              "attempted_capabilities": sorted(attempted), "authorized_capabilities": sorted(authorized),
              "native_process_links": native_enabled,
              "coverage_limited": readiness["coverage_limited"] or clock_truncated,
              "questions": questions[:MAX_QUESTIONS], "questions_truncated": truncated,
              "conclusion_established": False, "requires_human_review": True, "action_executed": False}
    validate_ledger_semantics(ledger)
    return ledger, observations, records


# --------------------------------------------------------------------------
# Semantic validation and uncertainty preservation
# --------------------------------------------------------------------------

def validate_ledger_semantics(ledger):
    """Reject any ledger whose statuses claim more than the cited evidence supports."""
    admitted = set(ledger["evidence_ids"])
    if ledger.get("conclusion_established") is not False or ledger.get("action_executed") is not False \
            or ledger.get("requires_human_review") is not True:
        raise ValueError("Verification ledger safety state invalid")
    for question in ledger["questions"]:
        if question["causation_established"] is not False or question["event_equivalence_established"] is not False:
            raise ValueError("Verification ledger asserts causation or equivalence")
        resolution = question["resolution"]
        if resolution not in RESOLUTIONS or question["decisive"] is not RESOLUTIONS[resolution] \
                or question["uncertainty"] != UNCERTAINTY[resolution]:
            raise ValueError("Verification ledger resolution invalid")
        if not set(question["anchor_evidence_ids"]) <= admitted or not question["anchor_evidence_ids"]:
            raise ValueError("Verification ledger cites unavailable evidence")
        hypotheses = question["hypotheses"]
        statuses = [item["status"] for item in hypotheses]
        if any(status not in HYPOTHESIS_STATUSES for status in statuses):
            raise ValueError("Verification ledger hypothesis status invalid")
        cited = [item["evidence_id"] for item in hypotheses if item["evidence_id"] is not None]
        if not set(cited) <= admitted or len(cited) != len(set(cited)):
            raise ValueError("Verification ledger cites unavailable evidence")
        native_statuses = {"provider_reported_match", "provider_reported_distinct", "provider_reported_conflict"}
        if native_statuses & set(statuses) and question["basis"] != NATIVE_BASIS:
            raise ValueError("Provider-reported identity outside a native basis")
        independent = [item for item in hypotheses if item["hypothesis"] == "independent_or_unobserved_activity"]
        if len(independent) != 1:
            raise ValueError("Independent activity alternative must remain explicit")
        matches = statuses.count("provider_reported_match")
        if independent[0]["status"] == "not_supported_by_provider_report" and (
                matches != 1 or "provider_reported_conflict" in statuses or resolution != "discriminated_by_provider_report"):
            raise ValueError("Independent activity dismissed without a single native match")
        if independent[0]["status"] not in {"viable", "not_supported_by_provider_report"}:
            raise ValueError("Independent activity status invalid")
        if resolution == "discriminated_by_provider_report" and (matches != 1 or ledger["coverage_limited"]):
            raise ValueError("Discrimination claimed without a single native match on complete coverage")
        if ledger["coverage_limited"] and question["origin"] == "admitted_comparison" and resolution not in {
                "coverage_limited", "conflict_requires_reconciliation"}:
            raise ValueError("Incomplete coverage must remain explicit")
        if question["worst_case_hypotheses_eliminated"] and question["verifier"]["strength"] != "source_native":
            raise ValueError("Only a source-native verifier can eliminate hypotheses")
        if ledger.get("version", "1.0") != "1.0":
            clock = question.get("clock_tolerance_evidence_ids")
            if type(clock) is not list or not set(clock) <= admitted:
                raise ValueError("Clock tolerance annotation invalid")
            if ("order_not_established" in statuses) != (question["origin"] == "clock_tolerance"):
                raise ValueError("Order status outside a clock tolerance question")
        elif "clock_tolerance_evidence_ids" in question or question["origin"] == "clock_tolerance":
            raise ValueError("Clock tolerance outside its plan version")


# --------------------------------------------------------------------------
# Query valuation, selection and safe stopping
# --------------------------------------------------------------------------

def _rule_capability(state, observations_raw_batches, choices, investigation_id):
    if not observations_raw_batches:
        return None
    from investigation_reasoning_evidence import select_question_retrieval

    prefix = {"incident_family": state["incident_family"], "qualified_evidence_batches": observations_raw_batches}
    correlation = correlate_identity_and_alerts(observations_raw_batches, investigation_id=investigation_id)
    guided = select_question_retrieval(prefix, choices, investigation_id=investigation_id, correlation=correlation)
    return None if guided is None else choices[guided[0]]["capability"]


def _order(family, capability):
    domain = DOMAIN_ORDER.get(family, ())
    return (domain.index(capability) if capability in domain else len(domain), FALLBACK_ORDER.index(capability))


def run_plan_version(state):
    """The ledger version a run started with (new runs use the current version)."""
    entries = state.get("verification_plan") or []
    return entries[0].get("version") if entries and type(entries[0]) is dict else PLAN_VERSION


def plan_step(state, choices, *, native_enabled, version=None):
    """Deterministic selection or safe stop from the evidence available now."""
    if type(native_enabled) is not bool:
        raise ValueError("Native verification flag required")
    version = run_plan_version(state) if version is None else version
    plan = InvestigationPlan.model_validate(state["plan"])
    retrieval_count = len(state["observations"])
    ledger, observations, _ = build_ledger(state, retrieval_count, native_enabled=native_enabled, version=version)
    _, _, raw = evidence_prefix(state, retrieval_count)
    available = {}
    for index, choice in enumerate(choices):
        available.setdefault(choice["capability"], index)
    rule = _rule_capability(state, raw, choices, state["investigation_id"])
    values = {}
    for capability in sorted(available):
        native = sum(q["anchor_count"] for q in ledger["questions"]
                     if q["verifier"]["capability"] == capability and q["verifier"]["strength"] == "source_native"
                     and q["verifier"]["authorized"])
        linkage = sum(q["anchor_count"] for q in ledger["questions"]
                      if q["verifier"]["capability"] == capability
                      and q["verifier"]["strength"] == "entity_and_time_only" and q["verifier"]["authorized"])
        values[capability] = {"capability": capability, "source_native_questions": native,
                              "evidence_question": capability == rule, "linkage_questions": linkage}
    authorized = frozenset(capability.value for capability in plan.authorized_capabilities)
    attempted = set(ledger["attempted_capabilities"])
    if version not in ("1.0", "1.1"):
        # An empty source does not cover an objective; keep trying its other sources.
        attempted = {item.capability.value for item in observations if item.record_count > 0}
    uncovered = [objective.value for objective in plan.objectives
                 if {c.value for c in OBJECTIVE_CAPABILITIES[objective]} & authorized
                 and not {c.value for c in OBJECTIVE_CAPABILITIES[objective]} & attempted]
    coverage_choices = {capability for capability in available
                        if any(capability in {c.value for c in OBJECTIVE_CAPABILITIES[InvestigationObjective(obj)]}
                               for obj in uncovered)}

    def key(capability):
        item = values[capability]
        return (item["source_native_questions"], int(item["evidence_question"]), item["linkage_questions"])

    family = state["incident_family"]
    useful = [capability for capability in available if any(key(capability))]
    if useful:
        best = max(key(capability) for capability in useful)
        tied = sorted((c for c in useful if key(c) == best), key=lambda c: _order(family, c))
        basis = ("source_native_discrimination" if best[0] else "evidence_question" if best[1]
                 else "counterpart_linkage")
        score = best[0] if best[0] else 1 if best[1] else best[2]
    elif coverage_choices:
        tied = sorted(coverage_choices, key=lambda c: _order(family, c))
        basis, score = "objective_coverage", len(uncovered)
    else:
        tied, basis, score = [], None, 0

    unresolved = sorted(q["question_id"] for q in ledger["questions"] if q["decisive"])
    stop = None
    if not tied:
        if retrieval_count == 0:
            raise ValueError("Verification planner has no authorized starting retrieval")
        stop = "discrimination_exhausted" if unresolved else "sufficient_evidence"
        if version not in ("1.0", "1.1") and not ledger["evidence_ids"]:
            stop = "no_evidence_found"
    selected = tied[0] if tied else None
    snapshot = {
        "version": version, "retrieval_count": retrieval_count,
        "evidence_digest": _digest(ledger["evidence_ids"]), "evidence_count": len(ledger["evidence_ids"]),
        "native_process_links": native_enabled, "coverage_limited": ledger["coverage_limited"],
        "uncovered_objectives": uncovered,
        "question_summary": [{"question_id": q["question_id"], "resolution": q["resolution"],
                              "verifier_capability": q["verifier"]["capability"],
                              "verification_strength": q["verifier"]["strength"],
                              "anchor_count": q["anchor_count"]} for q in ledger["questions"]],
        "candidates": [values[capability] for capability in sorted(values)],
        "selected_capability": selected, "selection_basis": basis, "stop_reason": stop,
        "unresolved_question_count": len(unresolved),
    }
    trace = None
    choice_index = None
    if selected is not None:
        choice_index = available[selected]
        trace = {"decision_source": basis, "priority_score": score, "supporting_signals": [basis],
                 "candidate_count": len(choices), "highest_priority_candidate_count": len(tied),
                 "policy_version": TRACE_VERSION}
    return {"snapshot": snapshot, "choice_index": choice_index, "trace": trace, "stop_reason": stop,
            "ledger": ledger}


def validate_trace(trace, capability):
    """Structural check; the full basis is recomputed by validate_verification_plan."""
    count, highest, score = trace["candidate_count"], trace["highest_priority_candidate_count"], trace["priority_score"]
    if (type(trace["decision_source"]) is not str or trace["decision_source"] not in SELECTION_BASES
            or trace["supporting_signals"] != [trace["decision_source"]]
            or type(count) is not int or type(highest) is not int or not 1 <= highest <= count <= 42
            or type(score) is not int or score < 1 or type(capability) is not str):
        raise ValueError("Invalid verification-driven retrieval trace")


# --------------------------------------------------------------------------
# Decision-trace validation against evidence available at decision time
# --------------------------------------------------------------------------

def _choices_at(state, retrieval_count, plan):
    """Authorized, unattempted capabilities at a past decision (inventory shape)."""
    attempted = {RetrievalObservation.model_validate(item).capability.value
                 for item in state["observations"][:retrieval_count]}
    relevant = set()
    for objective in plan.objectives:
        relevant |= {c.value for c in OBJECTIVE_CAPABILITIES[objective]}
    capabilities = sorted(({c.value for c in plan.authorized_capabilities} & relevant) - attempted,
                          key=FALLBACK_ORDER.index)
    return [{"choice": index, "capability": capability} for index, capability in enumerate(capabilities)]


def _recompute(state, entry, plan):
    if type(entry) is not dict or type(entry.get("native_process_links")) is not bool \
            or type(entry.get("retrieval_count")) is not int or entry.get("version") not in SUPPORTED_PLAN_VERSIONS:
        raise ValueError("Invalid verification plan entry")
    count = entry["retrieval_count"]
    _, records, _ = evidence_prefix(state, count)
    endpoint = [r for r in records if r.event_type in NATIVE_ADAPTERS]
    if entry["native_process_links"] and endpoint and all(
            r.provenance.adapter_id == LEGACY_ADAPTERS[r.event_type] for r in endpoint):
        raise ValueError("Native verification claimed without native-capable evidence")
    prefix_state = {**state, "observations": state["observations"][:count]}
    recomputed = plan_step(prefix_state, _choices_at(state, count, plan),
                           native_enabled=entry["native_process_links"], version=entry["version"])
    snapshot = recomputed["snapshot"]
    # Candidate counts and tie counts depend on the inventory shape, not on
    # evidence; compare the evidence-dependent decision content exactly.
    if _digest(snapshot) != _digest(entry):
        raise ValueError("Verification decision does not match evidence available at decision time")
    return recomputed


def _same_trace(trace, recomputed):
    if trace is None or recomputed is None or any(
            trace[key] != recomputed[key] for key in
            ("decision_source", "priority_score", "supporting_signals", "highest_priority_candidate_count",
             "policy_version")):
        raise ValueError("Verification decision trace does not match its recomputed basis")


def validate_verification_plan(state, *, investigation_id):
    """Recompute every persisted planning snapshot from its evidence prefix."""
    if state.get("reasoning_policy") != POLICY:
        if "verification_plan" in state:
            raise ValueError("Verification plan outside its policy")
        return
    entries = state.get("verification_plan", [])
    decisions = state["decisions"]
    pending = state.get("selected_decision")
    if type(entries) is not list or len(entries) > 16:
        raise ValueError("Invalid verification plan history")
    if (decisions or pending) and not entries:
        raise ValueError("Verification-driven decisions lack a plan history")
    plan = InvestigationPlan.model_validate(state["plan"])
    selected = [entry for entry in entries if type(entry) is dict and entry.get("selected_capability") is not None]
    stops = [entry for entry in entries if type(entry) is dict and entry.get("stop_reason") is not None]
    if len(selected) + len(stops) != len(entries) or len(stops) > 1 or (stops and entries[-1] is not stops[0]):
        raise ValueError("Invalid verification plan sequence")
    if len({entry.get("version") for entry in entries}) > 1:
        raise ValueError("Verification plan version changed within a run")
    expected = [item["capability"] for item in decisions] + ([pending["capability"]] if pending else [])
    if [entry["selected_capability"] for entry in selected] != expected:
        raise ValueError("Verification plan does not match executed decisions")
    traces = [item.get("decision_trace") for item in decisions]
    if pending:
        traces.append(state.get("selected_decision_trace"))
    if any(type(trace) is not dict or trace.get("policy_version") != TRACE_VERSION for trace in traces):
        raise ValueError("Verification-driven decision lacks its trace")
    for index, entry in enumerate(entries):
        if entry.get("retrieval_count") != index:
            raise ValueError("Verification plan decision order mismatch")
        recomputed = _recompute(state, entry, plan)
        if entry["selected_capability"] is not None:
            _same_trace(traces[index], recomputed["trace"])
    if stops:
        if state.get("stop_reason") != stops[0]["stop_reason"] or stops[0]["stop_reason"] not in POLICY_STOPS:
            raise ValueError("Verification stop reason mismatch")
    elif state.get("stop_reason") in POLICY_STOPS:
        raise ValueError("Policy stop without its planning snapshot")


# --------------------------------------------------------------------------
# Report section: ledger, transitions, stop explanation
# --------------------------------------------------------------------------

def _transitions(previous, current, arrived_ids, after, capability):
    before = {q["question_id"]: q for q in previous["questions"]}
    now = {q["question_id"]: q for q in current["questions"]}
    changes = []
    for question_id in sorted(before.keys() | now.keys()):
        old, new = before.get(question_id), now.get(question_id)
        cited = set()
        for q in (old, new):
            if q is not None:
                cited.update(q["anchor_evidence_ids"])
                cited.update(h["evidence_id"] for h in q["hypotheses"] if h["evidence_id"])
        cause = sorted(cited & arrived_ids)
        if old is None:
            changes.append({"after_retrieval": after, "capability": capability, "question_id": question_id,
                            "change": "question_opened", "from": None, "to": new["resolution"],
                            "cited_new_evidence_ids": cause})
        elif new is None:
            changes.append({"after_retrieval": after, "capability": capability, "question_id": question_id,
                            "change": "superseded_by_admitted_comparison" if old["origin"] == "unobserved_counterpart"
                            else "question_closed", "from": old["resolution"], "to": None,
                            "cited_new_evidence_ids": cause})
        elif old["resolution"] != new["resolution"] or [h["status"] for h in old["hypotheses"]] != [
                h["status"] for h in new["hypotheses"]]:
            changes.append({"after_retrieval": after, "capability": capability, "question_id": question_id,
                            "change": "resolution_revised", "from": old["resolution"], "to": new["resolution"],
                            "cited_new_evidence_ids": cause})
    return changes


def verification_report(state, *, investigation_id):
    """Deterministic, evidence-bound report section; recomputed on every read."""
    validate_verification_plan(state, investigation_id=investigation_id)
    entries = state.get("verification_plan", [])
    native = entries[-1]["native_process_links"] if entries else False
    version = run_plan_version(state)
    observations = [RetrievalObservation.model_validate(item) for item in state["observations"]]
    ledgers = [build_ledger(state, count, native_enabled=(entries[count]["native_process_links"]
                                                          if count < len(entries) else native),
                            version=version)[0]
               for count in range(len(observations) + 1)]
    transitions = []
    for after in range(1, len(ledgers)):
        arrived = set(ledgers[after]["evidence_ids"]) - set(ledgers[after - 1]["evidence_ids"])
        transitions.extend(_transitions(ledgers[after - 1], ledgers[after], arrived, after,
                                        observations[after - 1].capability.value))
    final = ledgers[-1]
    plan = InvestigationPlan.model_validate(state["plan"])
    relevant = set()
    for objective in plan.objectives:
        relevant |= {c.value for c in OBJECTIVE_CAPABILITIES[objective]}
    remaining = sorted(({c.value for c in plan.authorized_capabilities} & relevant)
                       - set(final["attempted_capabilities"]))
    unresolved = [q for q in final["questions"] if q["decisive"]]
    out_of_scope = [q["question_id"] for q in final["questions"] if q["resolution"] == "counterpart_source_not_authorized"]
    stop = state["stop_reason"]
    policy_stop = bool(entries) and entries[-1]["stop_reason"] is not None
    explanation = {
        "stop_reason": stop, "planner_initiated": policy_stop,
        "remaining_authorized_capabilities": remaining,
        "unresolved_question_ids": [q["question_id"] for q in unresolved],
        "out_of_scope_question_ids": out_of_scope,
        "basis": ("no_remaining_authorized_retrieval_can_discriminate_open_explanations" if stop == "discrimination_exhausted"
                  else "bounded_verification_questions_answered_conclusion_not_established" if stop == "sufficient_evidence"
                  else "every_relevant_authorized_source_returned_no_records" if stop == "no_evidence_found"
                  else "mandatory_limit_or_failure_before_discrimination_completed"),
    }
    return {
        "version": REPORT_VERSION, "policy_version": TRACE_VERSION, "plan_version": version,
        "decision_history": entries, "hypothesis_ledger": final["questions"],
        "ledger_truncated": final["questions_truncated"], "coverage_limited": final["coverage_limited"],
        "transitions": transitions, "stop_explanation": explanation,
        "preserved_uncertainty": sorted({q["uncertainty"] for q in final["questions"]}
                                        | {"provider_report_does_not_establish_causation_or_event_equivalence"}
                                        | ({CLOCK_ANNOTATION_UNCERTAINTY} if any(
                                            q.get("clock_tolerance_evidence_ids") for q in final["questions"])
                                           else set())),
        "semantic_validation": "passed_at_each_decision_and_terminal_ledger",
        "model_contribution": "none_deterministic_policy",
        "conclusion_established": False, "causation_established": False,
        "requires_human_review": True, "action_executed": False,
    }


# --------------------------------------------------------------------------
# Shadow adviser boundary (never executed; for frozen evaluation only)
# --------------------------------------------------------------------------

def adviser_projection(snapshot):
    """Closed projection with source-native availability and no evidence identifiers."""
    return {
        "uncovered_objectives": list(snapshot["uncovered_objectives"]),
        "coverage_limited": snapshot["coverage_limited"],
        "questions": [{"resolution": q["resolution"], "verifier_capability": q["verifier_capability"],
                       "verification_strength": q["verification_strength"], "anchor_count": q["anchor_count"]}
                      for q in snapshot["question_summary"]],
        "candidates": [dict(item) for item in snapshot["candidates"]],
    }


def verify_adviser_proposal(snapshot, proposal):
    """A proposal is usable only if it names a candidate with positive discrimination value."""
    if type(proposal) is not dict or set(proposal) != {"capability"} or type(proposal["capability"]) is not str:
        return False
    candidate = next((item for item in snapshot["candidates"] if item["capability"] == proposal["capability"]), None)
    return candidate is not None and bool(candidate["source_native_questions"] or candidate["evidence_question"]
                                          or candidate["linkage_questions"])
