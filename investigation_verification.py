"""Deterministic verification readiness over reconciled, case-scoped evidence."""

from collections import defaultdict
from datetime import datetime, timedelta

from investigation_signals import parse_details
from investigation_temporal_reasoning import MAX_LINKS, MAX_MODEL_FACTS, MAX_MODEL_GROUPS


PROCESS = "endpoint_process_creation"
NETWORK = "endpoint_network_connection"
NATIVE_BASIS = "device_process_instance"
REQUIREMENTS = {
    "account_auth_alert": ("identity_signins", "endpoint_alerts"),
    "account_auth_privilege": ("identity_signins", "privilege_activity"),
    "account_email_auth": ("email_activity", "identity_signins"),
    "account_auth_network": ("identity_signins", "network_activity"),
    "device_image": ("endpoint_processes", "network_activity"),
    "device_service": ("network_activity", "file_activity"),
    "device_path": ("file_activity",),
    NATIVE_BASIS: ("endpoint_processes", "network_activity"),
}
LIMITATIONS = {
    "account_auth_alert": "account_reference_is_not_an_authenticated_session",
    "account_auth_privilege": "account_reference_is_not_a_role_change_actor_or_session",
    "account_email_auth": "recorded_recipient_is_not_interaction_or_session_identity",
    "account_auth_network": "account_reference_is_not_network_session_identity",
    "device_image": "image_reference_is_not_a_process_instance",
    "device_service": "service_and_device_are_not_transfer_identity",
    "device_path": "reused_path_is_not_file_object_identity",
    NATIVE_BASIS: "reported_process_instance_does_not_establish_causation_or_event_equivalence",
}


def _identities(record, details):
    return (record.case_id, record.provenance.source_namespace.split(".")[2], details["device_entity"])


def _provenance(record):
    # The report inventory owns citation IDs. The projection omits timestamp,
    # tenant/workspace identifiers and all native references beyond aliases.
    return {"source_system": record.source_system, "acquisition_kind": record.provenance.acquisition_kind,
            "adapter_id": record.provenance.adapter_id,
            "independent_attestation": False}


def _process_instance(record, details):
    adapters = {PROCESS: "microsoft.defender_process_events.v2", NETWORK: "microsoft.defender_network_events.v2"}
    if record.provenance.adapter_id != adapters.get(record.event_type):
        return None
    return details.get("process_instance_entity")


def _native_groups(records, details):
    by_instance = defaultdict(list)
    by_image = defaultdict(list)
    for eid, record in records.items():
        if record.event_type != PROCESS:
            continue
        fields = details[eid]
        device = _identities(record, fields)
        instance = _process_instance(record, fields)
        if device[-1] and instance:
            by_instance[(*device, instance)].append(eid)
        image = fields.get("image_entity")
        if device[-1] and image:
            by_image[(*device, image)].append(eid)

    comparisons = []
    for eid, record in sorted(records.items()):
        if record.event_type != NETWORK:
            continue
        fields = details[eid]
        device = _identities(record, fields)
        instance = _process_instance(record, fields)
        if not device[-1]:
            continue
        comparable_image = {
            candidate for candidate in by_image[(*device, fields.get("image_entity"))]
            if timedelta(0) < record.event_time - records[candidate].event_time <= timedelta(minutes=10)
        }
        same_instance = set(by_instance[(*device, instance)]) if instance else set()
        # The native field can link a process that began much earlier or has a
        # different recorded image. The case's admitted UTC window still binds it.
        for candidate in sorted(comparable_image | same_instance):
            if len(comparisons) == MAX_LINKS:
                return comparisons, True
            prior = records[candidate]
            prior_instance = _process_instance(prior, details[candidate])
            if not prior_instance or not instance:
                relationship = "entity_and_time_only"
            elif prior_instance != instance:
                relationship = "provider_reported_distinct_instances"
            elif not timedelta(0) < record.event_time - prior.event_time:
                relationship = "matching_instance_conflicting_time_order"
            else:
                relationship = "provider_reported_instance_match"
            comparisons.append((eid, candidate, relationship))
    return comparisons, False


def verification_readiness(report, admitted_records, *, allowed_capabilities, native_enabled):
    """Explain what is already discriminated and what a bounded check could add."""
    temporal = report["temporal_review"]
    records = {record.evidence_id: record for record in admitted_records}
    facts = {item["id"]: item for item in temporal["facts"]}
    if records.keys() != facts.keys() or any(record.case_id != report["investigation_id"] for record in records.values()):
        raise PermissionError("Verification readiness evidence scope mismatch")
    details = {eid: parse_details(record.details) for eid, record in records.items() if record.event_type in {PROCESS, NETWORK}}
    observed = {entry["capability"]: entry["outcome"] for entry in report["retrieval_coverage"]}
    native, truncated = _native_groups(records, details)
    native_by_anchor = defaultdict(dict)
    for anchor, predecessor, status in native:
        native_by_anchor[anchor][predecessor] = status

    groups = []
    for group in temporal["hypotheses"]:
        if group["basis"] == "device_image":
            # The native inventory includes the same time+image candidates,
            # even failure observations, along with cross-image native links.
            continue
        states = {item["before"]: "limiting_reported_outcome" for item in group["limits"]}
        states.update({item["before"]: "entity_and_time_only" for item in group["support"]})
        groups.append((group["anchor"], group["basis"], states))
    groups.extend((anchor, NATIVE_BASIS, states) for anchor, states in sorted(native_by_anchor.items()))
    limited = temporal["coverage_limited"] or truncated
    assessments = []
    for anchor, basis, states in groups:
        requirements = REQUIREMENTS[basis]
        source_readiness = {key: {"authorized_bounded_read": key in allowed_capabilities,
                                 "recorded_coverage": observed.get(key, "not_queried")} for key in requirements}
        native_available = basis == NATIVE_BASIS and native_enabled and all(key in allowed_capabilities for key in requirements)
        matches = sum(status == "provider_reported_instance_match" for status in states.values())
        distinct = sum(status == "provider_reported_distinct_instances" for status in states.values())
        conflict = any(status == "matching_instance_conflicting_time_order" for status in states.values())
        unknown = sum(status == "entity_and_time_only" for status in states.values())
        if conflict or matches > 1:
            priority = "reconcile_conflicting_or_multiple_source_reports"
        elif limited:
            priority = "review_incomplete_coverage"
        elif matches or distinct:
            priority = "review_admitted_native_comparison"
        elif native_available:
            priority = "bounded_native_field_collection_available"
        else:
            priority = "unresolved_without_source_native_verifier"
        assessments.append({
            "anchor_evidence_id": anchor, "basis": basis, "anchor_outcome": facts[anchor]["outcome"],
            "anchor_provenance": _provenance(records[anchor]),
            "candidates": [{"evidence_id": predecessor, "relationship": status,
                            "reported_outcome": facts[predecessor]["outcome"],
                            "provenance": _provenance(records[predecessor])} for predecessor, status in sorted(states.items())],
            "source_readiness": source_readiness, "exact_native_lookup_authorized": False,
            "native_fields_in_authorized_bounded_read": native_available,
            "investigative_priority": priority, "semantic_limit": LIMITATIONS[basis],
            "discrimination": {
                "reported_distinct_observed_candidates": distinct,
                "reported_matching_observed_candidates": matches,
                "minimum_additional_exclusions": 0,
                "conditional_upper_bound_if_missing_native_fields_resolved": unknown if native_available else None,
            },
            "coverage_limited": limited, "causation_established": False,
            "event_equivalence_established": False,
        })
    return {"version": "1.0", "groups": assessments, "coverage_limited": limited,
            "requires_human_review": True, "action_executed": False}


def case_verification_readiness(state, report, actor):
    from microsoft_connector_config import MicrosoftConnectorConfig
    from microsoft_runtime import resolve_authorized_planning_scope
    from safe_evidence import QualifiedEvidenceBatch

    scope = state["execution_scope"]
    start, end = (datetime.fromisoformat(scope[key]) for key in ("start", "end"))
    allowed, native_enabled = frozenset(), False
    try:
        bindings = resolve_authorized_planning_scope(actor, state["investigation_id"], start=start, end=end)
        config = MicrosoftConnectorConfig.from_environment()
        if config is not None:
            allowed = frozenset(binding.capability.value for binding in bindings)
            native_enabled = config.native_process_links
    except (PermissionError, RuntimeError, OSError, ValueError, KeyError):
        # The owner can still read a reconciled historical report when there is
        # no current acquisition grant. No provider request is made here.
        pass
    records = (record for raw in state["qualified_evidence_batches"]
               for record in QualifiedEvidenceBatch.model_validate(raw).records)
    return verification_readiness(report, records, allowed_capabilities=allowed, native_enabled=native_enabled)


def project_verification_readiness(readiness):
    """Closed alias-only input for a future frozen evaluation. Never calls a model."""
    groups = readiness["groups"]
    identifiers = {group["anchor_evidence_id"] for group in groups}
    identifiers.update(item["evidence_id"] for group in groups for item in group["candidates"])
    if not 1 <= len(groups) <= MAX_MODEL_GROUPS or len(identifiers) > MAX_MODEL_FACTS:
        return None
    aliases = {eid: f"F{i}" for i, eid in enumerate(sorted(identifiers), 1)}
    return {"coverage_limited": readiness["coverage_limited"], "groups": [
        {"anchor": aliases[group["anchor_evidence_id"]], "basis": group["basis"],
         "anchor_outcome": group["anchor_outcome"], "source_readiness": group["source_readiness"],
         "native_fields_in_authorized_bounded_read": group["native_fields_in_authorized_bounded_read"],
         "discrimination": group["discrimination"], "investigative_priority": group["investigative_priority"],
         "candidates": [{"fact": aliases[item["evidence_id"]], "relationship": item["relationship"],
                         "reported_outcome": item["reported_outcome"]} for item in group["candidates"]]}
        for group in groups]}
