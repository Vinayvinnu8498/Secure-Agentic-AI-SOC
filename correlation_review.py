"""Read-time presentation of admitted, provisional correlation findings.

Possible mirrors are not proven event equivalences. Never merge provider counts,
remove evidence, or present mirror groups as independent incident counts.
"""
import json
from collections import defaultdict
from datetime import timezone

from investigation_correlation import SOURCE_NAMESPACE, correlate_identity_and_alerts
from safe_evidence import QualifiedEvidenceBatch


def build_correlation_review(batches, *, investigation_id):
    batches = tuple(QualifiedEvidenceBatch.model_validate(b) for b in batches)
    correlation = correlate_identity_and_alerts(batches, investigation_id=investigation_id)
    records = {r.evidence_id: r for batch in batches for r in batch.records}
    findings = correlation["authentication"]["findings"]
    candidates = defaultdict(list)
    singles = []

    # Only consider exact observed sequences with explicit account AND IP.
    # The same timestamps and entities are still not proof of shared native IDs.
    for index, finding in enumerate(findings):
        namespace = finding["source_namespace"]
        match = SOURCE_NAMESPACE.fullmatch(namespace)
        tenant = match.group(1) or match.group(2)
        signature = []
        for evidence_id in finding["supporting_evidence_ids"]:
            record = records[evidence_id]
            details = json.loads(record.details)
            ip = details.get("ip_entity")
            if not ip:
                signature = []
                break
            status = (details.get("status") or {}).get("errorCode") if match.group(1) else details.get("result_type")
            if type(status) is int:
                status = str(status)
            if type(status) is not str or not status.isascii() or not status.isdecimal():
                signature = []
                break
            signature.append((record.event_time.astimezone(timezone.utc).isoformat(), ip, str(int(status))))
        if signature:
            key = (tenant, finding["account_entity"], tuple(sorted(signature)))
            candidates[key].append(index)
        else:
            singles.append(index)

    groups = []
    for indices in candidates.values():
        namespaces = {findings[i]["source_namespace"] for i in indices}
        # Do not combine ambiguous multiple sequences from a single source.
        if len(indices) > 1 and len(namespaces) == len(indices):
            groups.append({"status": "possible_mirror", "finding_indices": sorted(indices),
                           "source_namespaces": sorted(namespaces), "equivalence_established": False})
        else:
            singles.extend(indices)
    groups.extend({"status": "source_specific", "finding_indices": [i],
                   "source_namespaces": [findings[i]["source_namespace"]],
                   "equivalence_established": False} for i in singles)
    groups.sort(key=lambda g: g["finding_indices"][0])

    # Group related alerts for display without removing any original relationship.
    by_evidence = {tuple(f["supporting_evidence_ids"]): i for i, f in enumerate(findings)}
    by_group = {i: n for n, group in enumerate(groups) for i in group["finding_indices"]}
    related = defaultdict(list)
    for index, relationship in enumerate(correlation["cross_source_relationships"]):
        finding_index = by_evidence[tuple(relationship["authentication_evidence_ids"])]
        related[(by_group[finding_index], relationship["alert_evidence_id"])].append(index)
    relationship_groups = [
        {"authentication_group_index": group, "alert_evidence_id": alert,
         "relationship_indices": indices, "independent_incident_established": False}
        for (group, alert), indices in sorted(related.items())
    ]
    return {"correlation": correlation, "mirror_reconciliation": {
        "version": "1.0", "authentication_groups": groups,
        "relationship_groups": relationship_groups,
        "provider_counts_combined": False, "event_equivalence_established": False,
        "all_source_findings_retained": True,
    }, "analysis_status": "unverified", "requires_human_review": True,
        "action_executed": False}
