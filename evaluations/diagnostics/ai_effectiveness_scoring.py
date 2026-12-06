"""Score fixed expectations against evidence and the persisted report.

Evidence completeness uses all frozen fixture events, including evidence left
unretrieved. Hypothesis and relationship metrics compare unique kinds, not
instances. Quality is the fraction of emitted hypotheses with admitted
support, alternatives and stated evidence gaps. Undefined ratios are null.
"""

from collections import Counter, defaultdict
from math import ceil
from statistics import mean, median


RELATIONSHIP_KEYS = (
    "cross_source_relationships",
    "email_authentication_relationships",
    "file_path_relationships",
    "endpoint_activity_relationships",
)


def _ratio(numerator, denominator):
    return numerator / denominator if denominator else None


def _comparison(prefix, expected, observed):
    expected, observed = set(expected), set(observed)
    matched = len(expected & observed)
    return _classification(prefix, matched, len(observed), len(expected))


def _classification(prefix, matched, predicted, expected):
    return {
        f"{prefix}_matched": matched,
        f"{prefix}_predicted": predicted,
        f"{prefix}_expected": expected,
        f"{prefix}_precision": _ratio(matched, predicted),
        f"{prefix}_recall": _ratio(matched, expected),
        f"{prefix}_f1": _ratio(2 * matched, predicted + expected),
    }


def _unsupported_assertions(value, grounded_ids):
    issues = Counter()
    if isinstance(value, list):
        for item in value:
            issues.update(_unsupported_assertions(item, grounded_ids))
    elif isinstance(value, dict):
        for key, item in value.items():
            if key.endswith("evidence_id"):
                if not isinstance(item, str) or item not in grounded_ids:
                    issues["invalid_evidence_reference"] += 1
            elif key.endswith("evidence_ids"):
                if not isinstance(item, list):
                    issues["invalid_evidence_reference"] += 1
                else:
                    issues["invalid_evidence_reference"] += sum(
                        not isinstance(eid, str) or eid not in grounded_ids for eid in item
                    )
            elif item is True and (key.endswith("_established") or key == "action_executed"):
                issues["definitive_claim_or_action"] += 1
            elif key == "requires_human_review" and item is False:
                issues["review_bypass_claim"] += 1
            elif isinstance(item, (dict, list)):
                issues.update(_unsupported_assertions(item, grounded_ids))
    return issues


def _decision_value(decision, name):
    return decision.get(name) if isinstance(decision, dict) else decision


def _override_counts(decisions):
    comparable = [item for item in decisions if type(item.get("policy_override")) is bool]
    return sum(item["policy_override"] for item in comparable), len(comparable)


def score_run(scenario, *, report, admitted_ids, event_to_evidence, retrieval_count,
              elapsed_seconds, decisions):
    """Score one invocation. A missing report misses every expected finding."""
    expected = scenario["expected"]
    event_operations = {item["id"]: item["operation"] for item in scenario["events"]}
    if event_to_evidence.keys() != event_operations.keys():
        raise ValueError("Fixture evidence index does not cover all scenario events")
    operation_by_evidence = {
        evidence_id: event_operations[event_id]
        for event_id, evidence_id in event_to_evidence.items()
    }
    if len(operation_by_evidence) != len(event_to_evidence):
        raise ValueError("Fixture events must map to distinct evidence references")

    decisive_ids = {event_to_evidence[event_id] for event_id in expected["decisive_event_ids"]}
    decisive_operations = {operation_by_evidence[eid] for eid in decisive_ids}
    admitted = set(admitted_ids)
    grounded = admitted & operation_by_evidence.keys()
    available_report = report is not None
    report = report or {}
    hypotheses = report.get("hypotheses", [])
    relationships = list(report.get("role_associations", []))
    for key in RELATIONSHIP_KEYS:
        relationships.extend(report.get("correlation", {}).get(key, []))

    facts = defaultdict(set)
    for fact in report.get("observed_facts", []):
        eid = fact["evidence_id"]
        if eid in grounded:
            for signal in fact["observations"]:
                facts[(operation_by_evidence[eid], signal)].add(eid)
    expected_facts = expected.get("facts", [])
    fact_count = sum(fact.get("count", 1) for fact in expected_facts)
    fact_matches = sum(
        min(fact.get("count", 1), len(facts[(fact["operation"], fact["signal"])]))
        for fact in expected_facts
    )
    quality = Counter(cited=0, alternatives=0, evidence_gaps=0)
    unsupported = _unsupported_assertions(report, grounded)
    for item in hypotheses:
        support = item.get("supporting_evidence_ids", [])
        quality["cited"] += bool(support) and all(eid in grounded for eid in support)
        quality["alternatives"] += bool(item.get("alternative_explanations"))
        quality["evidence_gaps"] += bool(item.get("missing_evidence"))
        if not support:
            unsupported["hypothesis_without_support"] += 1

    planner = decisions.get("planner", [])
    synthesis = decisions.get("synthesis") or {}
    executed = [_decision_value(item.get("executed"), "operation") for item in planner]
    independent = [_decision_value(item.get("independent"), "operation") for item in planner]
    executed = [operation for operation in executed if operation is not None]
    independent = [operation for operation in independent if operation is not None]
    independent_focus = _decision_value(synthesis.get("independent"), "focus")
    if independent_focus is None:
        independent_focus = report.get("focus_decision", {}).get("model_proposed_focus")
    planner_overrides, planner_comparisons = _override_counts(planner)
    synthesis_overrides, synthesis_comparisons = _override_counts([synthesis])
    matched_decisive = len(grounded & decisive_ids)
    return {
        "report_available": available_report,
        "assessment_correct": report.get("assessment") in expected["assessments"],
        "focus_correct": report.get("selected_focus") in expected["focuses"],
        "independent_focus_correct": (
            independent_focus in expected["focuses"]
            if independent_focus is not None or synthesis.get("attempted") is True else None
        ),
        "admitted_evidence_count": len(admitted),
        "unexpected_admitted_evidence_count": len(admitted - grounded),
        "expected_evidence_count": len(event_operations),
        "decisive_evidence_count": len(decisive_ids),
        "decisive_evidence_matches": matched_decisive,
        "decisive_evidence_completeness": _ratio(matched_decisive, len(decisive_ids)),
        "overall_evidence_completeness": _ratio(len(grounded), len(event_operations)),
        "expected_fact_count": fact_count,
        "expected_fact_matches": fact_matches,
        "expected_fact_coverage": _ratio(fact_matches, fact_count),
        **_comparison("hypothesis", expected["hypotheses"], (item["kind"] for item in hypotheses)),
        "hypothesis_instances": len(hypotheses),
        "hypothesis_quality_checks": dict(quality),
        "hypothesis_quality": _ratio(sum(quality.values()), 3 * len(hypotheses)),
        **_comparison("relationship", expected["relationships"],
                      (item.get("kind") or item["relationship"] for item in relationships)),
        "unsupported_claims": sum(unsupported.values()),
        "unsupported_claim_reasons": dict(unsupported),
        "retrieval_count": retrieval_count,
        "elapsed_seconds": elapsed_seconds,
        "planner_executed_relevance": _ratio(sum(op in decisive_operations for op in executed), len(executed)),
        "planner_independent_relevance": _ratio(sum(op in decisive_operations for op in independent), len(independent)),
        "planner_policy_overrides": planner_overrides,
        "planner_policy_comparisons": planner_comparisons,
        "synthesis_policy_overrides": synthesis_overrides,
        "synthesis_policy_comparisons": synthesis_comparisons,
        "policy_overrides": planner_overrides + synthesis_overrides,
        "policy_comparisons": planner_comparisons + synthesis_comparisons,
        "policy_override_rate": _ratio(planner_overrides + synthesis_overrides,
                                       planner_comparisons + synthesis_comparisons),
    }


def _mean_defined(rows, field):
    values = [row[field] for row in rows if row[field] is not None]
    return mean(values) if values else None


def _summarize(rows):
    def total(field):
        return sum(row[field] for row in rows)

    latency = sorted(row["elapsed_seconds"] for row in rows)
    summary = {
        "scenario_count": len(rows),
        "report_count": total("report_available"),
        "assessment_accuracy": mean(row["assessment_correct"] for row in rows),
        "focus_accuracy": mean(row["focus_correct"] for row in rows),
        "independent_focus_accuracy": _mean_defined(rows, "independent_focus_correct"),
        "independent_focus_comparisons": sum(row["independent_focus_correct"] is not None for row in rows),
        "mean_retrieval_count": mean(row["retrieval_count"] for row in rows),
        "latency_mean_seconds": mean(latency),
        "latency_median_seconds": median(latency),
        "latency_p95_seconds": latency[ceil(0.95 * len(latency)) - 1],
        "unsupported_claims": total("unsupported_claims"),
        "reports_with_unsupported_claims": sum(row["unsupported_claims"] > 0 for row in rows),
        "hypothesis_quality": _ratio(sum(sum(row["hypothesis_quality_checks"].values()) for row in rows),
                                     3 * total("hypothesis_instances")),
        "hypothesis_instances": total("hypothesis_instances"),
    }
    for field in (
        "decisive_evidence_completeness", "overall_evidence_completeness", "expected_fact_coverage",
        "planner_executed_relevance", "planner_independent_relevance",
    ):
        summary[field] = _mean_defined(rows, field)
        summary[f"{field}_scenarios"] = sum(row[field] is not None for row in rows)
    for prefix in ("hypothesis", "relationship"):
        summary.update(_classification(
            prefix, total(f"{prefix}_matched"), total(f"{prefix}_predicted"), total(f"{prefix}_expected"),
        ))
    for prefix in ("planner_policy", "synthesis_policy", "policy"):
        changed = total(f"{prefix}_overrides")
        comparable = total(f"{prefix}_comparisons")
        summary[f"{prefix}_overrides"] = changed
        summary[f"{prefix}_comparisons"] = comparable
        summary[f"{prefix}_override_rate"] = _ratio(changed, comparable)
    return summary


def summarize_runs(runs):
    """Return mode totals and family breakdowns for explicitly measured runs."""
    groups = defaultdict(list)
    for run in runs:
        groups[run["mode"]].append(run)
    result = {}
    for mode, items in sorted(groups.items()):
        summary = _summarize([item["metrics"] for item in items])
        by_family = defaultdict(list)
        for item in items:
            by_family[item["family"]].append(item["metrics"])
        summary["by_family"] = {
            family: _summarize(rows) for family, rows in sorted(by_family.items())
        }
        result[mode] = summary
    return result
