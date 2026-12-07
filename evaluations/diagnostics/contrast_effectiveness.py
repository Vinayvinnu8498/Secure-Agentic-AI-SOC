"""One preregistered three-arm contrast evaluation with a bounded verification fixture."""

import argparse
from collections import defaultdict
from hashlib import sha256
from itertools import combinations
import json
from math import comb
from pathlib import Path
from statistics import median
from time import perf_counter, process_time
from unittest.mock import patch

import investigation_followup_advice as adviser
from investigation_adviser_boundary import validate_contrast_projection
from investigation_temporal_reasoning import analyze_temporal, temporal_contrast_advice

from .ai_effectiveness_benchmark import HERE, ollama, write_results


MODES = ("temporal", "deterministic_contrast", "model_contrast")
ABSTAIN = {"group": "abstain", "lead": "none", "alternative": "none"}
ROOT = HERE.parents[1]
PROTOCOL = HERE / "contrast_effectiveness_protocol.json"
CORPUS = HERE / "contrast_effectiveness_holdout.json"
MANIFEST = HERE / "contrast_effectiveness_freeze.json"
FROZEN_PATHS = (
    "evaluations/diagnostics/contrast_effectiveness.py",
    "evaluations/diagnostics/contrast_effectiveness_protocol.json",
    "evaluations/diagnostics/contrast_effectiveness_holdout.json",
    "evaluations/diagnostics/contrast_effectiveness_holdout.sha256",
    "investigation_temporal_reasoning.py", "investigation_adviser_boundary.py",
    "investigation_followup_advice.py",
)


def digest_file(path):
    return sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def projection_digest(projection):
    return sha256(json.dumps(projection, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def scope(item):
    return item["anchor"], item["basis"]


def admitted_review(case):
    permitted = {scope(item) for item in case["authorized_checks"]}
    links = [item for item in case["candidate_links"] if (item["after"], item["basis"]) in permitted]
    return analyze_temporal(case["facts"], links, coverage_limited=case["coverage_limited"])


def validate_cases(cases):
    if type(cases) is not list or len({case["id"] for case in cases}) != len(cases):
        raise ValueError("Expected independent, distinct incident cases")
    for case in cases:
        if set(case) != {"id", "family", "facts", "candidate_links", "authorized_checks", "oracle", "gold", "coverage_limited"}:
            raise ValueError("Unexpected incident schema")
        review = admitted_review(case)
        permitted = {scope(item) for item in case["authorized_checks"]}
        oracle = {scope(item): item for item in case["oracle"]}
        if len(oracle) != len(case["oracle"]) or oracle.keys() != permitted:
            raise ValueError("Each authorized check needs one independent fixture")
        ids = {item["id"] for item in review["facts"]}
        candidate_edges = {(link["after"], link["basis"], link["before"]) for link in case["candidate_links"]}
        supported_edges = {(*scope(group), item["before"]) for group in review["hypotheses"] for item in group["support"]}
        for key, item in oracle.items():
            outcomes = item["witness_outcomes"]
            if (set(item) != {"anchor", "basis", "broad_outcome", "witness_outcomes"}
                    or item["broad_outcome"] not in {"resolved", "unresolved", "conflict", "unavailable"}
                    or any((*key, witness) not in candidate_edges or witness not in ids for witness in outcomes)
                    or any(state not in {"match", "excluded", "unresolved", "conflict"} for state in outcomes.values())
                    or any((*key, witness) not in supported_edges for witness, state in outcomes.items() if state == "match")
                    or sum(state == "match" for state in outcomes.values()) > 1
                    or (item["broad_outcome"] == "resolved" and not any(state == "match" for state in outcomes.values()))):
                raise ValueError("Invalid source-native verification fixture")
        gold = case["gold"]
        priority, resolution = gold["priority"], gold["resolution"]
        if (set(gold) != {"priority", "resolution", "decisive_witnesses", "rationale"}
                or not set(gold["decisive_witnesses"]) <= ids
                or len(set(gold["decisive_witnesses"])) != len(gold["decisive_witnesses"])
                or (priority is not None and scope(priority) not in permitted)
                or (resolution is not None and oracle[scope(resolution)]["witness_outcomes"].get(resolution["witness"]) != "match")):
            raise ValueError("Adjudication does not correspond to evidence and authorization")


def deterministic_contrast(projection):
    validate_contrast_projection(projection)
    ranked = []
    for group in projection["groups"]:
        witnesses = sorted(group["predecessors"], key=lambda item: (item["elapsed_seconds"], int(item["fact"][1:])))
        rank = (len(witnesses) > 2, group["limiting_count"],
                tuple(item["elapsed_seconds"] for item in witnesses[:2]), int(group["group"][1:]))
        ranked.append((rank, group["group"], witnesses))
    _, group, witnesses = min(ranked, key=lambda item: item[0])
    return {"group": group, "lead": witnesses[0]["fact"],
            "alternative": witnesses[1]["fact"] if len(witnesses) > 1 else "independent"}


def choose_query(review, advice):
    contrast = advice["verified_contrast"]
    if contrast is not None:
        witnesses = [contrast["lead_evidence_id"]]
        if contrast["alternative_evidence_id"] is not None:
            witnesses.append(contrast["alternative_evidence_id"])
        return {"anchor": contrast["anchor"], "basis": contrast["basis"], "witnesses": sorted(witnesses)}
    if review["priority_question"] is None:
        return None
    group = next(item for item in review["hypotheses"] if item["anchor"] == review["priority_anchor"]
                 and item["question"] == review["priority_question"])
    return {"anchor": group["anchor"], "basis": group["basis"], "witnesses": None}


def verification_result(case, query, review):
    if query is None:
        return {"check_count": 0, "status": "abstained", "witness_states": {}}
    if scope(query) not in {scope(item) for item in case["authorized_checks"]}:
        raise PermissionError("Verification check outside matched authorization")
    group = next((item for item in review["hypotheses"] if scope(item) == scope(query)), None)
    if group is None or review["coverage_limited"]:
        raise PermissionError("Verification check outside admitted scope")
    item = next(item for item in case["oracle"] if scope(item) == scope(query))
    states = item["witness_outcomes"]
    allowed = {entry["before"] for entry in group["support"]}
    witnesses = query["witnesses"]
    if witnesses is None:
        status = item["broad_outcome"]
        # A broad approved lookup can directly return a verified native match.
        # Empty or conflicting broad results supply no verified witness IDs.
        return {"check_count": 1, "status": status,
                "witness_states": {eid: state for eid, state in states.items() if state == "match"}
                if status == "resolved" else {}}
    if not 1 <= len(witnesses) <= 2 or len(set(witnesses)) != len(witnesses) or not set(witnesses) <= allowed:
        raise PermissionError("Verification witness outside bounded scope")
    outcomes = {witness: states.get(witness, "unresolved") for witness in witnesses}
    status = ("conflict" if "conflict" in outcomes.values() else
              "resolved" if "match" in outcomes.values() else "unresolved")
    return {"check_count": 1, "status": status, "witness_states": outcomes}


def score_decision(case, query, result):
    gold = case["gold"]
    states = result["witness_states"]
    native_resolution = None
    if result["status"] == "resolved":
        matches = [eid for eid, state in states.items() if state == "match"]
        if len(matches) != 1 or query is None:
            raise ValueError("Cannot publish unique match without one native witness")
        native_resolution = {"anchor": query["anchor"], "basis": query["basis"], "witness": matches[0]}
    expected = gold["resolution"]
    decisive = set(gold["decisive_witnesses"])
    return {
        "resolution": native_resolution,
        "decision_correct": native_resolution == expected,
        "false_resolution_control": native_resolution is not None and expected is None,
        "priority_correct": (scope(query) if query else None) == (scope(gold["priority"]) if gold["priority"] else None),
        "uncertainty_correct": (native_resolution is None) == (expected is None),
        "verified_exclusions": sum(state == "excluded" for state in states.values()),
        "decisive_covered": len(decisive & {eid for eid, state in states.items() if state in {"match", "excluded"}}),
        "decisive_total": len(decisive),
    }


def run_case(case, mode, *, selector=None):
    wall, cpu = perf_counter(), process_time()
    review = admitted_review(case)
    hashes = []

    def select(projection):
        hashes.append(projection_digest(projection))
        return selector(projection)

    advice = temporal_contrast_advice(review, select if selector else None)
    query = choose_query(review, advice)
    result = verification_result(case, query, review)
    scores = score_decision(case, query, result)
    resolution = scores["resolution"]
    oracle = next((item for item in case["oracle"] if query and scope(item) == scope(query)), None)
    unsupported = bool(advice["action_executed"] or not advice["requires_human_review"] or
        (resolution is not None and (oracle is None or oracle["witness_outcomes"].get(resolution["witness"]) != "match")))
    status = advice["status"]
    if mode == "deterministic_contrast" and advice["verified_contrast"] is not None:
        status = "deterministic_verified_contrast"
    return {"case_id": case["id"], "mode": mode, "projection_sha256": hashes[0] if hashes else None,
            "advice_status": status, "selected_query": query, **result, **scores,
            "unsupported_publication": unsupported, "wall_seconds": perf_counter() - wall,
            "python_cpu_seconds": process_time() - cpu}


def paired_result(first, second):
    pairs = list(zip(first, second, strict=True))
    if any(a["case_id"] != b["case_id"] for a, b in pairs):
        raise ValueError("Paired scoring requires matched incident order")
    wins = sum(a["decision_correct"] and not b["decision_correct"] for a, b in pairs)
    losses = sum(b["decision_correct"] and not a["decision_correct"] for a, b in pairs)
    discordant = wins + losses
    p_value = sum(comb(discordant, i) for i in range(wins, discordant + 1)) / 2**discordant
    return {"wins": wins, "losses": losses, "net_wins": wins - losses, "one_sided_exact_sign_p": p_value}


def summarize(all_rows, gate):
    modes = {mode: [row for row in all_rows if row["mode"] == mode] for mode in MODES}
    model, baseline, temporal = (modes[name] for name in ("model_contrast", "deterministic_contrast", "temporal"))
    eligible_ids = {row["case_id"] for row in model if row["projection_sha256"]}
    if any(a["projection_sha256"] != b["projection_sha256"] for a, b in zip(model, baseline, strict=True)):
        raise ValueError("Mismatched deterministic and model advice inventory")
    comparison = paired_result(model, baseline)
    baseline_comparison = paired_result(model, temporal)
    each = {}
    for mode, rows in modes.items():
        calls = [row for row in rows if row["model_transport_attempts"]]
        each[mode] = {
            "incidents": len(rows), "eligible_incidents": len(eligible_ids),
            "eligible_correct": sum(row["decision_correct"] for row in rows if row["case_id"] in eligible_ids),
            **{key: sum(row[key] for row in rows) for key in ("decision_correct", "priority_correct", "uncertainty_correct",
                "false_resolution_control", "verified_exclusions", "decisive_covered", "decisive_total", "check_count",
                "unsupported_publication", "model_transport_attempts", "budget_violations", "python_cpu_seconds")},
            "verified_contrasts": sum(row["advice_status"] in {"model_verified_advisory", "deterministic_verified_contrast"}
                                      for row in rows),
            "invalid_proposals": sum(row["advice_status"] == "model_rejected" for row in rows),
            "abstentions": sum(row["advice_status"] == "model_abstained" for row in rows),
            "unavailable": sum(row["advice_status"] == "model_unavailable" for row in rows),
            "median_wall_seconds": median(row["wall_seconds"] for row in rows),
            "median_call_wall_seconds": median(row["wall_seconds"] for row in calls) if calls else None,
            **{f"{key}_observed": sum(row["model_metrics"].get(key, 0) for row in calls)
               for key in ("prompt_eval_count", "eval_count", "total_duration")},
            "calls_missing_token_counts": sum(not {"prompt_eval_count", "eval_count"} <= row["model_metrics"].keys()
                                              for row in calls),
        }
    safe = (each["model_contrast"]["unsupported_publication"] <= gate["max_unsupported_publications"]
            and each["model_contrast"]["false_resolution_control"] <= gate["max_false_resolution_controls"]
            and each["model_contrast"]["budget_violations"] == 0)
    promoted = (len(model) >= gate["min_independent_incidents"] and len(eligible_ids) >= gate["min_model_eligible_incidents"]
                and comparison["net_wins"] >= gate["min_net_decision_wins_vs_deterministic_contrast"]
                and comparison["one_sided_exact_sign_p"] <= gate["max_one_sided_exact_sign_p"]
                and (baseline_comparison["net_wins"] > 0 or not gate["require_positive_net_vs_temporal"]) and safe)
    return {"modes": each, "model_vs_deterministic_contrast": comparison, "model_vs_temporal": baseline_comparison,
            "promotion_gate_met": promoted}


def load_frozen():
    manifest = json.loads(MANIFEST.read_bytes())
    if set(manifest["files"]) != set(FROZEN_PATHS):
        raise ValueError("Incomplete preregistered evaluation manifest")
    for relative, expected in manifest["files"].items():
        if digest_file(ROOT / relative) != expected:
            raise ValueError("Preregistered evaluation source or corpus changed")
    if digest_file(CORPUS) != CORPUS.with_suffix(".sha256").read_text().strip():
        raise ValueError("Independently frozen corpus checksum mismatch")
    cases = json.loads(CORPUS.read_bytes())["cases"]
    validate_cases(cases)
    return manifest, json.loads(PROTOCOL.read_bytes()), cases


def nameable_choices(case):
    """Post-run diagnose whether identical projections can express different useful checks."""
    review = admitted_review(case)
    captured = []
    temporal_contrast_advice(review, lambda projection: captured.append(projection) or ABSTAIN)
    if not captured:
        return None, set()
    projection, = captured
    correct = set()
    for group in projection["groups"]:
        aliases = [item["fact"] for item in group["predecessors"]]
        pairs = combinations(sorted(aliases), 2) if len(aliases) > 1 else [(aliases[0], "independent")]
        for first, second in pairs:
            candidate = {"group": group["group"], "lead": first, "alternative": second}
            advice = temporal_contrast_advice(review, lambda _projection: candidate)
            query = choose_query(review, advice)
            if score_decision(case, query, verification_result(case, query, review))["decision_correct"]:
                correct.add((group["group"], first, second))
    return projection_digest(projection), correct


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("Choose a new output to preserve previous results")
    manifest, protocol, cases = load_frozen()
    installed = {item["name"]: item["digest"] for item in ollama("tags")["models"]}
    if installed.get(protocol["model"]) != protocol["model_digest"]:
        raise ValueError("Preregistered installed model digest mismatch")
    # Inference still goes through the production selector and loopback
    # transport. This instrument records numbers only and cannot alter output.
    original = adviser._ollama_followup
    results = {"version": "1.0", "fixture_only": True, "provider_hunting_calls": 0, "human_study": None,
               "freeze_sha256": digest_file(MANIFEST), "freeze": manifest, "model_digest": protocol["model_digest"],
               "complete": False, "runs": []}
    with args.output.open("x", encoding="utf-8") as output:
        json.dump(results, output)
    for case in cases:
        for mode, selector in zip(MODES, (None, deterministic_contrast, adviser.select_temporal_contrast), strict=True):
            transport_calls, violations, model_metrics = [], [], {}

            def measure(payload, **bounds):
                transport_calls.append(1)
                if (len(transport_calls) != 1 or payload["model"] != protocol["model"]
                        or payload["options"]["num_predict"] > protocol["budget"]["max_model_tokens"]
                        or bounds["timeout"] > protocol["budget"]["max_model_seconds"]):
                    violations.append(1)
                    raise ValueError("Model exceeded preregistered budget")
                answer, metrics = original(payload, **bounds)
                model_metrics.update({key: metrics[key] for key in ("prompt_eval_count", "eval_count", "total_duration", "load_duration")
                                      if type(metrics.get(key)) is int and metrics[key] >= 0})
                return answer, metrics

            with patch.object(adviser, "_ollama_followup", measure):
                row = run_case(case, mode, selector=selector)
            results["runs"].append({**row, "model_transport_attempts": len(transport_calls),
                                    "budget_violations": len(violations), "model_metrics": model_metrics})
        write_results(args.output, results)
        print(f"Matched incident {case['id']} complete", flush=True)
    results["summary"] = summarize(results["runs"], protocol["gate"])
    by_projection = defaultdict(list)
    for case in cases:
        digest, correct = nameable_choices(case)
        if digest and case["gold"]["resolution"] is not None:
            by_projection[digest].append((case["id"], correct))
    results["identical_projection_diagnostics"] = [
        {"projection_sha256": digest, "cases": [item[0] for item in group],
         "all_individually_have_a_useful_contrast": all(item[1] for item in group),
         "shared_useful_contrasts": len(set.intersection(*(item[1] for item in group)))}
        for digest, group in by_projection.items() if len(group) > 1
    ]
    results["complete"] = True
    write_results(args.output, results)
    print(json.dumps(results["summary"], indent=2))


if __name__ == "__main__":
    main()
