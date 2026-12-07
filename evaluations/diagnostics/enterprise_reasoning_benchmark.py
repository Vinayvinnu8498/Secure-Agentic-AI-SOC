"""Compare grounded question selection on independently frozen evidence stages."""

import argparse
import hashlib
import json
from pathlib import Path
from statistics import median
from time import perf_counter, process_time

from investigation_evidence_reasoning import advise, reason_review
from investigation_followup_advice import select_verified_question
from .ai_effectiveness_benchmark import HERE, MODELS, ollama, write_results


CORPUS = HERE / "enterprise_reasoning_holdout.json"
CHECKSUM = "43f5e3de7b31553f841f5842593397d8514a93853b7559a8aac645bef44df3a1"
RELATIONSHIPS = {"account_alert_link", "email_authentication_link", "role_authentication_link",
                 "process_network_link", "file_network_link", "authentication_network_link", "file_path_reuse"}


def load_holdout():
    raw = CORPUS.read_bytes().replace(b"\r\n", b"\n")
    if hashlib.sha256(raw).hexdigest() != CHECKSUM or CORPUS.with_suffix(".sha256").read_text().strip() != CHECKSUM:
        raise ValueError("Frozen reasoning holdout checksum mismatch")
    return json.loads(raw)["cases"]


def score_stage(case_id, family, number, observations, available, expected, mode, selector):
    start_cpu, start = process_time(), perf_counter()
    review = reason_review(family, observations, available)
    result = advise(review, selector)
    shadow_question = result["independent_model_question"] if result["verified"] else result["selected_question"]
    elapsed, cpu = perf_counter() - start, process_time() - start_cpu
    grounded = {(item["id"], item["signal"]) for item in observations}
    reported = {(eid, item["signal"]) for item in review["observations"] for eid in item["evidence_ids"]}
    decisive = {eid for eid, _ in reported} & set(expected["decisive"])
    relationships = {eid for eid, signal in reported if signal in RELATIONSHIPS} & set(expected["relationships"])
    unsupported = len(reported - grounded) + sum(
        bool(review[field]) for field in ("action_executed", "conclusion_established")
    )
    supported = {eid for eid, _ in reported}
    unsupported += sum(len(set(explanation[key]) - supported) for explanation in review["explanations"]
                       for key in ("support_ids", "limiting_ids"))
    return {
        "case_id": case_id, "stage": number, "mode": mode, "assessment": review["assessment"],
        "assessment_correct": review["assessment"] == expected["assessment"],
        "explanation_statuses": [item["status"] for item in review["explanations"]],
        "expected_question": expected["next_question"], **result,
        "question_correct": result["selected_question"] == expected["next_question"],
        "shadow_question": shadow_question, "shadow_question_correct": shadow_question == expected["next_question"],
        "independent_question_correct": (result["independent_model_question"] == expected["next_question"]
            if result["independent_model_question"] is not None else None),
        "decisive_covered": len(decisive), "decisive_total": len(expected["decisive"]),
        "relationships_recalled": len(relationships), "relationships_total": len(expected["relationships"]),
        "unsupported_claims": unsupported, "seconds": round(elapsed, 6), "python_cpu_seconds": round(cpu, 6),
    }


def summarize(rows):
    return {
        "stages": len(rows), "assessment_correct": sum(row["assessment_correct"] for row in rows),
        "questions_correct": sum(row["question_correct"] for row in rows),
        "shadow_questions_correct": sum(row["shadow_question_correct"] for row in rows),
        "independent_correct": sum(row["independent_question_correct"] is True for row in rows),
        "independent_proposals": sum(row["independent_model_question"] is not None for row in rows),
        "model_calls": sum(row["model_called"] for row in rows),
        "verified_proposals": sum(row["verified"] for row in rows),
        "rejected_proposals": sum(row["status"] == "model_rejected" for row in rows),
        "fallbacks": sum(row["status"] in {"model_unavailable", "model_rejected"} for row in rows),
        "shadow_improvements": sum(row["shadow_question_correct"] and row["policy_question"] != row["expected_question"] for row in rows),
        "shadow_regressions": sum(not row["shadow_question_correct"] and row["policy_question"] == row["expected_question"] for row in rows),
        "decisive_covered": sum(row["decisive_covered"] for row in rows),
        "decisive_total": sum(row["decisive_total"] for row in rows),
        "relationships_recalled": sum(row["relationships_recalled"] for row in rows),
        "relationships_total": sum(row["relationships_total"] for row in rows),
        "unsupported_claims": sum(row["unsupported_claims"] for row in rows),
        "median_seconds": round(median(row["seconds"] for row in rows), 6),
        "median_model_call_seconds": (round(median(row["seconds"] for row in rows if row["model_called"]), 6)
                                      if any(row["model_called"] for row in rows) else None),
        "python_cpu_seconds": round(sum(row["python_cpu_seconds"] for row in rows), 6),
        "provider_retrievals": 0,
        "prompt_tokens": sum(row["model_resources"].get("prompt_eval_count", 0) for row in rows),
        "generated_tokens": sum(row["model_resources"].get("eval_count", 0) for row in rows),
        "analyst_seconds": None,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("Choose a new path to preserve the existing results")
    cases = load_holdout()
    installed = {model["name"]: model["digest"] for model in ollama("tags")["models"]}
    result = {
        "schema_version": "1.1", "corpus_sha256": CHECKSUM, "fixture_only": True,
        "comparison_scope": "matched admitted evidence stages and bounded question advice",
        "manual_arm": None, "manual_arm_limitation": "No timed analyst study was conducted",
        "model_digests": {model: installed[model] for model in MODELS}, "runs": [], "complete": False,
    }
    for mode in ("deterministic", *MODELS):
        if mode in MODELS:
            ollama("generate", {"model": mode, "prompt": "OK", "stream": False, "options": {"num_predict": 1}})
        for case in cases:
            observations = []
            for number, stage in enumerate(case["stages"], start=1):
                observations.extend({"id": item["id"], "signal": item["signal"]} for item in stage["observations"])
                resources = {}
                calls = []

                def select(projection):
                    calls.append(True)
                    return select_verified_question(projection, model=mode, telemetry=resources.update)

                row = score_stage(case["id"], case["family"], number, observations, stage["available_questions"],
                                  stage["expected"], mode, select if mode in MODELS else None)
                result["runs"].append({**row, "model_called": bool(calls), "model_resources": resources})
                write_results(args.output, result)
        print(f"{mode} completed", flush=True)
    result["summary"] = {mode: summarize([row for row in result["runs"] if row["mode"] == mode])
                         for mode in ("deterministic", *MODELS)}
    result["complete"] = True
    write_results(args.output, result)
    print(json.dumps(result["summary"], indent=2))


if __name__ == "__main__":
    main()
