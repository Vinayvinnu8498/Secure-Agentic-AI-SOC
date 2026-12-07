"""Offline structural comparison; not a model or whole-investigation benchmark."""
import argparse
import hashlib
import json
from pathlib import Path
from investigation_reasoning_candidate import build_candidate
from investigation_evidence_reasoning import reason_review

CHECKSUM = "43f5e3de7b31553f841f5842593397d8514a93853b7559a8aac645bef44df3a1"


def diagnose(cases):
    rows = []
    for case in cases:
        observations = []
        for number, stage in enumerate(case["stages"], 1):
            observations.extend({key: item[key] for key in ("id", "signal")} for item in stage["observations"])
            available, expected = stage["available_questions"], stage["expected"]
            base = reason_review(case["family"], observations, available)
            candidate = build_candidate(case["family"], observations, available)
            base_ids = {eid for item in base["observations"] for eid in item["evidence_ids"]}
            context_ids = {eid for item in candidate["admitted_context"] for eid in item["evidence_ids"]}
            q = expected["next_question"]
            old = {item["question"] for item in base["question_candidates"]}
            new = {item["question"] for item in candidate["shadow_candidates"]}
            rows.append({"case_id": case["id"], "stage": number,
                "assessment_correct": base["assessment"] == expected["assessment"],
                "expected_question": q, "baseline_question": base["policy_question"],
                "baseline_question_reachable": q is None or q in old,
                "shadow_question_reachable": q is None or q in new,
                "baseline_candidate_count": len(old), "shadow_candidate_count": len(new),
                "decisive_total": len(expected["decisive"]),
                "baseline_reported_decisive": len(set(expected["decisive"]) & base_ids),
                "shadow_context_decisive": len(set(expected["decisive"]) & context_ids),
                "omitted_decisive_signals": sorted({item["signal"] for item in observations
                   if item["id"] in set(expected["decisive"]) - base_ids})})
    keys = ("assessment_correct", "baseline_question_reachable", "shadow_question_reachable",
            "decisive_total", "baseline_reported_decisive", "shadow_context_decisive")
    return {"scope": "historical fixture structural diagnostic; not independent acceptance",
            "model_calls": 0, "provider_calls": 0, "stages": len(rows),
            "summary": {key: sum(row[key] for row in rows) for key in keys}, "rows": rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    corpus = Path(__file__).with_name("enterprise_reasoning_holdout.json")
    raw = corpus.read_bytes().replace(b"\r\n", b"\n")
    if hashlib.sha256(raw).hexdigest() != CHECKSUM:
        raise ValueError("Frozen corpus checksum mismatch")
    result = diagnose(json.loads(raw)["cases"])
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2)
    print(json.dumps(result["summary"], indent=2))


if __name__ == "__main__":
    main()
