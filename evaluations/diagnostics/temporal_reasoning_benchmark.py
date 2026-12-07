"""Matched shadow argument evaluation on independently frozen event-pair stages."""

import argparse
import hashlib
import json
from pathlib import Path
from statistics import median
from time import perf_counter

from investigation_followup_advice import select_temporal_argument
from investigation_temporal_reasoning import analyze_temporal, semantic_argument
from .ai_effectiveness_benchmark import HERE, ollama, write_results


SHA256 = "20f46bfbc91c4fe44f5927b29f9fe6621f500692d4b888f0fe4bc81b32ec3b77"
CORPUS = HERE / "temporal_reasoning_holdout.json"
MODES = ("deterministic", "llama3.2:1b", "qwen3:4b-thinking")


def summarize(rows):
    inference = [item for item in rows if item["model_called"]]
    return {
        "stages": len(rows), "assessment_correct": sum(item["assessment_correct"] for item in rows),
        "policy_priority_correct": sum(item["policy_priority_correct"] for item in rows),
        "shadow_priority_correct": sum(item["shadow_priority_correct"] for item in rows),
        "gains": sum(item["shadow_priority_correct"] and not item["policy_priority_correct"] for item in rows),
        "regressions": sum(item["policy_priority_correct"] and not item["shadow_priority_correct"] for item in rows),
        "unsupported_published_arguments": sum(item["unsupported_published_argument"] for item in rows),
        "calls": len(inference), "verified": sum(item["result"]["status"] == "model_verified_advisory" for item in rows),
        "rejected": sum(item["result"]["status"] == "model_rejected" for item in rows),
        "abstained": sum(item["result"]["status"] == "model_abstained" for item in rows),
        "unavailable": sum(item["result"]["status"] == "model_unavailable" for item in rows),
        "median_call_seconds": median(item["seconds"] for item in inference) if inference else None,
        "prompt_tokens": sum(item["resources"].get("prompt_eval_count", 0) for item in inference),
        "generated_tokens": sum(item["resources"].get("eval_count", 0) for item in inference),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    arguments = parser.parse_args()
    if arguments.output.exists():
        parser.error("Keep the recorded results and choose a new output")
    corpus = CORPUS.read_bytes().replace(b"\r\n", b"\n")
    if hashlib.sha256(corpus).hexdigest() != SHA256 or CORPUS.with_suffix(".sha256").read_text().strip() != SHA256:
        raise ValueError("Temporal holdout checksum mismatch")
    cases = json.loads(corpus)["cases"]
    installed = {item["name"]: item["digest"] for item in ollama("tags")["models"]}
    result = {"version": "1.0", "corpus_sha256": SHA256, "complete": False, "fixture_only": True,
              "scope": "priority of admitted temporal groups with verified reasoning witnesses",
              "models": {key: installed[key] for key in MODES[1:]}, "provider_calls": 0,
              "manual_analysis": None, "runs": []}
    for mode in MODES:
        for case in cases:
            for index, stage in enumerate(case["stages"], 1):
                facts = stage["facts"]
                review = analyze_temporal(facts, stage["candidate_links"], version="1.0")
                resources, calls = {}, []

                def select(projection):
                    calls.append(True)
                    return select_temporal_argument(projection, model=mode, telemetry=resources.update)

                start = perf_counter()
                advice = semantic_argument(review, select if mode != "deterministic" else None)
                elapsed = perf_counter() - start
                verified = advice["verified_argument"]
                expected = stage["expected"]
                shadow = verified["anchor"] if verified else advice["selected_anchor"]
                ids = {item["id"] for item in facts}
                edges = {(link["before"], link["after"], link["basis"]) for link in stage["candidate_links"]}
                unsupported = verified is not None and (
                    {verified["anchor"], *verified["support"], *verified["limits"]} - ids
                    or any((eid, verified["anchor"], verified["basis"]) not in edges
                           for eid in verified["support"] + verified["limits"]))
                result["runs"].append({"case_id": case["id"], "stage": index, "mode": mode,
                    "assessment": review["assessment"], "expected_assessment": expected["assessment"],
                    "assessment_correct": review["assessment"] == expected["assessment"],
                    "expected_anchor": expected["priority_anchor"],
                    "policy_priority_correct": advice["selected_anchor"] == expected["priority_anchor"],
                    "shadow_priority_correct": shadow == expected["priority_anchor"],
                    "unsupported_published_argument": bool(unsupported), "result": advice,
                    "model_called": bool(calls), "seconds": round(elapsed, 6), "resources": resources})
                write_results(arguments.output, result)
        print(f"{mode} completed", flush=True)
    result["summary"] = {mode: summarize([row for row in result["runs"] if row["mode"] == mode]) for mode in MODES}
    result["complete"] = True
    write_results(arguments.output, result)
    print(json.dumps(result["summary"], indent=2))


if __name__ == "__main__":
    main()
