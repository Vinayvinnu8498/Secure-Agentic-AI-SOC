"""Compare optional model follow-up advice against frozen ambiguous cases."""

import argparse
import hashlib
import json
import logging
from pathlib import Path
import time

from investigation_followup_advice import deterministic_question, select_question
from .ai_effectiveness_benchmark import HERE, MODELS, ollama, write_results


CORPUS = HERE / "ambiguous_followup_cases.json"
CHECKSUM = "8a450e2cebb9caef94f83b06735e6c2a0f75b4d0b6c6fca1028fb36fd41b9cd6"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=HERE / "ambiguous_followup_results.json")
    args = parser.parse_args()
    if args.output.exists():
        parser.error("Choose a new output path to preserve existing results")
    raw = CORPUS.read_bytes().replace(b"\r\n", b"\n")
    if hashlib.sha256(raw).hexdigest() != CHECKSUM:
        raise ValueError("Frozen ambiguity corpus checksum mismatch")
    cases = json.loads(raw)["cases"]
    logging.basicConfig(level=logging.ERROR)
    from llm_client import _protect_alert_data

    _protect_alert_data({"benchmark": "Privacy engine warm-up"})
    installed = {item["name"]: item["digest"] for item in ollama("tags")["models"]}
    result = {"schema_version": "1.0", "frozen_corpus_sha256": CHECKSUM,
              "ollama_model_digests": {name: installed[name] for name in MODELS},
              "fixture_only": True, "complete": False, "runs": []}
    for mode in ("deterministic", *MODELS):
        if mode != "deterministic":
            ollama("generate", {"model": mode, "prompt": "OK", "stream": False,
                                "options": {"num_predict": 1}})
        for item in cases:
            deterministic = deterministic_question(item["options"])
            proposal = None
            start = time.perf_counter()
            if mode != "deterministic":
                try:
                    proposal = select_question(item["observations"], item["options"], model=mode)
                except Exception:
                    pass
            result["runs"].append({
                "case_id": item["id"], "mode": mode,
                "deterministic_question": deterministic,
                "independent_model_question": proposal,
                "correct": (deterministic if mode == "deterministic" else proposal) == item["expected"],
                "seconds": round(time.perf_counter() - start, 6),
                "action_executed": False,
            })
            write_results(args.output, result)
            print(f"{mode} {item['id']} complete", flush=True)
    result["complete"] = True
    result["summary"] = {
        mode: {"correct": sum(row["correct"] for row in result["runs"] if row["mode"] == mode),
               "cases": len(cases),
               "valid_model_proposals": sum(row["independent_model_question"] is not None
                                            for row in result["runs"] if row["mode"] == mode)}
        for mode in ("deterministic", *MODELS)
    }
    write_results(args.output, result)


if __name__ == "__main__":
    main()
