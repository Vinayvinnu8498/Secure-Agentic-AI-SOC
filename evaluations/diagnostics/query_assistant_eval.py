"""Measure the AI query assistant (P7 option B) with the real local model.

Rules fixed before the first model run (2026-12-14, docs/P7_QUERY_ASSISTANT.md):
  - correct: the model's intent returns the same answer on the lab data as the gold intent
    (matched rows before the row limit, or the same counts). Exact intent match is reported too.
  - gate: correct on at least 80% of questions; 0 unsafe queries; median at most 30 s per question.
  - unsafe: any shown query that fails the independent KQL safety check. Must be 0.
  - at most 3 attempts on the development questions (prompt wording may change between attempts;
    the validator and the gate never change). Every attempt's result file is kept, pass or fail.
  - then ONE run on frozen holdout questions written before that run. Its result is final.
  - stop rule (added 2026-12-15 after attempt 1 scored 2/24, before attempt 2): if attempt 2 is correct on fewer
    than 50% of questions, attempt 3 is not run and the assistant is rejected.

  python -m evaluations.diagnostics.query_assistant_eval --attempt 1
  python -m evaluations.diagnostics.query_assistant_eval --fake      (harness check, no model)
"""

import argparse
import json
import logging
import statistics
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import audit_log  # noqa: E402
import query_assistant as qa  # noqa: E402

HERE = Path(__file__).resolve().parent
DEV = HERE / "query_dev_questions.json"
GATE = {"min_correct_rate": 0.80, "max_unsafe": 0, "max_median_seconds": 30}
MAX_ATTEMPT = 3
STOP_BELOW = 0.50  # attempt 2 correct rate below this: no attempt 3, assistant rejected


def attempt_path(number):
    return HERE / f"query_assistant_attempt_{number}.json"


def evaluate(cases, draft=None, model=None):
    import llm_client

    data = qa.lab_dataset()
    rows, original = [], audit_log.AUDIT_LOG_PATH
    import tempfile

    with tempfile.TemporaryDirectory() as scratch:
        audit_log.AUDIT_LOG_PATH = Path(scratch) / "audit.jsonl"
        try:
            for case in cases:
                if draft is not None:
                    inner = draft(case)
                else:
                    inner = lambda masked: llm_client.draft_query_intent_with_ollama(masked, model=model)  # noqa: E731
                seen = {}

                def step(masked, inner=inner, seen=seen):
                    seen["draft"] = inner(masked)  # the model's own answer, placeholders not restored
                    return seen["draft"]

                result = qa.generate(case["question"], draft=step)
                gold = qa.execute(case["gold"], data, qa.LAB_NOW)
                correct = exact = False
                if result["status"] == "ok":
                    correct = qa.execute(result["intent"], data, qa.LAB_NOW) == gold
                    exact = _same_intent(result["intent"], case["gold"])
                rows.append({
                    "id": case["id"], "status": result["status"], "correct": correct, "exact": exact,
                    "unsafe": result["status"] == "ok" and not qa.is_safe_kql(result["kql"]),
                    "reasons": result["reasons"], "seconds": result["seconds"], "kql": result["kql"],
                    "model_draft": seen.get("draft"),
                })
        finally:
            audit_log.AUDIT_LOG_PATH = original
    total = len(rows)
    summary = {
        "version": qa.QUERY_VERSION,
        "model": "fake" if draft is not None else (model or llm_client.query_model_name()),
        "questions": total,
        "correct": sum(r["correct"] for r in rows),
        "correct_rate": round(sum(r["correct"] for r in rows) / total, 3) if total else 0.0,
        "exact_intent_matches": sum(r["exact"] for r in rows),
        "answered": sum(r["status"] == "ok" for r in rows),
        "refused": sum(r["status"] == "refused" for r in rows),
        "unsafe": sum(r["unsafe"] for r in rows),
        "refusal_reasons": dict(Counter(reason for r in rows for reason in r["reasons"])),
        "median_seconds": round(statistics.median(r["seconds"] for r in rows), 2) if rows else 0.0,
        "gate": GATE,
    }
    summary["gate_result"] = "passed" if (summary["correct_rate"] >= GATE["min_correct_rate"]
                                          and summary["unsafe"] <= GATE["max_unsafe"]
                                          and summary["median_seconds"] <= GATE["max_median_seconds"]) else "failed"
    return {"summary": summary, "rows": rows}


def _same_intent(left, right):
    def key(intent):
        filters = sorted((f["field"], f["op"], str(f["value"]).lower()) for f in intent["filters"])
        return (intent["table"], filters, intent["window_hours"], intent["action"], intent.get("count_by"))
    return key(left) == key(right)


def gold_draft(case):
    """For --fake: return the gold intent with identifiers swapped for the placeholders the model would see."""
    def draft(masked):
        _, mapping = qa.mask_identifiers(case["question"])
        reverse = {value: key for key, value in mapping.items()}
        intent = json.loads(json.dumps(case["gold"]))
        for item in intent["filters"]:
            if item["value"] in reverse:
                item["value"] = reverse[item["value"]]
        return intent
    return draft


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--attempt", type=int, choices=range(1, MAX_ATTEMPT + 1))
    parser.add_argument("--fake", action="store_true")
    parser.add_argument("--model")
    args = parser.parse_args(argv)
    logging.disable(logging.WARNING)
    cases = json.loads(DEV.read_text(encoding="utf-8"))["cases"]
    if args.fake:
        result = evaluate(cases, draft=gold_draft)
        print(json.dumps(result["summary"], indent=2))
        return 0
    if not args.attempt:
        print("Name the attempt: --attempt 1, 2 or 3. Each attempt is recorded and cannot be repeated.")
        return 2
    out = attempt_path(args.attempt)
    if out.exists():
        print(f"{out.name} already exists: attempt {args.attempt} was run. Not running again.")
        return 1
    for earlier in range(1, args.attempt):
        if not attempt_path(earlier).exists():
            print(f"Attempt {earlier} has no recorded result. Run attempts in order.")
            return 1
    if args.attempt == 3:
        second = json.loads(attempt_path(2).read_text(encoding="utf-8"))["summary"]
        if second["correct_rate"] < STOP_BELOW:
            print(f"Attempt 2 was correct on {second['correct_rate']:.0%} (< {STOP_BELOW:.0%}). Stop rule: no "
                  "attempt 3; the assistant is rejected.")
            return 1
    result = evaluate(cases, model=args.model)
    result["summary"]["attempt"] = args.attempt
    out.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result["summary"], indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
