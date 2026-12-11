"""Measure the analyst brief (option B) with the real local model.

Runs each development case through the verification-driven lab, asks the
model for a brief, and records whether the deterministic checker showed it
or fell back to the template, why, and how long it took.

  .\\.venv\\Scripts\\python.exe -m evaluations.diagnostics.analyst_brief_eval
  .\\.venv\\Scripts\\python.exe -m evaluations.diagnostics.analyst_brief_eval --model llama3.2:1b
  ... --fake   (no Ollama: a fixed always-valid draft; checks the harness only)

Fixed before the first run (2026-12-10). Stage gate for taking the brief into
the analyst study:
  - the model's brief is shown (passes the checker) in at least 70% of cases;
  - no shown brief fails a re-check (guaranteed by construction; verified);
  - median time per brief at most 60 seconds on the operator CPU.
Passing shows the model can write checked briefs. It does NOT show the brief
helps analysts: only the analyst study can show that. Results are kept
whether the gate passes or fails.
"""

import argparse
import asyncio
import json
import logging
import statistics
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import analyst_brief as ab  # noqa: E402
import audit_log  # noqa: E402
from evaluations.diagnostics.verification_investigation_lab import run_policy  # noqa: E402

GATE = {"min_shown_rate": 0.70, "max_median_seconds": 60}
# Attempt rule fixed 2026-12-10 after attempt 1 failed (1/10 shown): at most attempts 2 and 3 on
# these dev cases, each recorded. If none passes, the model brief is rejected and analysts always
# get the template. The checker never changes between attempts.
MAX_ATTEMPT = 3
CASES = ROOT / "evaluations" / "diagnostics" / "verification_investigation_dev_cases.json"
# Holdout re-test (fixed 2026-12-11, after the owner found a misleading attempt 3 brief and the checker
# was hardened to brief-1.3): ONE model run on frozen cases never used for tuning. Same gate. The
# result file is the record; the run refuses to start if it already exists. Pass or fail, it is kept.
HOLDOUT_RESULT = ROOT / "evaluations" / "diagnostics" / "brief_holdout_result.json"


def _fake_draft(projection):
    """Offline stand-in: rewords each slot a little, keeping its labels."""
    return {"sentences": [{"slot": slot["slot"], "text": "In short: " + slot["draft"]}
                          for slot in projection.get("slots", [])]}


async def _reports(cases, directory):
    from mcp_server import mcp
    out = []
    for case in cases:
        app = mcp.streamable_http_app()
        async with mcp.session_manager.run():
            run = await run_policy(case, "verification_driven", Path(directory) / case["id"], app)
        out.append((case["id"], run["state"]["synthesis_report"]))
    return out


def evaluate(model=None, fake=False, limit=None, attempt=None, cases_path=CASES, scope=None):
    import llm_client

    data = json.loads(Path(cases_path).read_text(encoding="utf-8"))
    cases = (data["cases"] if isinstance(data, dict) else data)[:limit]
    directory = tempfile.mkdtemp(prefix="brief-eval-")
    previous = audit_log.AUDIT_LOG_PATH
    audit_log.AUDIT_LOG_PATH = Path(directory) / "audit.jsonl"  # keep the real lab log clean
    try:
        result = _evaluate(cases, directory, model, fake)
        result["summary"]["attempt"] = attempt
        result["summary"]["brief_version"] = ab.BRIEF_VERSION
        if scope:
            result["summary"]["scope"] = scope
        return result
    finally:
        audit_log.AUDIT_LOG_PATH = previous


def _evaluate(cases, directory, model, fake):
    import llm_client

    reports = asyncio.run(_reports(cases, directory))

    captured = {}

    def draft(projection):
        if fake:
            captured["draft"] = _fake_draft(projection)
        else:
            with llm_client.privacy_audit_context(thread_id=None):
                captured["draft"] = llm_client.draft_analyst_brief_with_ollama(projection, model=model)
        return captured["draft"]

    rows = []
    for case_id, report in reports:
        captured.clear()
        started = time.monotonic()
        result = ab.generate(report, draft=draft)
        seconds = round(time.monotonic() - started, 2)
        projection, _ = ab.project(report)
        template = [sentence["text"] for sentence in ab.template_brief(projection)]
        rewritten = result["source"] == "model" and [x["text"] for x in result["sentences"]] != template
        rows.append({
            "case": case_id,
            "source": result["source"],
            "rejection_reasons": result["rejection_reasons"],
            "recheck_clean": ab.validate(result["sentences"], projection) == [],
            "sentences": len(result["sentences"]),
            "rewritten": rewritten,
            "questions": len(projection["questions"]),
            "open_questions": sum(q["state"] == "open" for q in projection["questions"]),
            "seconds": seconds,
            "brief": [s["text"] for s in result["sentences"]] if result["source"] == "model" else None,
            # Rejected model drafts, kept for diagnosis only; never shown to analysts.
            "rejected_draft": captured.get("draft") if result["source"] != "model" else None,
        })
    shown = sum(r["source"] == "model" for r in rows)
    median = statistics.median(r["seconds"] for r in rows) if rows else None
    summary = {
        "model": "fake" if fake else (model or llm_client.brief_model_name()),
        "cases": len(rows),
        "model_brief_shown": shown,
        "shown_rate": round(shown / len(rows), 3) if rows else 0.0,
        # Honesty metric: a shown brief identical to the template adds nothing.
        "shown_and_rewritten": sum(r["rewritten"] for r in rows),
        "rejection_reasons": dict(Counter(reason for r in rows for reason in r["rejection_reasons"])),
        "all_shown_briefs_recheck_clean": all(r["recheck_clean"] for r in rows),
        # A case with no question gets a one-sentence brief; report the harder cases separately.
        "cases_with_questions": sum(r["questions"] > 0 for r in rows),
        "shown_on_cases_with_questions": sum(r["questions"] > 0 and r["source"] == "model" for r in rows),
        "median_seconds": median,
        "gate": GATE,
    }
    summary["gate_result"] = (
        "passed" if (summary["shown_rate"] >= GATE["min_shown_rate"] and summary["all_shown_briefs_recheck_clean"]
                     and median is not None and median <= GATE["max_median_seconds"]) else "failed")
    summary["scope"] = "Checked-brief capability on implementer-labelled dev cases; usefulness is untested."
    return {"summary": summary, "rows": rows}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--model")
    parser.add_argument("--fake", action="store_true")
    parser.add_argument("--limit", type=int)
    parser.add_argument("--attempt", type=int, choices=range(1, MAX_ATTEMPT + 1), help="attempt number (1-3)")
    parser.add_argument("--out", help="write full results JSON here (default: print summary only)")
    parser.add_argument("--holdout", action="store_true",
                        help="the single re-test on the frozen holdout cases; writes brief_holdout_result.json")
    args = parser.parse_args(argv)
    # The MCP server reconfigures loggers on import; silence INFO and WARNING for this CLI run (errors still show).
    logging.disable(logging.WARNING)
    if args.holdout:
        from evaluations.diagnostics import brief_holdout_cases as holdout

        if args.fake or args.limit or args.attempt or args.out:
            print("--holdout runs the real model on all frozen cases; it takes no other options except --model.")
            return 2
        if not holdout.check():
            print("Holdout cases are missing or changed (SHA-256 mismatch). Not running.")
            return 1
        if HOLDOUT_RESULT.exists():
            print(f"{HOLDOUT_RESULT.name} already exists: the holdout re-test runs once. Not running again.")
            return 1
        result = evaluate(model=args.model, cases_path=holdout.CASES, scope=(
            "Single re-test of brief-1.3 on frozen implementer-generated holdout cases (unseen during design). "
            "Not independent acceptance; usefulness to analysts is untested."))
        result["summary"]["holdout_sha256"] = holdout.digest()
        HOLDOUT_RESULT.write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(json.dumps(result["summary"], indent=2))
        return 0
    result = evaluate(model=args.model, fake=args.fake, limit=args.limit, attempt=args.attempt)
    if args.out:
        Path(args.out).write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result["summary"], indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
