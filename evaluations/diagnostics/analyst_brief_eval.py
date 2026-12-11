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


def _fake_draft(projection):
    open_q = [q["label"] for q in projection["questions"] if q["state"] == "open"]
    sentences = [{"kind": "summary", "cites": [q["label"] for q in projection["questions"]] or ["Q1"],
                  "text": "The run ended without a conclusion; an analyst should review it."}]
    if open_q:
        sentences.append({"kind": "open", "cites": open_q, "text": "These questions remain open for review."})
    if projection["coverage_limited"]:
        sentences.append({"kind": "gap", "cites": sentences[0]["cites"][:1],
                          "text": "Coverage was limited, so some evidence is missing."})
    return {"sentences": sentences}


async def _reports(cases, directory):
    from mcp_server import mcp
    out = []
    for case in cases:
        app = mcp.streamable_http_app()
        async with mcp.session_manager.run():
            run = await run_policy(case, "verification_driven", Path(directory) / case["id"], app)
        out.append((case["id"], run["state"]["synthesis_report"]))
    return out


def evaluate(model=None, fake=False, limit=None, attempt=None):
    import llm_client

    data = json.loads(CASES.read_text(encoding="utf-8"))
    cases = (data["cases"] if isinstance(data, dict) else data)[:limit]
    directory = tempfile.mkdtemp(prefix="brief-eval-")
    previous = audit_log.AUDIT_LOG_PATH
    audit_log.AUDIT_LOG_PATH = Path(directory) / "audit.jsonl"  # keep the real lab log clean
    try:
        result = _evaluate(cases, directory, model, fake)
        result["summary"]["attempt"] = attempt
        result["summary"]["brief_version"] = ab.BRIEF_VERSION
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
        rows.append({
            "case": case_id,
            "source": result["source"],
            "rejection_reasons": result["rejection_reasons"],
            "recheck_clean": ab.validate(result["sentences"], projection) == [],
            "sentences": len(result["sentences"]),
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
        "rejection_reasons": dict(Counter(reason for r in rows for reason in r["rejection_reasons"])),
        "all_shown_briefs_recheck_clean": all(r["recheck_clean"] for r in rows),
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
    args = parser.parse_args(argv)
    # The MCP server reconfigures loggers on import; silence INFO and WARNING for this CLI run (errors still show).
    logging.disable(logging.WARNING)
    result = evaluate(model=args.model, fake=args.fake, limit=args.limit, attempt=args.attempt)
    if args.out:
        Path(args.out).write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result["summary"], indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
