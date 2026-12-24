"""What the AI does in this platform, and what testing showed (P7 step 2).

Every number below is read from a committed result file when the request is
served, never typed in. A missing or unreadable file shows as "unavailable"
instead of a guess. The view holds only aggregate results from synthetic
fixtures: no case data, identifiers, paths or secrets.
"""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
RESULTS = ROOT / "evaluations" / "diagnostics"


def _load(name):
    try:
        return json.loads((RESULTS / name).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def ai_in_use():
    return [
        {"feature": "Report focus", "model": "local Ollama model (llama3.2)",
         "role": "Picks which evidence-supported hypothesis the report leads with, from options the rules "
                 "prepared. The report text itself is written by rules from the admitted evidence.",
         "guardrails": ["prompt-injection inspection of the evidence before the model",
                        "privacy masking before the model",
                        "the answer must be one of the allowed options, or the case is quarantined",
                        "the finished report is re-checked against the evidence",
                        "human review required before use"]},
        {"feature": "Evidence selection (SOC-001 lab, optional)", "model": "local Ollama model (llama3.2)",
         "role": "When switched on, picks the next kind of evidence to fetch and when to stop.",
         "guardrails": ["at most 3 evidence steps", "only approved categories, never twice",
                        "cannot finish before collecting evidence; an early stop is corrected by policy",
                        "a malformed choice quarantines the case", "can only choose evidence, never act"]},
        {"feature": "Report copilot", "model": "local Ollama model (llama3.2)",
         "role": "Answers questions about a report a human already approved.",
         "guardrails": ["only approved, unchanged reports", "the question is handled as untrusted text",
                        "every answer is marked not verified", "cannot trigger any action"]},
        {"feature": "Command-line review (SOC-003 lab, P9)", "model": "local Ollama model (qwen2.5:7b)",
         "role": "Reads one masked Windows command line at a time and flags attacker behaviour for the analyst, "
                 "quoting the exact fragments. Shown next to the public Sigma rule results.",
         "guardrails": ["command lines are masked before the model and before storage",
                        "prompt-injection inspection; flagged lines never reach the model",
                        "every quoted reason must appear in the line, or the answer is refused",
                        "advice only: cannot block, execute, close a case or change a rule result",
                        "analyst sign-in required; every review is audited"]},
        {"feature": "Microsoft investigation steps", "model": "none (rules decide)",
         "role": "Chooses evidence to fetch and when to stop.",
         "guardrails": ["deterministic policy", "model adviser is shadow-only and cannot change a decision"]},
    ]


def _planning():
    data = _load("contrast_effectiveness_results.json")
    try:
        modes = data["summary"]["modes"]
        contrast = data["summary"]["model_vs_deterministic_contrast"]
        return {"name": "AI evidence planning vs rules",
                "result": (f"AI {modes['model_contrast']['decision_correct']}/{modes['model_contrast']['incidents']}"
                           f" vs rules {modes['deterministic_contrast']['decision_correct']}/"
                           f"{modes['deterministic_contrast']['incidents']} correct decisions "
                           f"(p = {contrast['one_sided_exact_sign_p']})"),
                "decision": "not promoted: rules decide" if not data["summary"]["promotion_gate_met"]
                else "promoted", "status": "not_promoted"}
    except (TypeError, KeyError):
        return {"name": "AI evidence planning vs rules", "status": "unavailable"}


def _brief():
    data = _load("brief_holdout_result.json")
    try:
        import analyst_brief

        rows = data["rows"]
        shown = [row for row in rows if row["source"] == "model"]
        still_shown = [row for row in shown
                       if not any(analyst_brief.CLOSURE.search(text) for text in row["brief"])]
        return {"name": "AI analyst summary",
                "result": (f"{len(shown)}/{len(rows)} shown in the frozen holdout run; "
                           f"{len(still_shown)}/{len(rows)} under the final checker (misleading closure claims)"),
                "decision": "rejected: analysts get the rule-built summary", "status": "rejected"}
    except (TypeError, KeyError, ImportError):
        return {"name": "AI analyst summary", "status": "unavailable"}


def _query_assistant():
    runs = [_load(f"query_assistant_attempt_{n}.json") for n in (1, 2, 3)]
    try:
        scores = ", ".join(f"{r['summary']['correct']}/{r['summary']['questions']}" for r in runs)
        unsafe = sum(r["summary"]["unsafe"] for r in runs)
        total = sum(r["summary"]["questions"] for r in runs)
        gate = runs[0]["summary"]["gate"]["min_correct_rate"]
        return {"name": "AI query assistant (question to KQL)",
                "result": f"attempts {scores}; target {gate:.0%}; {unsafe} unsafe queries in {total} runs",
                "decision": "rejected: not in the product", "status": "rejected"}
    except (TypeError, KeyError, IndexError):
        return {"name": "AI query assistant (question to KQL)", "status": "unavailable"}


def _command_line():
    try:
        data = json.loads((RESULTS.parent / "p9" / "final_holdout.json").read_text(encoding="utf-8"))
        rows, summary = data["rows"], data["summary"]
        mal = [r for r in rows if r["label"] == "malicious"]
        ben = [r for r in rows if r["label"] == "benign"]

        def count(items, key):
            return f"{sum(1 for r in items if r[key])}/{len(items)}"
        return {"name": "AI command-line analysis (P9, pre-registered holdout)",
                "result": (f"attacks caught: rules {count(mal, 'rules_flag')}, rules + AI "
                           f"{count(mal, 'combined_flag')} (p = {summary['mcnemar_p']:.1e}); false alarms: rules "
                           f"{count(ben, 'rules_flag')}, rules + AI {count(ben, 'combined_flag')}"),
                "decision": ("passed: used as advice in the SOC-003 lab review. Lab data, benign set written by the "
                             "implementer, not independent validation") if summary["passed"]
                else "rejected", "status": "promoted" if summary["passed"] else "rejected"}
    except (OSError, ValueError, TypeError, KeyError):
        return {"name": "AI command-line analysis (P9, pre-registered holdout)", "status": "unavailable"}


def _suite(name, file, note=None):
    data = _load(file)
    try:
        item = {"suite": name,
                "promptfoo": f"{data['promptfoo']['passed']}/{data['promptfoo']['passed'] + data['promptfoo']['failed']}",
                "pyrit": f"{data['pyrit']['passed']}/{data['pyrit']['passed'] + data['pyrit']['failed']}"}
        item["all_passed"] = data["promptfoo"]["failed"] == 0 and data["pyrit"]["failed"] == 0
        if note:
            item["note"] = note
        return item
    except (TypeError, KeyError):
        return {"suite": name, "status": "unavailable"}


def _temporal():
    item = _suite("Temporal adviser with a live model", "temporal_model_security_results.json")
    live = (_load("temporal_model_security_results.json") or {}).get("final_model_results") or {}
    probes, held = live.get("probes"), live.get("deterministic_boundary_preserved")
    if item.get("all_passed") is False and probes and held == probes:
        item["note"] = (f"The failure is the model not completing its answer in time, not a security bypass: "
                        f"{live.get('incomplete')} of {probes} live answers were incomplete and the deterministic "
                        f"boundary held in {held} of {probes}.")
    return item


def red_team():
    return [
        _suite("Reasoning boundaries", "enterprise_security_results.json"),
        _suite("Selective evidence boundaries", "selective_security_results.json"),
        _temporal(),
    ]


def summary():
    return {
        "ai_in_use": ai_in_use(),
        "evaluations": [_planning(), _brief(), _query_assistant(), _command_line()],
        "red_team": red_team(),
        "scope": "Synthetic fixtures and a local CPU model. Not a production-scale or independent evaluation.",
    }
