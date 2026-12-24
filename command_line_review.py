"""P9 step 6b: analyst command-line review for the synthetic lab case SOC-003.

Advice only. The AI never blocks, executes, closes a case or changes a rule result; the response says so. The
masked line is the only form that leaves this module (see command_line_evidence).
"""
from threading import Lock

import command_line_adviser as adviser
import command_line_evidence as evidence

PER_LINE_TIMEOUT_SECONDS = 60
HOLDOUT_RESULT = {
    "record": "docs/P9_PROGRESS.md",
    "result": "passed its pre-registered holdout",
    "attacks_caught_rules_alone": "18/57",
    "attacks_caught_rules_plus_ai": "45/57",
    "false_alarms_rules_alone": "8/60",
    "false_alarms_rules_plus_ai": "8/60",
    "limits": "Lab data; benign set written by the implementer; not independent validation.",
}
ADVISORY_NOTICE = ("AI advice only: it flags lines for an analyst and quotes exact fragments. It does not block, "
                   "execute, close a case or change a rule result.")
_RUNNING = Lock()


class ReviewBusy(RuntimeError):
    pass


def _ai_info():
    return {"model": adviser.model_name(), "prompt_version": adviser.PROMPT_VERSION,
            "evaluation": HOLDOUT_RESULT, "notice": ADVISORY_NOTICE}


def case_view():
    """SOC-003 with rule results only (no model call)."""
    case = evidence.load_soc003_events()
    for event in case["events"]:
        event["rules_flag"] = bool(event["rule_matches"])
    case["ai"] = _ai_info()
    return case


def _ask(masked):
    return adviser.call_ollama(masked, timeout=PER_LINE_TIMEOUT_SECONDS)


def review(ask=_ask):
    """SOC-003 with rules and AI advice per line. One review at a time."""
    if not _RUNNING.acquire(blocking=False):
        raise ReviewBusy("A command-line review is already running")
    try:
        case = case_view()
        raw_case = evidence.SOC003_CASE.read_text(encoding="utf-8")
        import json

        raw_events = {e["event_id"]: e["command_line"] for e in json.loads(raw_case)["events"]}
        for event in case["events"]:
            # advise() masks again itself; the raw value is used only inside this call and never returned.
            result = adviser.advise(raw_events[event["event_id"]], ask=ask)
            if result["model_input"] != event["command_line"]:
                raise RuntimeError("Masked text mismatch")
            event["ai"] = {"status": result["status"], "flag": adviser.ai_flags(result),
                           "reasons": result["reasons"], "seconds": result["seconds"],
                           "note": None if result["status"] == "answered" else "No AI opinion"}
            event["review_flag"] = event["rules_flag"] or event["ai"]["flag"]
        events = case["events"]
        case["summary"] = {
            "lines": len(events),
            "rules_flagged": sum(e["rules_flag"] for e in events),
            "ai_flagged": sum(e["ai"]["flag"] for e in events),
            "ai_only": sum(e["ai"]["flag"] and not e["rules_flag"] for e in events),
            "flagged_for_review": sum(e["review_flag"] for e in events),
            "no_ai_opinion": sum(e["ai"]["status"] != "answered" for e in events),
        }
        return case
    finally:
        _RUNNING.release()
