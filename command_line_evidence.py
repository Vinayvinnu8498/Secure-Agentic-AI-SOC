"""P9 step 6a: bring a command line into evidence safely.

The raw command line exists only inside this call: public Sigma rules run on it (they need the real text), then it
is masked (command_line_privacy) and only the masked text, the mask counts and the rule matches (with authors, as
the Detection Rule License requires) are returned. Callers must not keep the raw value.

A line that cannot be masked (empty, too long, control characters) is refused, not stored.
"""
import json
from functools import lru_cache
from pathlib import Path

import sigma_baseline
from command_line_privacy import CommandLineMaskingError, mask_command_line

SOC003_CASE = Path(__file__).resolve().parent / "Data" / "synthetic_case_003_processes.json"
MAX_LINES_PER_CASE = 12


class CommandLineEvidenceError(ValueError):
    pass


@lru_cache(maxsize=1)
def rules_source():
    data = json.loads(sigma_baseline.DEFAULT_RULES.read_text(encoding="utf-8"))
    return {"repository": data["source"]["repository"], "tag": data["source"]["tag"],
            "commit": data["source"]["commit"], "licence": "Detection Rule License 1.1"}


def ingest_command_line(raw):
    """Raw command line -> {command_line (masked), masked_counts, rule_matches}. The raw text is not returned."""
    try:
        masked, counts = mask_command_line(raw)
    except CommandLineMaskingError as exc:
        raise CommandLineEvidenceError(f"Command line refused: {exc}") from None
    matches = [{"title": h["title"], "id": h["id"], "author": h["author"], "level": h["level"]}
               for h in sigma_baseline.match(raw)]
    return {"command_line": masked, "masked_counts": dict(counts), "rule_matches": matches}


def load_soc003_events():
    """SOC-003 process events, each ingested; raw command lines are dropped here."""
    case = json.loads(SOC003_CASE.read_text(encoding="utf-8"))
    if case.get("alert_id") != "SOC-003" or case.get("synthetic") is not True:
        raise CommandLineEvidenceError("Unexpected SOC-003 case file")
    events = case["events"]
    if not 1 <= len(events) <= MAX_LINES_PER_CASE:
        raise CommandLineEvidenceError("SOC-003 must have 1 to 12 process events")
    out = []
    for event in events:
        if event.get("type") != "process_creation":
            raise CommandLineEvidenceError("SOC-003 events must be process_creation")
        out.append({"event_id": event["event_id"], "time": event["time"], "source": event["source"],
                    **ingest_command_line(event["command_line"])})
    return {"alert_id": "SOC-003", "scenario": case["scenario"], "synthetic": True,
            "known_gaps": list(case["known_gaps"]), "events": out, "rules_source": rules_source()}
