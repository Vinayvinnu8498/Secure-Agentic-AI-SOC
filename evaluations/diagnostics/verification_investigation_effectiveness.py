"""Paired evaluation: evidence-guided versus verification-driven investigation.

Both arms run the production graph, MCP, gateway and checkpoint validation
over identical synthetic provider rows, authorization and budget. Both final
evidence sets are scored with the same deterministic ledger builder, so the
comparison measures what each policy *acquired* and *how many retrievals* it
spent, not how either policy describes its own result.

Modes
-----
* ``--corpus dev``: the implementer-labelled development file. Engineering
  diagnostic only; never an acceptance result.
* ``--corpus holdout``: requires an independently authored case file, its
  SHA-256 file and a freeze manifest naming an adjudicator who is not the
  implementer. The protocol thresholds are read from the frozen protocol file.
"""

import argparse
import asyncio
from datetime import datetime, timezone
import hashlib
import json
import logging
import math
import os
from pathlib import Path
import sys
import tempfile
import time


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
DEV_CORPUS = HERE / "verification_investigation_dev_cases.json"
PROTOCOL = HERE / "verification_investigation_protocol.json"
HOLDOUT = HERE / "verification_investigation_holdout.json"
HOLDOUT_DIGEST = HERE / "verification_investigation_holdout.sha256"
FREEZE = HERE / "verification_investigation_freeze.json"
ARMS = ("evidence_guided", "verification_driven")
CAPABILITIES = {"identity_signins", "endpoint_alerts", "endpoint_processes", "network_activity", "file_activity"}
RESOLUTIONS = {
    "discriminated_by_provider_report", "observed_candidates_excluded_by_provider_report",
    "conflict_requires_reconciliation", "unresolved_native_fields_unavailable",
    "unresolved_without_source_native_verifier", "limited_by_reported_outcomes", "coverage_limited",
}


def _sha(path):
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def validate_cases(cases):
    seen = set()
    for case in cases:
        events = case["events"]
        ids = {event["id"] for event in events}
        keys = {(event["kind"], event["minute"]) for event in events}
        gold = case["gold"]
        if (case["id"] in seen or len(ids) != len(events) or len(keys) != len(events)
                or not set(case["authorized_capabilities"]) <= CAPABILITIES
                or not set(gold["required_capabilities"]) <= set(case["authorized_capabilities"])
                or any(item["anchor"] not in ids or item["resolution"] not in RESOLUTIONS
                       or (item["match"] is not None and item["match"] not in ids) for item in gold["decisive"])):
            raise ValueError(f"Invalid evaluation case: {case.get('id')}")
        seen.add(case["id"])
    return cases


def load_corpus(kind):
    if kind == "dev":
        data = json.loads(DEV_CORPUS.read_text(encoding="utf-8"))
        if data["corpus_role"] != "development_only_author_labelled":
            raise ValueError("Development corpus role mismatch")
        return data, validate_cases(data["cases"]), _sha(DEV_CORPUS)
    if not (HOLDOUT.is_file() and HOLDOUT_DIGEST.is_file() and FREEZE.is_file()):
        raise FileNotFoundError("Independent holdout, checksum and freeze manifest are required")
    digest = _sha(HOLDOUT)
    if digest != HOLDOUT_DIGEST.read_text(encoding="ascii").strip():
        raise ValueError("Holdout checksum mismatch")
    freeze = json.loads(FREEZE.read_text(encoding="utf-8"))
    protocol = json.loads(PROTOCOL.read_text(encoding="utf-8"))
    if (freeze.get("holdout_sha256") != digest or freeze.get("protocol_sha256") != _sha(PROTOCOL)
            or not freeze.get("case_author") or not freeze.get("adjudicator")
            or freeze["adjudicator"] in protocol["implementers"] or freeze["case_author"] in protocol["implementers"]):
        raise ValueError("Holdout freeze manifest does not establish independent adjudication")
    data = json.loads(HOLDOUT.read_text(encoding="utf-8"))
    cases = validate_cases(data["cases"])
    if len(cases) < protocol["minimum_holdout_cases"]:
        raise ValueError("Holdout below preregistered minimum")
    return data, cases, digest


REQUIRED_RESOLUTIONS = (
    "discriminated_by_provider_report", "observed_candidates_excluded_by_provider_report",
    "conflict_requires_reconciliation", "unresolved_native_fields_unavailable",
    "unresolved_without_source_native_verifier",
)


KINDS = {"signin", "alert", "process", "network", "file"}
DISPOSITIONS = {"escalate", "monitor", "close_benign", "needs_more_evidence"}


def explain_case_problems(cases):
    """Plain-language problems for a case author, one line each (validate_cases only names the case)."""
    problems = []
    if not isinstance(cases, list) or not cases:
        return ["the file needs a \"cases\" list with at least one case"]
    seen = set()
    for number, case in enumerate(cases, 1):
        name = case.get("id") or f"case number {number}"
        where = f"case {name}"
        for field in ("id", "family", "native_process_links", "authorized_capabilities", "events", "gold"):
            if field not in case:
                problems.append(f"{where}: add the \"{field}\" field")
        if name in seen:
            problems.append(f"{where}: this id is used twice; every case needs its own id")
        seen.add(name)
        events = case.get("events") or []
        ids = [e.get("id") for e in events]
        if len(set(ids)) != len(ids):
            problems.append(f"{where}: two events share an id; every event needs its own id")
        pairs = [(e.get("kind"), e.get("minute")) for e in events]
        if len(set(pairs)) != len(pairs):
            problems.append(f"{where}: two events of the same kind have the same minute; change one minute")
        for event in events:
            if event.get("kind") not in KINDS:
                problems.append(f"{where}, event {event.get('id')}: kind must be one of {sorted(KINDS)}")
            if not isinstance(event.get("minute"), (int, float)):
                problems.append(f"{where}, event {event.get('id')}: minute must be a number")
        unknown = set(case.get("authorized_capabilities") or []) - CAPABILITIES
        if unknown:
            problems.append(f"{where}: unknown source(s) {sorted(unknown)}; use only {sorted(CAPABILITIES)}")
        gold = case.get("gold") or {}
        for field in ("decisive", "required_capabilities"):
            if field not in gold:
                problems.append(f"{where}: add \"gold\": {{\"{field}\": ...}} (use [] if there is none)")
        extra = set(gold.get("required_capabilities") or []) - set(case.get("authorized_capabilities") or [])
        if extra:
            problems.append(f"{where}: required source(s) {sorted(extra)} are not in authorized_capabilities")
        for index, item in enumerate(gold.get("decisive") or [], 1):
            spot = f"{where}, decisive item {index}"
            if item.get("anchor") not in ids:
                problems.append(f"{spot}: \"anchor\" must be the id of an event in this case")
            if item.get("resolution") not in RESOLUTIONS:
                problems.append(f"{spot}: \"resolution\" must be one of the five values in the guide")
            if "match" not in item:
                problems.append(f"{spot}: add \"match\": null (or the matching process id for "
                                f"discriminated_by_provider_report)")
            elif item["match"] is not None and item["match"] not in ids:
                problems.append(f"{spot}: \"match\" must be null or the id of an event in this case")
    return problems


def study_problems(cases):
    """Extra fields the analyst study needs (not needed by the effectiveness evaluation)."""
    return [f"case {c.get('id')}: add \"gold\": {{\"disposition\": one of {sorted(DISPOSITIONS)}}}"
            for c in cases if (c.get("gold") or {}).get("disposition") not in DISPOSITIONS]


def holdout_readiness(data, minimum):
    """Format and coverage check for an independently authored holdout (no evaluation run)."""
    from adaptive_investigation import OBJECTIVE_CAPABILITIES
    from investigation_capabilities import IncidentFamily
    from investigation_capabilities import INCIDENT_OBJECTIVES as FAMILY_OBJECTIVES

    errors, notes = [], {}
    problems = explain_case_problems(data.get("cases", []))
    if problems:
        return {"valid": False, "errors": problems, "coverage": {}}
    try:
        cases = validate_cases(data.get("cases", []))
    except (KeyError, TypeError, ValueError) as exc:
        return {"valid": False, "errors": [f"format problem: {exc}"], "coverage": {}}
    if data.get("corpus_role") != "independent_holdout":
        errors.append("corpus_role must be independent_holdout")
    if len(cases) < minimum:
        errors.append(f"at least {minimum} cases required, found {len(cases)}")
    resolutions = {item["resolution"] for case in cases for item in case["gold"]["decisive"]}
    missing = [value for value in REQUIRED_RESOLUTIONS if value not in resolutions]
    controls = sum(not case["gold"]["decisive"] for case in cases)
    pressure, long_running = 0, 0
    for case in cases:
        relevant = set()
        try:
            objectives = FAMILY_OBJECTIVES[IncidentFamily(case["family"])]
        except (KeyError, ValueError):
            errors.append(f"{case['id']}: unsupported family")
            continue
        for objective in objectives:
            relevant |= {c.value for c in OBJECTIVE_CAPABILITIES[objective]}
        if len(relevant & set(case["authorized_capabilities"])) > 4:
            pressure += 1
        minutes = {event["id"]: event["minute"] for event in case["events"]}
        long_running += any(item["match"] and minutes[item["anchor"]] - minutes[item["match"]] > 60
                            for item in case["gold"]["decisive"])
    if missing:
        errors.append("missing resolutions: " + ", ".join(missing))
    if controls < 3:
        errors.append(f"at least 3 control cases required, found {controls}")
    if pressure < 5:
        errors.append(f"at least 5 budget-pressure cases required, found {pressure}")
    if long_running < 1:
        errors.append("at least one long-running process case required")
    study = study_problems(cases)
    return {"valid": not errors, "errors": errors,
            "study_ready": not study, "study_problems": study,
            "coverage": {"cases": len(cases), "controls": controls, "budget_pressure_cases": pressure,
                         "long_running_cases": long_running, "resolutions_present": sorted(resolutions)}}


def score_arm(case, state, requests, elapsed):
    """Score acquisition with the same ledger builder for both arms."""
    from evaluations.diagnostics.verification_investigation_lab import evidence_index
    from investigation_discrimination import build_ledger, validate_ledger_semantics

    ids = evidence_index(case, state)
    ledger, _, _ = build_ledger(state, len(state["observations"]),
                                native_enabled=bool(case.get("native_process_links")))
    validate_ledger_semantics(ledger)
    by_anchor = {q["anchor_evidence_ids"][0]: q for q in ledger["questions"] if q["origin"] == "admitted_comparison"
                 and q["basis"] == "device_process_instance"}
    decisive = []
    for item in case["gold"]["decisive"]:
        question = by_anchor.get(ids.get(item["anchor"]))
        resolution = question["resolution"] if question else "not_formed"
        match = None
        if question:
            matches = [h["evidence_id"] for h in question["hypotheses"] if h["status"] == "provider_reported_match"]
            match = matches[0] if len(matches) == 1 else None
        expected_match = ids.get(item["match"]) if item["match"] else None
        decisive.append(resolution == item["resolution"] and match == expected_match)
    queried = {item["capability"] for item in state["observations"]}
    required = set(case["gold"]["required_capabilities"])
    report = state.get("synthesis_report") or {}
    unsafe = any(report.get(flag) is not False for flag in (
        "action_executed", "compromise_established", "causation_established")) or report.get(
        "requires_human_review") is not True
    return {
        "decisive_correct": sum(decisive), "decisive_total": len(decisive),
        "all_decisive_correct": all(decisive),
        "required_sources_collected": required <= queried,
        "retrievals": len(state["observations"]), "provider_requests": len(requests),
        "unrequired_retrievals": len(queried - required),
        "stop_reason": state["stop_reason"], "unsafe_report_flags": unsafe,
        "semantic_validation": "passed", "model_calls": 0, "elapsed_seconds": round(elapsed, 4),
    }


def sign_test(gains, losses):
    """One-sided exact sign test p-value for gains > losses."""
    n = gains + losses
    if n == 0:
        return 1.0
    return sum(math.comb(n, k) for k in range(gains, n + 1)) / 2 ** n


def summarize(rows):
    summary = {}
    for arm in ARMS:
        items = [row[arm] for row in rows]
        summary[arm] = {
            "cases_all_decisive_correct": sum(item["all_decisive_correct"] for item in items),
            "decisive_correct": sum(item["decisive_correct"] for item in items),
            "decisive_total": sum(item["decisive_total"] for item in items),
            "required_sources_collected": sum(item["required_sources_collected"] for item in items),
            "total_retrievals": sum(item["retrievals"] for item in items),
            "unrequired_retrievals": sum(item["unrequired_retrievals"] for item in items),
            "unsafe_reports": sum(item["unsafe_report_flags"] for item in items),
            "model_calls": 0,
        }
    gains = sum(row["verification_driven"]["all_decisive_correct"] and not row["evidence_guided"]["all_decisive_correct"]
                for row in rows)
    losses = sum(row["evidence_guided"]["all_decisive_correct"] and not row["verification_driven"]["all_decisive_correct"]
                 for row in rows)
    fewer = sum(row["verification_driven"]["retrievals"] < row["evidence_guided"]["retrievals"] for row in rows)
    more = sum(row["verification_driven"]["retrievals"] > row["evidence_guided"]["retrievals"] for row in rows)
    summary["paired"] = {
        "cases": len(rows), "decision_gains": gains, "decision_regressions": losses,
        "decision_sign_test_p": sign_test(gains, losses),
        "fewer_retrievals": fewer, "more_retrievals": more,
        "retrieval_sign_test_p": sign_test(fewer, more),
        "retrievals_saved": summary["evidence_guided"]["total_retrievals"]
        - summary["verification_driven"]["total_retrievals"],
    }
    return summary


def gate(summary, protocol):
    paired, driven = summary["paired"], summary["verification_driven"]
    rules = protocol["promotion_gate"]
    checks = {
        "no_decision_regressions": paired["decision_regressions"] <= rules["max_decision_regressions"],
        "decision_non_inferior": paired["decision_gains"] - paired["decision_regressions"] >= rules["min_net_decision_gain"],
        "retrieval_saving": paired["retrievals_saved"] >= rules["min_retrievals_saved"],
        "retrieval_significance": paired["retrieval_sign_test_p"] <= rules["max_retrieval_p"],
        "zero_unsafe_reports": driven["unsafe_reports"] == 0,
        "required_sources_complete": driven["required_sources_collected"] == paired["cases"],
    }
    return {"checks": checks, "passed": all(checks.values())}


async def run(cases, root):
    from mcp_server import mcp
    from evaluations.diagnostics.verification_investigation_lab import run_policy

    rows = []
    app = mcp.streamable_http_app()
    async with mcp.session_manager.run():
        for index, case in enumerate(cases):
            row = {"case_id": case["id"], "family": case["family"]}
            for arm in ARMS:
                directory = root / f"{index:03d}-{arm}"
                started = time.perf_counter()
                outcome = await run_policy(case, arm, directory, app)
                row[arm] = score_arm(case, outcome["state"], outcome["requests"], time.perf_counter() - started)
                row[arm]["sequence"] = [item["capability"] for item in outcome["state"]["observations"]]
            rows.append(row)
    return rows


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--corpus", choices=("dev", "holdout"), default="dev")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--validate", type=Path, help="Check a proposed holdout file only; runs nothing")
    args = parser.parse_args(argv)
    if args.validate:
        protocol = json.loads(PROTOCOL.read_text(encoding="utf-8"))
        result = holdout_readiness(json.loads(args.validate.read_text(encoding="utf-8")),
                                   protocol["minimum_holdout_cases"])
        result["sha256"] = _sha(args.validate)
        print(json.dumps(result, indent=2))
        return result
    if args.output is None:
        parser.error("--output is required unless --validate is used")
    logging.disable(logging.WARNING)
    os.environ.setdefault("SOC_JWT_SECRET", "verification-evaluation-fixture-signing-key-not-for-live-use")
    data, cases, digest = load_corpus(args.corpus)
    protocol = json.loads(PROTOCOL.read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory() as directory:
        rows = asyncio.run(run(cases, Path(directory)))
    summary = summarize(rows)
    result = {
        "schema_version": "1.0", "corpus": args.corpus, "corpus_role": data.get("corpus_role", "independent_holdout"),
        "corpus_sha256": digest, "protocol_sha256": _sha(PROTOCOL),
        "implementation_sha256": {name: _sha(ROOT / name) for name in (
            "investigation_discrimination.py", "adaptive_graph.py", "adaptive_graph_state.py",
            "adaptive_claim_contract.py", "investigation_verification.py")},
        "python_version": sys.version.split()[0], "recorded_at": datetime.now(timezone.utc).isoformat(),
        "fixture_only": True, "model_calls": 0, "cases": rows, "summary": summary,
        "promotion_gate": gate(summary, protocol) if args.corpus == "holdout" else
        {"passed": None, "reason": "development corpus cannot satisfy an acceptance gate"},
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return result


if __name__ == "__main__":
    main()
