"""Register item 7: counterbalanced analyst study, design check and analysis.

The study itself needs people (qualified analysts, a blinded adjudicator).
This tool makes their work executable and hard to bias:

  design    write a Latin-square schedule: every analyst works every arm,
            every arm sits in every position equally, no case repeats
  validate  check a schedule, observations and blinded adjudications for
            balance, completeness, blinding and identifier leakage
  analyze   compute the preregistered outcomes and the gate, refusing to run
            unless the frozen protocol hash matches

Usage:
  python evaluations/analyst_study/analyst_study.py design --analysts 6 --cases C01 ... C06
  python evaluations/analyst_study/analyst_study.py validate --study study.json
  python evaluations/analyst_study/analyst_study.py analyze --study study.json --freeze freeze.json
"""

import argparse
import hashlib
import json
import random
import re
import statistics
import sys
from pathlib import Path


HERE = Path(__file__).resolve().parent
PROTOCOL = HERE / "protocol.json"
ARMS = ("manual", "deterministic", "verification_driven")
SEVERITIES = ("none", "minor", "major", "critical")
ANALYST = re.compile(r"A\d{2}")
CASE = re.compile(r"C\d{2}")
EVIDENCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,95}")
OBSERVATION_KEYS = {
    "analyst", "case", "arm", "position", "disposition", "cited_evidence_ids", "active_seconds",
    "overrides", "rework", "confidence", "workload",
}
ADJUDICATION_KEYS = {"analyst", "case", "adjudicator_blinded", "decision_correct", "error_severity",
                     "unsupported_claim_accepted"}
WORKLOAD_KEYS = {"mental", "temporal", "effort", "frustration"}
PRIVATE = re.compile(r"@|\b\d{1,3}(?:\.\d{1,3}){3}\b|\b[0-9a-f]{8}-[0-9a-f]{4}-", re.IGNORECASE)


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def make_design(analysts, cases, seed=0):
    """Cyclic Latin square over arms; cases rotate so each meets each arm equally."""
    if analysts < len(ARMS) or analysts % len(ARMS):
        raise ValueError(f"analyst count must be a positive multiple of {len(ARMS)}")
    if len(cases) % len(ARMS) or len(set(cases)) != len(cases) or not all(CASE.fullmatch(c) for c in cases):
        raise ValueError(f"need distinct case IDs like C01, a multiple of {len(ARMS)}")
    per_arm = len(cases) // len(ARMS)
    rng = random.Random(seed)
    schedule = {}
    for index in range(analysts):
        arm_order = [ARMS[(index + offset) % len(ARMS)] for offset in range(len(ARMS))]
        # Analysts in the same group of three share the case blocks, so within
        # every group each block meets each arm once. Groups vary the blocks.
        rotation = (index // len(ARMS)) % len(cases)
        rotated = cases[rotation:] + cases[:rotation]
        blocks = [rotated[block * per_arm:(block + 1) * per_arm] for block in range(len(ARMS))]
        sessions = []
        for arm, block in zip(arm_order, blocks):
            block = list(block)
            rng.shuffle(block)
            sessions.extend({"case": case, "arm": arm} for case in block)
        for position, session in enumerate(sessions, 1):
            session["position"] = position
        schedule[f"A{index + 1:02d}"] = sessions
    return {"protocol_sha256": sha256(PROTOCOL), "arms": list(ARMS), "cases": list(cases), "schedule": schedule}


def _check_text(value, where, problems):
    if PRIVATE.search(json.dumps(value)):
        problems.append(f"{where}: looks like an email, IP address or GUID; use pseudonymous labels only")


def validate(study):
    problems = []
    protocol = json.loads(PROTOCOL.read_text(encoding="utf-8"))
    if study.get("protocol_sha256") != sha256(PROTOCOL):
        problems.append("protocol_sha256 does not match protocol.json (protocol changed after design)")
    cases, schedule = study.get("cases", []), study.get("schedule", {})
    if study.get("arms") != list(ARMS):
        problems.append("arms must be exactly " + ", ".join(ARMS))
    if len(schedule) < protocol["minimum_analysts"]:
        problems.append(f"at least {protocol['minimum_analysts']} analysts required")
    arm_case = {}
    first_arm = {arm: 0 for arm in ARMS}
    for analyst, sessions in schedule.items():
        if not ANALYST.fullmatch(analyst):
            problems.append(f"{analyst}: analyst IDs must look like A01")
        seen = [s["case"] for s in sessions]
        if sorted(seen) != sorted(cases):
            problems.append(f"{analyst}: must work every case exactly once")
        counts = {arm: sum(s["arm"] == arm for s in sessions) for arm in ARMS}
        if len(set(counts.values())) != 1:
            problems.append(f"{analyst}: arms are not balanced {counts}")
        if [s["position"] for s in sessions] != list(range(1, len(sessions) + 1)):
            problems.append(f"{analyst}: positions must run 1..{len(sessions)}")
        if sessions:
            first_arm[sessions[0]["arm"]] = first_arm.get(sessions[0]["arm"], 0) + 1
        for s in sessions:
            arm_case.setdefault((s["case"], s["arm"]), 0)
            arm_case[(s["case"], s["arm"])] += 1
    if schedule and len(set(first_arm.values())) != 1:
        problems.append(f"order effects not counterbalanced: first arm counts {first_arm}")
    per_cell = {arm_case.get((case, arm), 0) for case in cases for arm in ARMS}
    if schedule and len(per_cell) != 1:
        problems.append("each case must meet each arm equally often across analysts")

    planned = {(a, s["case"]): s for a, sessions in schedule.items() for s in sessions}
    observations = study.get("observations", [])
    adjudications = study.get("adjudications", [])
    for item in observations:
        key = (item.get("analyst"), item.get("case"))
        where = f"observation {key}"
        if set(item) != OBSERVATION_KEYS:
            problems.append(f"{where}: fields must be exactly {sorted(OBSERVATION_KEYS)}")
            continue
        plan = planned.get(key)
        if plan is None or plan["arm"] != item["arm"] or plan["position"] != item["position"]:
            problems.append(f"{where}: does not match the frozen schedule")
        if item["disposition"] not in protocol["dispositions"]:
            problems.append(f"{where}: disposition must be one of {protocol['dispositions']}")
        if type(item["active_seconds"]) not in (int, float) or not 0 < item["active_seconds"] <= 4 * 3600:
            problems.append(f"{where}: active_seconds must be between 1 and 14400")
        if not all(type(e) is str and EVIDENCE.fullmatch(e) for e in item["cited_evidence_ids"]):
            problems.append(f"{where}: cited_evidence_ids must be evidence labels")
        if type(item["overrides"]) is not int or item["overrides"] < 0 or type(item["rework"]) is not bool:
            problems.append(f"{where}: overrides is a count and rework is true/false")
        if item["confidence"] not in (1, 2, 3, 4, 5):
            problems.append(f"{where}: confidence is 1..5")
        if set(item["workload"]) != WORKLOAD_KEYS or not all(
                type(v) is int and 0 <= v <= 100 for v in item["workload"].values()):
            problems.append(f"{where}: workload needs {sorted(WORKLOAD_KEYS)} scored 0..100")
        _check_text(item, where, problems)
    for item in adjudications:
        key = (item.get("analyst"), item.get("case"))
        where = f"adjudication {key}"
        if set(item) != ADJUDICATION_KEYS:
            problems.append(f"{where}: fields must be exactly {sorted(ADJUDICATION_KEYS)} (no arm: adjudication is blind)")
            continue
        if item["adjudicator_blinded"] is not True:
            problems.append(f"{where}: adjudicator must be blinded to the arm")
        if type(item["decision_correct"]) is not bool or type(item["unsupported_claim_accepted"]) is not bool:
            problems.append(f"{where}: decision_correct and unsupported_claim_accepted are true/false")
        if item["error_severity"] not in SEVERITIES:
            problems.append(f"{where}: error_severity must be one of {SEVERITIES}")
        if item["decision_correct"] and item["error_severity"] != "none":
            problems.append(f"{where}: a correct decision has error_severity none")
        if key not in planned:
            problems.append(f"{where}: not in the schedule")
        _check_text(item, where, problems)
    for name, items in (("observations", observations), ("adjudications", adjudications)):
        keys = [(i.get("analyst"), i.get("case")) for i in items]
        if len(keys) != len(set(keys)):
            problems.append(f"{name}: duplicate analyst/case entries")
    return problems


def _bootstrap(values, rng, rounds=5000):
    means = sorted(statistics.fmean(rng.choices(values, k=len(values))) for _ in range(rounds))
    return means[int(0.025 * rounds)], means[int(0.975 * rounds) - 1]


def analyze(study, freeze):
    protocol = json.loads(PROTOCOL.read_text(encoding="utf-8"))
    if freeze.get("protocol_sha256") != sha256(PROTOCOL) or study.get("protocol_sha256") != sha256(PROTOCOL):
        raise ValueError("protocol hash differs from the frozen value; analysis refused")
    problems = validate(study)
    if problems:
        raise ValueError("study is invalid: " + "; ".join(problems[:5]))
    planned = {(a, s["case"]) for a, sessions in study["schedule"].items() for s in sessions}
    observed = {(o["analyst"], o["case"]): o for o in study["observations"]}
    judged = {(j["analyst"], j["case"]): j for j in study["adjudications"]}
    if set(observed) != planned or set(judged) != planned:
        raise ValueError("every scheduled session needs one observation and one blinded adjudication")

    gate = protocol["gate"]
    rng = random.Random(protocol["analysis_seed"])
    per_analyst = {}
    for (analyst, case), obs in observed.items():
        cell = per_analyst.setdefault(analyst, {arm: {"correct": [], "seconds": []} for arm in ARMS})
        cell[obs["arm"]]["correct"].append(1.0 if judged[(analyst, case)]["decision_correct"] else 0.0)
        cell[obs["arm"]]["seconds"].append(obs["active_seconds"])
    arms = {}
    for arm in ARMS:
        rows = [o for o in observed.values() if o["arm"] == arm]
        verdicts = [judged[(o["analyst"], o["case"])] for o in rows]
        arms[arm] = {
            "sessions": len(rows),
            "accuracy": round(statistics.fmean(v["decision_correct"] for v in verdicts), 4),
            "median_active_seconds": statistics.median(o["active_seconds"] for o in rows),
            "critical_errors": sum(v["error_severity"] == "critical" for v in verdicts),
            "unsupported_claims_accepted": sum(v["unsupported_claim_accepted"] for v in verdicts),
            "rework_rate": round(statistics.fmean(o["rework"] for o in rows), 4),
            "mean_overrides": round(statistics.fmean(o["overrides"] for o in rows), 4),
        }
    comparisons = {}
    for arm in ("deterministic", "verification_driven"):
        accuracy = [statistics.fmean(c[arm]["correct"]) - statistics.fmean(c["manual"]["correct"])
                    for c in per_analyst.values()]
        saving = [1 - statistics.median(c[arm]["seconds"]) / statistics.median(c["manual"]["seconds"])
                  for c in per_analyst.values()]
        accuracy_ci, saving_ci = _bootstrap(accuracy, rng), _bootstrap(saving, rng)
        passes = {
            "non_inferior_accuracy": accuracy_ci[0] > -gate["accuracy_non_inferiority_margin"],
            "material_time_saving": saving_ci[0] >= gate["minimum_time_saving"],
            "no_added_critical_errors": arms[arm]["critical_errors"] <= arms["manual"]["critical_errors"],
            "no_unsupported_claims_accepted": arms[arm]["unsupported_claims_accepted"] == 0,
        }
        comparisons[f"{arm}_vs_manual"] = {
            "accuracy_difference_mean": round(statistics.fmean(accuracy), 4),
            "accuracy_difference_95ci": [round(v, 4) for v in accuracy_ci],
            "time_saving_mean": round(statistics.fmean(saving), 4),
            "time_saving_95ci": [round(v, 4) for v in saving_ci],
            "checks": passes,
            "gate": "passed" if all(passes.values()) else "failed",
        }
    return {"protocol_sha256": sha256(PROTOCOL), "analysts": len(per_analyst), "arms": arms,
            "comparisons": comparisons,
            "note": "Local analysis of supplied observations. Enterprise closure still needs independent review."}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    design = commands.add_parser("design")
    design.add_argument("--analysts", type=int, required=True)
    design.add_argument("--cases", nargs="+", required=True)
    design.add_argument("--seed", type=int, default=0)
    check = commands.add_parser("validate")
    check.add_argument("--study", required=True)
    run = commands.add_parser("analyze")
    run.add_argument("--study", required=True)
    run.add_argument("--freeze", required=True)
    args = parser.parse_args(argv)
    if args.command == "design":
        print(json.dumps(make_design(args.analysts, args.cases, args.seed), indent=2))
        return 0
    study = json.loads(Path(args.study).read_text(encoding="utf-8"))
    if args.command == "validate":
        problems = validate(study)
        print(json.dumps({"valid": not problems, "problems": problems}, indent=2))
        return 0 if not problems else 1
    freeze = json.loads(Path(args.freeze).read_text(encoding="utf-8"))
    print(json.dumps(analyze(study, freeze), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
