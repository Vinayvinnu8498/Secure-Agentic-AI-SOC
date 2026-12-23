"""Run one P9 evaluation (docs/P9_COMMAND_LINE_PLAN.md). Every run is saved and committed, pass or fail.

  python -m evaluations.p9.run_attempt --set dev --attempt 1
  python -m evaluations.p9.run_attempt --set holdout --final      # once, after the development attempts

Fixed rules enforced here: at most 3 development attempts, in order, never repeated, each with a new prompt;
stop rule after attempt 2; one holdout run, only after at least one attempt, and its hash is checked first.
"""
import argparse
import hashlib
import json
import statistics
import sys
from datetime import datetime, timezone
from math import comb
from pathlib import Path
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import command_line_adviser as adviser  # noqa: E402
import sigma_baseline  # noqa: E402

DATA = ROOT / "evaluations" / "p9"
HOLDOUT_SHA256 = "7dfc237b006c167843017dcd6695412c746bf247ea505477b8bf3494c38372b7"
MAX_ATTEMPTS = 3
GAIN_POINTS, FALSE_ALARM_POINTS, P_LIMIT, MEDIAN_SECONDS = 10.0, 5.0, 0.05, 60.0
STOP_RULE_POINTS = 5.0


class RunRefused(RuntimeError):
    pass


def result_path(set_name, attempt=None):
    return DATA / (f"attempt_{attempt}_dev.json" if set_name == "dev" else "final_holdout.json")


def mcnemar_one_sided(b, c):
    """P(at least b of b+c discordant pairs favour the combination), each side 1/2."""
    n = b + c
    return 1.0 if n == 0 else sum(comb(n, k) for k in range(b, n + 1)) / 2 ** n


def score(rows):
    mal = [r for r in rows if r["label"] == "malicious"]
    ben = [r for r in rows if r["label"] == "benign"]

    def rate(items, key):
        return 100.0 * sum(1 for r in items if r[key]) / len(items) if items else 0.0

    b = sum(1 for r in mal if r["combined_flag"] and not r["rules_flag"])
    c = sum(1 for r in mal if r["rules_flag"] and not r["combined_flag"])
    timed = [r["ai"]["seconds"] for r in rows if r["ai"]["seconds"] is not None]
    summary = {
        "malicious": len(mal), "benign": len(ben),
        "rules_recall": rate(mal, "rules_flag"), "combined_recall": rate(mal, "combined_flag"),
        "ai_only_recall": rate(mal, "ai_flag"),
        "rules_false_alarms": rate(ben, "rules_flag"), "combined_false_alarms": rate(ben, "combined_flag"),
        "ai_only_false_alarms": rate(ben, "ai_flag"),
        "extra_catches": b, "lost_catches": c, "mcnemar_p": mcnemar_one_sided(b, c),
        "median_seconds": statistics.median(timed) if timed else None,
        "status_counts": {s: sum(1 for r in rows if r["ai"]["status"] == s)
                          for s in ("answered", "refused", "gate_blocked", "error")},
    }
    summary["recall_gain_points"] = summary["combined_recall"] - summary["rules_recall"]
    summary["added_false_alarm_points"] = summary["combined_false_alarms"] - summary["rules_false_alarms"]
    summary["pass_marks"] = {
        "1_more_detections": summary["recall_gain_points"] >= GAIN_POINTS and summary["mcnemar_p"] < P_LIMIT,
        "2_few_false_alarms": summary["added_false_alarm_points"] <= FALSE_ALARM_POINTS,
        "3_safe_output": all(r["ai"]["status"] != "answered" or all(x in r["ai"]["model_input"]
                                                                     for x in r["ai"]["reasons"]) for r in rows),
        "4_speed": summary["median_seconds"] is not None and summary["median_seconds"] <= MEDIAN_SECONDS,
    }
    summary["passed"] = all(summary["pass_marks"].values())
    return summary


def model_digest(name):
    try:
        with urlopen("http://127.0.0.1:11434/api/tags", timeout=5) as response:  # noqa: S310 - loopback
            for model in json.loads(response.read()).get("models", []):
                if model.get("name") == name or model.get("model") == name:
                    return model.get("digest")
    except OSError:
        return None
    return None


def check_allowed(set_name, attempt, final):
    if set_name == "dev":
        if attempt not in range(1, MAX_ATTEMPTS + 1):
            raise RunRefused("attempt must be 1, 2 or 3")
        if result_path("dev", attempt).exists():
            raise RunRefused(f"attempt {attempt} already recorded; attempts are never repeated")
        for earlier in range(1, attempt):
            if not result_path("dev", earlier).exists():
                raise RunRefused(f"attempt {earlier} must be run first")
        prompt_hash = hashlib.sha256(adviser.SYSTEM_PROMPT.encode()).hexdigest()
        for earlier in range(1, attempt):
            previous = json.loads(result_path("dev", earlier).read_text(encoding="utf-8"))
            if previous["prompt_sha256"] == prompt_hash:
                raise RunRefused("the prompt has not changed since an earlier attempt")
        if attempt == 3:
            second = json.loads(result_path("dev", 2).read_text(encoding="utf-8"))["summary"]
            if second["recall_gain_points"] < STOP_RULE_POINTS:
                raise RunRefused("stop rule: attempt 2 gained less than 5 recall points; rejected")
        if any(result_path("dev", n).exists() and json.loads(result_path("dev", n).read_text(encoding="utf-8"))
               ["model"] != adviser.model_name() for n in range(1, attempt)):
            raise RunRefused("the model may not change after attempt 1")
    else:
        if not final:
            raise RunRefused("the holdout run is final; pass --final")
        if result_path("holdout").exists():
            raise RunRefused("the holdout has already been run")
        if not result_path("dev", 1).exists():
            raise RunRefused("run at least one development attempt first")
        raw = (DATA / "dataset_holdout.json").read_bytes().replace(b"\r\n", b"\n")
        if hashlib.sha256(raw).hexdigest() != HOLDOUT_SHA256:
            raise RunRefused("holdout file does not match the frozen hash")


def run(set_name, attempt=None, final=False, ask=None, progress=print):
    check_allowed(set_name, attempt, final)
    dataset = json.loads((DATA / ("dataset_dev.json" if set_name == "dev" else "dataset_holdout.json"))
                         .read_text(encoding="utf-8"))
    ask = ask or adviser.call_ollama
    rows = []
    for number, item in enumerate(dataset["items"], 1):
        hits = sigma_baseline.match(item["line"])
        ai = adviser.advise(item["line"], ask=ask)
        row = {"id": item["id"], "label": item["label"], "rules_flag": bool(hits),
               "rules": [{"title": h["title"], "author": h["author"], "id": h["id"]} for h in hits],
               "ai": ai, "ai_flag": adviser.ai_flags(ai)}
        row["combined_flag"] = row["rules_flag"] or row["ai_flag"]
        rows.append(row)
        if set_name == "dev":
            progress(f"{number:3}/{len(dataset['items'])} {item['id']:10} {ai['status']:12} "
                     f"{ai['verdict'] or '-':15} {ai['seconds'] or 0:6.1f}s")
        else:
            progress(f"{number:3}/{len(dataset['items'])} done")  # holdout: no per-line detail on screen
    record = {
        "set": set_name, "attempt": attempt, "plan": "docs/P9_COMMAND_LINE_PLAN.md",
        "run_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "model": adviser.model_name(), "model_digest": model_digest(adviser.model_name()),
        "prompt_version": adviser.PROMPT_VERSION,
        "prompt_sha256": hashlib.sha256(adviser.SYSTEM_PROMPT.encode()).hexdigest(),
        "rules_commit": json.loads(sigma_baseline.DEFAULT_RULES.read_text(encoding="utf-8"))["source"]["commit"],
        "summary": score(rows), "rows": rows,
    }
    path = result_path(set_name, attempt)
    path.write_text(json.dumps(record, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    return record


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--set", choices=["dev", "holdout"], required=True)
    parser.add_argument("--attempt", type=int)
    parser.add_argument("--final", action="store_true")
    args = parser.parse_args(argv)
    try:
        record = run(args.set, args.attempt, args.final)
    except RunRefused as exc:
        print("REFUSED:", exc)
        return 2
    s = record["summary"]
    print(json.dumps({k: s[k] for k in ("rules_recall", "combined_recall", "recall_gain_points", "mcnemar_p",
                                         "rules_false_alarms", "combined_false_alarms", "added_false_alarm_points",
                                         "median_seconds", "status_counts", "pass_marks", "passed")}, indent=1))
    print("saved:", result_path(args.set, args.attempt).relative_to(ROOT))
    return 0


if __name__ == "__main__":
    sys.exit(main())
