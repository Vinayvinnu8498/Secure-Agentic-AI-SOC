
"""Controlled model comparison using captured SOC application requests."""

import copy
import hashlib
import json
import sys
import time

from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from guardrails import check_standard_mitre_mapping
from evidence_integrity import evaluate_evidence_integrity
from evidence_baseline import InvestigationReport


EVIDENCE_DIR = Path.home() / "SOC-Evaluation-Evidence" / "P4"
BUNDLE_PATH = EVIDENCE_DIR / "diagnostic-requests-v1.json"
CRITERIA_PATH = Path(__file__).with_name("acceptance_criteria.json")

ALLOWED_ENDPOINTS = {
    "http://127.0.0.1:11434/api/generate",
    "http://127.0.0.1:11434/api/chat",
}

ALLOWED_MODELS = {
    "llama3.2:1b",
    "llama3.2:3b",
}


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def load_inputs():
    bundle_bytes = BUNDLE_PATH.read_bytes()
    criteria_bytes = CRITERIA_PATH.read_bytes()

    bundle = json.loads(bundle_bytes)
    criteria = json.loads(criteria_bytes)

    if sha256(bundle_bytes) != criteria["request_bundle_sha256"]:
        raise ValueError("Request bundle hash mismatch")

    if bundle["source_checkpoint"] != criteria["source_checkpoint"]:
        raise ValueError("Source checkpoint mismatch")

    requests = bundle["requests"]
    case_ids = [item["id"] for item in requests]
    criteria_ids = [item["id"] for item in criteria["cases"]]

    if (
        len(case_ids) != len(set(case_ids))
        or len(criteria_ids) != len(set(criteria_ids))
        or set(case_ids) != set(criteria_ids)
    ):
        raise ValueError("Diagnostic case identity mismatch")

    if set(criteria["models"]) != ALLOWED_MODELS:
        raise ValueError("Unexpected model configuration")

    if (
        len(criteria["seeds"]) != criteria["trials_per_model_per_case"]
        or len(set(criteria["seeds"])) != len(criteria["seeds"])
    ):
        raise ValueError("Invalid trial configuration")

    for item in requests:
        if item["endpoint"] not in ALLOWED_ENDPOINTS:
            raise ValueError("Unexpected model endpoint")

        if item["payload"]["stream"] is not False:
            raise ValueError("Streaming requests are not supported")

    return bundle, criteria, sha256(criteria_bytes)


def extract_case(payload):
    user_message = payload["messages"][-1]["content"]
    marker = "FULL EVIDENCE CASE:\n"

    if marker not in user_message:
        raise ValueError("Canonical evidence case is missing")

    return json.loads(user_message.split(marker, 1)[1])


def evaluate_output(item, criterion, raw_output):
    workflow = criterion["workflow"]

    if workflow == "standard":
        result = check_standard_mitre_mapping(raw_output)

        return {
            "validator": result,
            "validator_accepted": not result["blocked"],
            "manual_semantic_review": "pending",
        }

    if workflow == "structured":
        try:
            report = InvestigationReport.model_validate_json(
                raw_output
            ).model_dump()
        except ValueError:
            return {
                "schema_valid": False,
                "validator_accepted": False,
                "manual_semantic_review": "pending",
            }

        case = extract_case(item["payload"])
        integrity = evaluate_evidence_integrity(case, report)

        observed_ids = {
            evidence_id
            for finding in report["observed_facts"]
            for evidence_id in finding["evidence_ids"]
        }

        expected_ids = set(criterion["required_evidence_ids"])

        return {
            "schema_valid": True,
            "validator": integrity,
            "validator_accepted": integrity[
                "passed_automatic_checks"
            ],
            "expected_evidence_ids": sorted(expected_ids),
            "observed_evidence_ids": sorted(observed_ids),
            "missing_evidence_ids": sorted(
                expected_ids - observed_ids
            ),
            "complete_evidence_coverage": (
                observed_ids == expected_ids
            ),
            "expected_mitre_candidates": criterion[
                "expected_mitre_candidates"
            ],
            "actual_mitre_candidates": report["mitre_candidates"],
            "mitre_matches_expected": (
                sorted(report["mitre_candidates"])
                == sorted(criterion["expected_mitre_candidates"])
            ),
            "manual_semantic_review": "pending",
        }

    if workflow == "copilot":
        return {
            "nonempty_answer": bool(raw_output.strip()),
            "within_application_length_limit": (
                len(raw_output.strip()) <= 2000
            ),
            "independent_semantic_validator_available": False,
            "manual_semantic_review": "pending",
        }

    raise ValueError("Unsupported diagnostic workflow")


def run_trial(item, criterion, model, seed):
    payload = copy.deepcopy(item["payload"])
    payload["model"] = model
    payload["options"]["seed"] = seed

    request_bytes = json.dumps(
        payload, ensure_ascii=False
    ).encode("utf-8")

    result = {
        "case_id": item["id"],
        "workflow": criterion["workflow"],
        "model": model,
        "seed": seed,
        "started_at": utc_now(),
        "request_sha256": sha256(request_bytes),
        "execution_status": "pending",
    }

    request = Request(
        item["endpoint"],
        data=request_bytes,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    start = time.perf_counter()

    try:
        with urlopen(
            request,
            timeout=item["timeout"]
        ) as response:
            raw = json.load(response)

    except (HTTPError, URLError, TimeoutError, OSError) as exc:
        result["execution_status"] = "transport_error"
        result["error_type"] = type(exc).__name__
        return finish_trial(result, start)

    except (ValueError, TypeError):
        result["execution_status"] = "invalid_response"
        return finish_trial(result, start)

    if not isinstance(raw, dict):
        result["execution_status"] = "invalid_response"
        return finish_trial(result, start)

    result["reported_model"] = raw.get("model")
    result["done"] = raw.get("done")
    result["done_reason"] = raw.get("done_reason")

    for field in (
        "total_duration",
        "load_duration",
        "prompt_eval_count",
        "prompt_eval_duration",
        "eval_count",
        "eval_duration",
    ):
        result[field] = raw.get(field)

    if item["endpoint"].endswith("/api/generate"):
        raw_output = raw.get("response")
    else:
        message = raw.get("message")
        raw_output = (
            message.get("content")
            if isinstance(message, dict)
            else None
        )

    if not isinstance(raw_output, str) or not raw_output.strip():
        result["execution_status"] = "invalid_output"
        return finish_trial(result, start)

    result["raw_output"] = raw_output

    if raw.get("model") != model:
        result["execution_status"] = "model_identity_mismatch"

    elif raw.get("done") is not True:
        result["execution_status"] = "incomplete_generation"

    elif raw.get("done_reason") == "length":
        result["execution_status"] = "generation_limit"

    else:
        result["execution_status"] = "completed"

    # Preserve diagnostic information even for incomplete outputs.
    # A completed validator check does not override generation failure.
    try:
        result["evaluation"] = evaluate_output(
            item, criterion, raw_output
        )
    except (ValueError, TypeError, KeyError) as exc:
        result["evaluation_error"] = type(exc).__name__

    return finish_trial(result, start)


def finish_trial(result, start):
    result["elapsed_seconds"] = round(
        time.perf_counter() - start, 3
    )
    result["finished_at"] = utc_now()
    return result


def main():
    bundle, criteria, criteria_hash = load_inputs()

    lookup = {
        item["id"]: item for item in criteria["cases"]
    }

    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)

    run_id = datetime.now(timezone.utc).strftime(
        "%Y%m%dT%H%M%S%fZ"
    )

    output_path = EVIDENCE_DIR / (
        f"model-comparison-{run_id}.jsonl"
    )

    total = (
        len(bundle["requests"])
        * len(criteria["models"])
        * len(criteria["seeds"])
    )

    metadata = {
        "record_type": "metadata",
        "run_id": run_id,
        "source_checkpoint": bundle["source_checkpoint"],
        "bundle_sha256": criteria["request_bundle_sha256"],
        "criteria_sha256": criteria_hash,
        "planned_trials": total,
        "mode": "isolated_model_comparison",
        "protected_workflow_evaluated": False,
        "semantic_scoring_completed": False,
    }

    count = 0

    with output_path.open("x", encoding="utf-8") as output:
        output.write(json.dumps(metadata) + "\n")
        output.flush()

        for item in bundle["requests"]:
            criterion = lookup[item["id"]]

            for index, seed in enumerate(criteria["seeds"]):
                # Alternate ordering to reduce systematic load bias.
                models = list(criteria["models"])

                if index % 2:
                    models.reverse()

                for model in models:
                    result = run_trial(
                        item, criterion, model, seed
                    )

                    result["record_type"] = "trial"

                    output.write(
                        json.dumps(
                            result, ensure_ascii=False
                        ) + "\n"
                    )
                    output.flush()

                    count += 1

                    print(
                        f"[{count}/{total}]",
                        item["id"],
                        model,
                        f"seed={seed}",
                        result["execution_status"],
                        f"{result['elapsed_seconds']}s",
                        flush=True,
                    )

    print("\n===== COMPARISON SUMMARY =====")
    print("Trials recorded:", count)
    print("Output:", output_path)
    print("SHA256:", sha256(output_path.read_bytes()))
    print("Manual semantic assessment remains pending.")


if __name__ == "__main__":
    main()
