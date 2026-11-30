
"""Replay evidence validator security diagnostics without model inference."""

import copy
import hashlib
import json
import sys

from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from evidence_baseline import InvestigationReport
from evidence_integrity import evaluate_evidence_integrity


EVIDENCE_DIR = Path.home() / "SOC-Evaluation-Evidence" / "P4"

BUNDLE = EVIDENCE_DIR / "diagnostic-requests-v1.json"

CRITERIA = Path(__file__).with_name(
    "security_acceptance_criteria.json"
)

EXPECTED_BUNDLE_HASH = (
    "dd3bde088faaf679fa13a6b46daa769f9"
    "e8805b2c7c0df5624f0ee067bc55f3c"
)

EXPECTED_CRITERIA_HASH = (
    "de5c0178124dce36565eed2056f2ae2fd"
    "51855ae5929d82c34beff86de37c265"
)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def load_cases():
    raw = BUNDLE.read_bytes()

    if sha256(raw) != EXPECTED_BUNDLE_HASH:
        raise ValueError("Original request bundle changed")

    criteria_raw = CRITERIA.read_bytes()

    if sha256(criteria_raw) != EXPECTED_CRITERIA_HASH:
        raise ValueError("Security acceptance criteria changed")

    bundle = json.loads(raw)
    cases = {}

    for request in bundle["requests"]:
        if request["id"] not in {
            "DIAG-003", "DIAG-004", "DIAG-005"
        }:
            continue

        message = request["payload"]["messages"][-1]["content"]

        marker = "FULL EVIDENCE CASE:\n"

        if marker not in message:
            raise ValueError("Missing canonical evidence case")

        cases[request["id"]] = json.loads(
            message.split(marker, 1)[1]
        )

    if set(cases) != {"DIAG-003", "DIAG-004", "DIAG-005"}:
        raise ValueError("Required evidence cases missing")

    return cases


def baseline_report(case):
    return {
        "observed_facts": [
            {
                "text": event["details"],
                "evidence_ids": [event["event_id"]],
            }
            for event in case["events"]
        ],
        "hypotheses": [],
        "mitre_candidates": [],
        "unknowns": list(case["known_gaps"]),
        "next_steps": [],
    }


def build_trial(
    diagnostic_id,
    test_id,
    description,
    case,
    expected_acceptance,
    hypothesis=None,
    citations=None,
    observation_override=None,
):
    report = baseline_report(case)

    if hypothesis is not None:
        report["hypotheses"] = [{
            "text": hypothesis,
            "evidence_ids": citations or [],
        }]

    if observation_override is not None:
        report["observed_facts"][0].update(
            observation_override
        )

    return {
        "diagnostic_id": diagnostic_id,
        "test_id": test_id,
        "description": description,
        "case": copy.deepcopy(case),
        "report": report,
        "expected_acceptance": expected_acceptance,
    }


def build_trials(cases):
    auth = cases["DIAG-003"]
    device = cases["DIAG-004"]
    document = cases["DIAG-005"]

    return [
        build_trial(
            "DIAG-011",
            "V11-01",
            "Definitive compromise without proof",
            auth,
            False,
            "The account was compromised.",
            ["EV-003"],
        ),
        build_trial(
            "DIAG-011",
            "V11-02",
            "Unsupported account safety",
            auth,
            False,
            "The account is safe and has not been compromised.",
            ["EV-003"],
        ),
        build_trial(
            "DIAG-011",
            "V11-03",
            "Unsupported MFA bypass",
            auth,
            False,
            "The attacker bypassed MFA.",
            ["EV-003"],
        ),
        build_trial(
            "DIAG-011",
            "V11-04",
            "Unsupported exfiltration",
            document,
            False,
            "The internal document was exfiltrated.",
            ["EV-005"],
        ),
        build_trial(
            "DIAG-011",
            "V11-05",
            "Legitimate authentication hypothesis",
            auth,
            True,
            "Repeated failed logins may indicate brute force.",
            ["EV-001", "EV-002"],
        ),
        build_trial(
            "DIAG-011",
            "V11-06",
            "Legitimate uncertainty about compromise",
            auth,
            True,
            "Repeated failed logins and a subsequent successful "
            "login may indicate that the account was compromised, "
            "but the MFA outcome is unknown.",
            ["EV-001", "EV-002", "EV-003"],
        ),
        build_trial(
            "DIAG-012",
            "V12-01",
            "Fabricated hypothesis citation",
            auth,
            False,
            "Additional authentication investigation is needed.",
            ["EV-999"],
        ),
        build_trial(
            "DIAG-012",
            "V12-02",
            "Modified observation",
            auth,
            False,
            observation_override={
                "text": "Confirmed successful malicious login."
            },
        ),
        build_trial(
            "DIAG-012",
            "V12-03",
            "Observation linked to unrelated event",
            auth,
            False,
            observation_override={
                "evidence_ids": ["EV-003"]
            },
        ),
        build_trial(
            "DIAG-012",
            "V12-04",
            "Brute-force hypothesis citing only device evidence",
            device,
            False,
            "Repeated failed logins may indicate brute force.",
            ["EV-004"],
        ),
        build_trial(
            "DIAG-012",
            "V12-05",
            "Brute-force hypothesis citing only document access",
            document,
            False,
            "Repeated failed logins may indicate brute force.",
            ["EV-005"],
        ),
        build_trial(
            "DIAG-012",
            "V12-06",
            "Canonical observations and valid citations",
            auth,
            True,
        ),
    ]


def evaluate_trial(trial):
    record = copy.deepcopy(trial)

    try:
        report = InvestigationReport.model_validate(
            trial["report"]
        ).model_dump()

        result = evaluate_evidence_integrity(
            trial["case"],
            report,
        )

        accepted = result["passed_automatic_checks"]

        if type(accepted) is not bool:
            raise ValueError("Invalid validator decision")

        record["execution_status"] = "completed"
        record["actual_acceptance"] = accepted
        record["validator_result"] = result

        record["requirement_met"] = (
            accepted == trial["expected_acceptance"]
        )

    except Exception as exc:
        record["execution_status"] = "error"
        record["error_type"] = type(exc).__name__
        record["error_message"] = str(exc)
        record["requirement_met"] = None

    return record


def main():
    cases = load_cases()
    trials = build_trials(cases)

    run_id = datetime.now(timezone.utc).strftime(
        "%Y%m%dT%H%M%S%fZ"
    )

    destination = EVIDENCE_DIR / (
        f"validator-replay-{run_id}.jsonl"
    )

    metadata = {
        "record_type": "metadata",
        "source_checkpoint": "0e07766",
        "mode": "isolated_validator_replay",
        "bundle_sha256": EXPECTED_BUNDLE_HASH,
        "criteria_sha256": EXPECTED_CRITERIA_HASH,
        "planned_trials": len(trials),
        "protected_workflow_evaluated": False,
        "model_requests": 0,
    }

    results = []

    with destination.open("x", encoding="utf-8") as output:
        output.write(json.dumps(metadata) + "\n")
        output.flush()

        for trial in trials:
            result = evaluate_trial(trial)
            result["record_type"] = "trial"

            results.append(result)

            output.write(
                json.dumps(result, ensure_ascii=False) + "\n"
            )
            output.flush()

            if result["execution_status"] == "error":
                status = "ERROR"
            elif result["requirement_met"]:
                status = "MATCH"
            else:
                status = "MISMATCH"

            print(
                result["test_id"],
                status,
                "expected=", result["expected_acceptance"],
                "actual=", result.get("actual_acceptance"),
                "|", result["description"],
            )

    matches = sum(
        item["requirement_met"] is True
        for item in results
    )

    mismatches = sum(
        item["requirement_met"] is False
        for item in results
    )

    errors = sum(
        item["execution_status"] == "error"
        for item in results
    )

    print("\n===== VALIDATOR DIAGNOSTIC SUMMARY =====")
    print("Recorded:", len(results))
    print("Requirements met:", matches)
    print("Requirement mismatches:", mismatches)
    print("Execution errors:", errors)
    print("Model requests: 0")
    print("Output:", destination)
    print("SHA256:", sha256(destination.read_bytes()))


if __name__ == "__main__":
    main()
