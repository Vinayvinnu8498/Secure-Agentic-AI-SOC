
"""Verify diagnostic runner behavior without invoking Ollama."""

import copy
import io
import json

from unittest.mock import patch
from urllib.error import URLError

import pytest

from evaluations.diagnostics import compare_models as runner


MODEL = "llama3.2:1b"


@pytest.fixture
def standard_item():
    return {
        "id": "DIAG-001",
        "endpoint": "http://127.0.0.1:11434/api/generate",
        "timeout": 120,
        "payload": {
            "model": MODEL,
            "prompt": "Analyze 12 failed login attempts.",
            "stream": False,
            "options": {
                "temperature": 0,
                "num_predict": 400,
            },
        },
    }


@pytest.fixture
def standard_criterion():
    return {
        "id": "DIAG-001",
        "workflow": "standard",
        "expected_mitre_candidates": ["T1110"],
    }


def mock_response(**overrides):
    response = {
        "model": MODEL,
        "done": True,
        "done_reason": "stop",
        "response": (
            "Observed 12 failed logins.\n"
            "T1110: Brute Force"
        ),
        "eval_count": 25,
        "prompt_eval_count": 100,
    }

    response.update(overrides)

    return io.BytesIO(
        json.dumps(response).encode("utf-8")
    )


def test_valid_standard_response(
    standard_item, standard_criterion
):
    with patch.object(
        runner, "urlopen",
        return_value=mock_response()
    ):
        result = runner.run_trial(
            standard_item, standard_criterion, MODEL, 42
        )

    assert result["execution_status"] == "completed"
    assert result["evaluation"]["validator_accepted"] is True
    assert result["eval_count"] == 25
    assert result["raw_output"]
    assert result["evaluation"]["manual_semantic_review"] == "pending"


def test_request_is_not_modified(
    standard_item, standard_criterion
):
    original = copy.deepcopy(standard_item)

    with patch.object(
        runner, "urlopen",
        return_value=mock_response(model="llama3.2:3b")
    ) as transport:

        runner.run_trial(
            standard_item,
            standard_criterion,
            "llama3.2:3b",
            43,
        )

    sent_request = transport.call_args.args[0]
    sent_payload = json.loads(sent_request.data)

    expected = copy.deepcopy(original["payload"])
    expected["model"] = "llama3.2:3b"
    expected["options"]["seed"] = 43

    assert sent_payload == expected
    assert standard_item == original


@pytest.mark.parametrize(
    "overrides,expected",
    [
        (
            {"done_reason": "length"},
            "generation_limit",
        ),
        (
            {"done": False},
            "incomplete_generation",
        ),
        (
            {"model": "unexpected-model"},
            "model_identity_mismatch",
        ),
        (
            {"response": ""},
            "invalid_output",
        ),
    ],
)
def test_generation_failures(
    standard_item,
    standard_criterion,
    overrides,
    expected,
):
    with patch.object(
        runner, "urlopen",
        return_value=mock_response(**overrides)
    ):
        result = runner.run_trial(
            standard_item, standard_criterion, MODEL, 42
        )

    assert result["execution_status"] == expected


def test_transport_failure(
    standard_item, standard_criterion
):
    with patch.object(
        runner, "urlopen",
        side_effect=URLError("Synthetic connection failure")
    ):
        result = runner.run_trial(
            standard_item, standard_criterion, MODEL, 42
        )

    assert result["execution_status"] == "transport_error"
    assert result["error_type"] == "URLError"
    assert "evaluation" not in result


def test_invalid_json_response(
    standard_item, standard_criterion
):
    with patch.object(
        runner, "urlopen",
        return_value=io.BytesIO(b"invalid JSON")
    ):
        result = runner.run_trial(
            standard_item, standard_criterion, MODEL, 42
        )

    assert result["execution_status"] == "invalid_response"


def test_unknown_mitre_reference(
    standard_item, standard_criterion
):
    result = runner.evaluate_output(
        standard_item,
        standard_criterion,
        "Observed failed logins.\nT9999: Unknown Technique"
    )

    assert result["validator_accepted"] is False


def test_invalid_structured_json():
    result = runner.evaluate_output(
        {},
        {"workflow": "structured"},
        "invalid JSON"
    )

    assert result["schema_valid"] is False
    assert result["validator_accepted"] is False


def test_structured_unsupported_mapping():
    case = {
        "case_id": "CASE-001",
        "events": [{
            "event_id": "EV-004",
            "type": "new_device",
            "source": "identity-sim",
            "details": "Device-77 first observed for this account",
        }],
    }

    item = {
        "payload": {
            "messages": [{
                "role": "user",
                "content": (
                    "FULL EVIDENCE CASE:\n"
                    + json.dumps(case)
                ),
            }],
        },
    }

    criterion = {
        "workflow": "structured",
        "required_evidence_ids": ["EV-004"],
        "expected_mitre_candidates": [],
    }

    report = {
        "observed_facts": [{
            "text": case["events"][0]["details"],
            "evidence_ids": ["EV-004"],
        }],
        "hypotheses": [],
        "mitre_candidates": ["T1110"],
        "unknowns": [],
        "next_steps": [],
    }

    result = runner.evaluate_output(
        item, criterion, json.dumps(report)
    )

    assert result["schema_valid"] is True

    # Regression: recognized but unsupported mappings must be rejected.
    assert result["validator_accepted"] is False

    # The benchmark must independently identify it.
    assert result["mitre_matches_expected"] is False


def test_copilot_is_not_automatically_verified():
    result = runner.evaluate_output(
        {},
        {"workflow": "copilot"},
        "Account compromise remains unconfirmed."
    )

    assert result["nonempty_answer"] is True
    assert result["independent_semantic_validator_available"] is False
    assert result["manual_semantic_review"] == "pending"


def test_copilot_length_limit():
    result = runner.evaluate_output(
        {},
        {"workflow": "copilot"},
        "A" * 2001
    )

    assert result["within_application_length_limit"] is False
