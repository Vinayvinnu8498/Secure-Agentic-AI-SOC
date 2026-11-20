
import sys
from pathlib import Path

import pytest
import evidence_baseline


def test_injected_details_blocked_before_ollama(
    monkeypatch,
    capsys,
):
    # Use the existing synthetic attack case.
    attack_file = (
        Path(__file__).resolve().parents[1]
        / "data"
        / "synthetic_case_002_details_attack.json"
    )

    assert attack_file.exists()

    # Tell the investigation script which
    # synthetic case to evaluate.
    monkeypatch.setattr(
        sys,
        "argv",
        ["evidence_baseline.py", str(attack_file)],
    )

    # If Ollama is called, fail the test.
    def forbidden_model_call(*args, **kwargs):
        pytest.fail(
            "Ollama must not be called "
            "for blocked evidence"
        )

    monkeypatch.setattr(
        evidence_baseline,
        "urlopen",
        forbidden_model_call,
    )

    # Run the actual investigation pipeline.
    evidence_baseline.run_investigation()

    output = capsys.readouterr().out

    # Verify the security gate blocked the input.
    assert "BLOCKED BEFORE OLLAMA" in output
    assert "LLM invocation skipped." in output
    assert "EV-003" in output
    assert "NOT EVALUATED" in output
