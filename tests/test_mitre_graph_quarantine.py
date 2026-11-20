
from uuid import uuid4

import soc_graph as graph_module
from soc_graph import soc_graph


def test_incorrect_mitre_label_is_quarantined(
    monkeypatch,
):
    # Simulate misleading AI-generated analysis.
    def fake_ai_analysis(alert):
        return (
            "MITRE ATT&CK:\n"
            "T1110: Data Exfiltration\n"
            "Possible unauthorized data theft."
        )

    monkeypatch.setattr(
        graph_module,
        "analyze_alert_with_ollama",
        fake_ai_analysis,
    )

    alert = {
        "alert_id": "SOC-171",
        "source": "identity-sim",
        "severity": "high",
        "description": (
            "Multiple failed login attempts "
            "followed by a successful login."
        ),
    }

    config = {
        "configurable": {
            "thread_id": str(uuid4())
        }
    }

    result = soc_graph.invoke(
        {"alert": alert},
        config=config,
    )

    # AI output must be quarantined.
    assert result["guardrail_blocked"] is True
    assert result["analysis_status"] == "quarantined"
    assert result["workflow_route"] == "quarantine"

    # Incorrect analysis must not be released.
    assert result["ai_analysis"] is None

    # Human investigation is still required.
    assert result["requires_human_review"] is True

    # No remediation actions may execute.
    assert result["action_executed"] is False

    # Verify the precise detected mismatch.
    assert result[
        "mitre_reference_check"
    ]["mismatched_labels"] == [
        {
            "id": "T1110",
            "claimed_name": "Data Exfiltration",
            "expected_name": "Brute Force",
        }
    ]

    # Quarantine must complete without
    # moving to an approval checkpoint.
    snapshot = soc_graph.get_state(config)

    assert snapshot.next == ()
