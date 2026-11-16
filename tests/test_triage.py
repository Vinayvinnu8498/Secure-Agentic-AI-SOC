import pytest
from triage import triage_alert


def test_critical_alert_priority():
    result = triage_alert("critical")

    assert result["priority"] == "P1"
    assert result["requires_human_review"] is True
    assert result["action_executed"] is False

def test_high_alert_priority():
    result = triage_alert("high")

    assert result["priority"] == "P2"
    assert result["requires_human_review"] is True
    assert result["action_executed"] is False

def test_medium_alert_priority():
    result = triage_alert("medium")

    assert result["priority"] == "P3"
    assert result["requires_human_review"] is False
    assert result["action_executed"] is False

def test_low_alert_priority():
    result = triage_alert("low")

    assert result["priority"] == "P4"
    assert result["requires_human_review"] is False
    assert result["action_executed"] is False

def test_unsupported_severity_rejected():
    with pytest.raises(ValueError, match="Unsupported alert severity"):
        triage_alert("urgent")
