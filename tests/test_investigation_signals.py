
import json
from datetime import datetime, timezone
from uuid import uuid4

import pytest

from safe_evidence import QualifiedEvidenceBatch

from investigation_signals import (
    SignalType,
    classify_signin,
    classify_alert,
    parse_details,
    extract_security_signals,
    summarize_security_signals,
)

from types import SimpleNamespace


@pytest.mark.parametrize("namespace,details,expected", [
    (
        "ms.entra.test",
        {"status": {"errorCode": 0}},
        SignalType.SUCCESSFUL_SIGNIN,
    ),
    (
        "ms.entra.test",
        {"status": {"errorCode": 50126}},
        SignalType.FAILED_SIGNIN,
    ),
    (
        "ms.entra.test",
        {"status": {"errorCode": True}},
        SignalType.UNKNOWN_SIGNIN_RESULT,
    ),
    (
        "ms.entra.test",
        {"status": {}},
        SignalType.UNKNOWN_SIGNIN_RESULT,
    ),
    (
        "ms.entra.test",
        {"status": {"errorCode": "0"}},
        SignalType.UNKNOWN_SIGNIN_RESULT,
    ),
    (
        "ms.sentinel.test",
        {"result_type": "0"},
        SignalType.SUCCESSFUL_SIGNIN,
    ),
    (
        "ms.sentinel.test",
        {"result_type": "50053"},
        SignalType.FAILED_SIGNIN,
    ),
    (
        "ms.sentinel.test",
        {"result_type": False},
        SignalType.UNKNOWN_SIGNIN_RESULT,
    ),
    (
        "ms.sentinel.test",
        {},
        SignalType.UNKNOWN_SIGNIN_RESULT,
    ),
])
def test_signin_classification(namespace, details, expected):

    record = SimpleNamespace(
        provenance=SimpleNamespace(
            source_namespace=namespace
        )
    )

    assert classify_signin(record, details) == expected


@pytest.mark.parametrize("details,severity,category", [
    (
        {"severity": "high", "category": "CredentialAccess"},
        SignalType.HIGH_SEVERITY_ALERT,
        SignalType.CREDENTIAL_ACCESS_ALERT,
    ),
    (
        {"severity": "medium", "category": "Execution"},
        SignalType.MEDIUM_SEVERITY_ALERT,
        SignalType.EXECUTION_ALERT,
    ),
    (
        {"severity": "low", "category": "Exfiltration"},
        SignalType.LOW_SEVERITY_ALERT,
        SignalType.EXFILTRATION_ALERT,
    ),
    (
        {"severity": "high", "category": "LateralMovement"},
        SignalType.HIGH_SEVERITY_ALERT,
        SignalType.LATERAL_MOVEMENT_ALERT,
    ),
    (
        {"severity": "medium", "category": "PrivilegeEscalation"},
        SignalType.MEDIUM_SEVERITY_ALERT,
        SignalType.PRIVILEGE_ESCALATION_ALERT,
    ),
    (
        {"severity": "unrecognized", "category": "unrecognized"},
        SignalType.UNKNOWN_ALERT_SEVERITY,
        SignalType.OTHER_SECURITY_ALERT,
    ),
    (
        {},
        SignalType.UNKNOWN_ALERT_SEVERITY,
        SignalType.OTHER_SECURITY_ALERT,
    ),
])
def test_alert_classification(details, severity, category):

    assert classify_alert(details) == (severity, category)


@pytest.mark.parametrize("details", [
    None,
    "invalid JSON",
    "[]",
    "null",
    "true",
    "x" * 20001,
])
def test_invalid_signal_details(details):

    assert parse_details(details) == {}


def test_signal_summary_privacy():

    from investigation_signals import SecuritySignal

    signals = (
        SecuritySignal(
            signal=SignalType.FAILED_SIGNIN,
            evidence_id="private-evidence-001",
        ),
        SecuritySignal(
            signal=SignalType.HIGH_SEVERITY_ALERT,
            evidence_id="private-evidence-002",
        ),
        SecuritySignal(
            signal=SignalType.CREDENTIAL_ACCESS_ALERT,
            evidence_id="private-evidence-002",
        ),
    )

    summary = summarize_security_signals(signals)

    assert summary["distinct_evidence_records"] == 2
    assert summary["signal_counts"]["failed_signin"] == 1
    assert summary["signal_counts"]["high_severity_alert"] == 1

    assert summary["compromise_established"] is False
    assert summary["causation_established"] is False

    serialized = json.dumps(summary)

    assert "private-evidence-001" not in serialized
    assert "private-evidence-002" not in serialized
