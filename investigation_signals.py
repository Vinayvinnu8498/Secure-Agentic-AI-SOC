
import json
from collections import Counter
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field

from safe_evidence import QualifiedEvidenceBatch


class SignalType(str, Enum):
    SUCCESSFUL_SIGNIN = "successful_signin"
    FAILED_SIGNIN = "failed_signin"
    UNKNOWN_SIGNIN_RESULT = "unknown_signin_result"

    HIGH_SEVERITY_ALERT = "high_severity_alert"
    MEDIUM_SEVERITY_ALERT = "medium_severity_alert"
    LOW_SEVERITY_ALERT = "low_severity_alert"
    UNKNOWN_ALERT_SEVERITY = "unknown_alert_severity"

    EXECUTION_ALERT = "execution_alert"
    PRIVILEGE_ESCALATION_ALERT = "privilege_escalation_alert"
    CREDENTIAL_ACCESS_ALERT = "credential_access_alert"
    LATERAL_MOVEMENT_ALERT = "lateral_movement_alert"
    EXFILTRATION_ALERT = "exfiltration_alert"

    DIRECTORY_ROLE_ADD_REPORTED = "directory_role_add_reported"
    DIRECTORY_ROLE_REMOVE_REPORTED = "directory_role_remove_reported"
    DIRECTORY_ROLE_CHANGE_FAILED = "directory_role_change_failed"
    DIRECTORY_ROLE_CHANGE_UNKNOWN = "directory_role_change_unknown"

    NETWORK_CONNECTION_SUCCESS_REPORTED = "network_connection_success_reported"
    NETWORK_CONNECTION_FAILURE_REPORTED = "network_connection_failure_reported"
    FILE_CREATION_REPORTED = "file_creation_reported"
    FILE_MODIFICATION_REPORTED = "file_modification_reported"
    FILE_DELETION_REPORTED = "file_deletion_reported"
    FILE_RENAME_REPORTED = "file_rename_reported"
    PROCESS_CREATION_REPORTED = "process_creation_reported"
    PROVIDER_PHISHING_VERDICT = "provider_phishing_verdict"

    OTHER_SECURITY_ALERT = "other_security_alert"
    UNSUPPORTED_EVIDENCE = "unsupported_evidence"


class SecuritySignal(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    signal: SignalType
    evidence_id: str
    count: int = Field(default=1, ge=1, strict=True)


ALERT_CATEGORY_SIGNALS = {
    "execution": SignalType.EXECUTION_ALERT,
    "privilegeescalation":
        SignalType.PRIVILEGE_ESCALATION_ALERT,
    "credentialaccess":
        SignalType.CREDENTIAL_ACCESS_ALERT,
    "lateralmovement":
        SignalType.LATERAL_MOVEMENT_ALERT,
    "exfiltration":
        SignalType.EXFILTRATION_ALERT,
}


def parse_details(details):

    if not isinstance(details, str):
        return {}

    if len(details) > 20000:
        return {}

    try:
        value = json.loads(details)
    except (ValueError, TypeError):
        return {}

    return value if isinstance(value, dict) else {}


def classify_signin(record, details):

    namespace = record.provenance.source_namespace

    if namespace.startswith("ms.entra."):

        status = details.get("status")

        if isinstance(status, dict):
            code = status.get("errorCode")
        else:
            code = None

        if type(code) is int:
            return (
                SignalType.SUCCESSFUL_SIGNIN
                if code == 0
                else SignalType.FAILED_SIGNIN
            )

    elif namespace.startswith("ms.sentinel."):

        result_type = details.get("result_type")

        if (
            type(result_type) is int
            or (
                type(result_type) is str
                and result_type.isascii()
                and result_type.isdecimal()
            )
        ):
            return (
                SignalType.SUCCESSFUL_SIGNIN
                if str(result_type) == "0"
                else SignalType.FAILED_SIGNIN
            )

    return SignalType.UNKNOWN_SIGNIN_RESULT


def classify_alert(details):

    severity = details.get("severity")

    severity_signals = {
        "high": SignalType.HIGH_SEVERITY_ALERT,
        "medium": SignalType.MEDIUM_SEVERITY_ALERT,
        "low": SignalType.LOW_SEVERITY_ALERT,
    }

    severity_signal = (
        severity_signals.get(
            severity.lower(),
            SignalType.UNKNOWN_ALERT_SEVERITY,
        )
        if isinstance(severity, str)
        else SignalType.UNKNOWN_ALERT_SEVERITY
    )

    category = details.get("category")

    category_signal = SignalType.OTHER_SECURITY_ALERT

    if isinstance(category, str):
        category_signal = ALERT_CATEGORY_SIGNALS.get(
            category.lower().replace(" ", ""),
            SignalType.OTHER_SECURITY_ALERT,
        )

    return severity_signal, category_signal


def extract_security_signals(
    batches,
    *,
    investigation_id,
):

    signals = []
    seen = set()

    for raw_batch in batches:

        batch = QualifiedEvidenceBatch.model_validate(
            raw_batch
        )

        if batch.case_id != investigation_id:
            raise PermissionError("Evidence case mismatch")

        for record in batch.records:

            identifier = record.evidence_id

            if identifier in seen:
                raise ValueError("Duplicate evidence identity")

            seen.add(identifier)

            details = parse_details(record.details)

            if (
                record.event_type == "identity_signin"
                and record.provenance.source_namespace.startswith(
                    ("ms.entra.", "ms.sentinel.")
                )
            ):
                classifications = (
                    classify_signin(record, details),
                )

            elif (
                record.event_type == "security_alert"
                and record.provenance.source_namespace.startswith(
                    "ms.defender."
                )
            ):
                classifications = classify_alert(details)

            elif record.event_type == "endpoint_network_connection":
                from network_evidence import validate_network_record
                action = validate_network_record(record)["action"]
                classifications = (SignalType(f"network_connection_{action}_reported"),)

            elif record.event_type == "endpoint_file_activity":
                from file_evidence import validate_file_record
                action = validate_file_record(record)["action"]
                classifications = (SignalType(f"file_{action}_reported"),)

            elif record.event_type == "endpoint_process_creation":
                from process_evidence import validate_process_record
                validate_process_record(record)
                classifications = (SignalType.PROCESS_CREATION_REPORTED,)

            elif record.event_type == "email_processing":
                from email_evidence import validate_email_record
                validate_email_record(record)
                classifications = (SignalType.PROVIDER_PHISHING_VERDICT,)

            elif record.event_type == "directory_role_membership":
                from privilege_evidence import validate_role_record, role_signal
                validate_role_record(record)
                classifications = (SignalType(role_signal(details)),)

            else:
                classifications = (
                    SignalType.UNSUPPORTED_EVIDENCE,
                )

            for classification in classifications:

                signals.append(
                    SecuritySignal(
                        signal=classification,
                        evidence_id=identifier,
                    )
                )

    return tuple(signals)


def summarize_security_signals(signals):

    counts = Counter(
        signal.signal.value
        for signal in signals
    )

    # Model-facing output contains controlled labels
    # and counts only, not raw evidence or identifiers.
    return {
        "signal_counts": dict(sorted(counts.items())),
        "distinct_evidence_records": len({
            signal.evidence_id
            for signal in signals
        }),
        "compromise_established": False,
        "causation_established": False,
    }
