
"""Evidence-backed authentication sequence correlation."""

import re

from collections import defaultdict
from datetime import timedelta
from itertools import groupby

from safe_evidence import QualifiedEvidenceBatch

from investigation_signals import (
    SignalType,
    parse_details,
    classify_signin,
)


ACCOUNT_REFERENCE = re.compile(
    r"ENT1-account-[0-9a-f]{64}"
)

IP_REFERENCE = re.compile(
    r"ENT1-ip_address-[0-9a-f]{64}"
)

SOURCE_NAMESPACE = re.compile(
    r"ms[.]entra[.]([0-9a-f]{32})"
    r"|ms[.]sentinel[.]([0-9a-f]{32})[.]([0-9a-f]{32})"
)

CORRELATION_WINDOW = timedelta(minutes=15)
MIN_FAILED_SIGNINS = 5
MAX_EVIDENCE_RECORDS = 500


def valid_reference(value, pattern):

    if type(value) is not str:
        return None

    if not pattern.fullmatch(value):
        return None

    return value


def authentication_observations(
    batches,
    *,
    investigation_id,
):

    observations = []
    seen = set()

    for raw_batch in batches:

        batch = QualifiedEvidenceBatch.model_validate(
            raw_batch
        )

        if batch.case_id != investigation_id:
            raise PermissionError(
                "Correlation evidence case mismatch"
            )

        for record in batch.records:

            if record.evidence_id in seen:
                raise ValueError(
                    "Duplicate correlation evidence identity"
                )

            seen.add(record.evidence_id)

            if len(seen) > MAX_EVIDENCE_RECORDS:
                raise ValueError(
                    "Correlation evidence budget exceeded"
                )

            if record.event_type != "identity_signin":
                continue

            namespace = record.provenance.source_namespace

            match = SOURCE_NAMESPACE.fullmatch(namespace)

            if match is None:
                continue

            tenant = match.group(1) or match.group(2)

            details = parse_details(record.details)

            account = valid_reference(
                details.get("account_entity"),
                ACCOUNT_REFERENCE,
            )

            ip_address = valid_reference(
                details.get("ip_entity"),
                IP_REFERENCE,
            )

            if account is None:
                continue

            outcome = classify_signin(
                record,
                details,
            )

            observations.append({
                "tenant": tenant,
                "account_entity": account,
                "ip_entity": ip_address,
                "event_time": record.event_time,
                "outcome": outcome.value,
                "evidence_id": record.evidence_id,
                "source_namespace": namespace,
            })

    return sorted(
        observations,
        key=lambda item: (
            item["event_time"],
            item["evidence_id"],
        ),
    )


def correlate_authentication(
    batches,
    *,
    investigation_id,
):

    observations = authentication_observations(
        batches,
        investigation_id=investigation_id,
    )

    groups = defaultdict(list)

    # Keep tenant and source-instance boundaries intact.
    # Do not count mirrored Entra/Sentinel records twice.
    for item in observations:

        key = (
            item["tenant"],
            item["source_namespace"],
            item["account_entity"],
        )

        groups[key].append(item)

    findings = []

    for group in groups.values():

        failures = []

        # Process identical timestamps together so equal
        # timestamps cannot fabricate a before/after sequence.
        for timestamp, simultaneous in groupby(
            group,
            key=lambda item: item["event_time"],
        ):

            current = list(simultaneous)

            failures = [
                event for event in failures
                if timestamp - event["event_time"]
                <= CORRELATION_WINDOW
            ]

            successes = [
                event for event in current
                if event["outcome"]
                == SignalType.SUCCESSFUL_SIGNIN.value
            ]

            if successes:

                if len(failures) >= MIN_FAILED_SIGNINS:

                    # One finding per bounded sequence.
                    success = successes[0]

                    same_ip = (
                        success["ip_entity"] is not None
                        and all(
                            event["ip_entity"]
                            == success["ip_entity"]
                            for event in failures
                        )
                    )

                    evidence = [
                        *failures,
                        success,
                    ]

                    findings.append({
                        "pattern":
                            "failed_signins_followed_by_success",
                        "account_entity":
                            success["account_entity"],
                        "source_namespace":
                            success["source_namespace"],
                        "failure_count":
                            len(failures),
                        "first_failure_at":
                            failures[0]["event_time"].isoformat(),
                        "successful_signin_at":
                            timestamp.isoformat(),
                        "window_seconds":
                            int((
                                timestamp
                                - failures[0]["event_time"]
                            ).total_seconds()),
                        "same_ip_observed":
                            same_ip,
                        "supporting_evidence_ids": [
                            event["evidence_id"]
                            for event in evidence
                        ],
                        "hypothesis":
                            "possible_password_guessing",
                        "mitre_candidate":
                            "T1110",
                        "compromise_established":
                            False,
                        "causation_established":
                            False,
                        "requires_human_review":
                            True,
                    })

                failures = []

            failures.extend(
                event for event in current
                if event["outcome"]
                == SignalType.FAILED_SIGNIN.value
            )

    findings.sort(
        key=lambda item: (
            item["successful_signin_at"],
            item["account_entity"],
            item["source_namespace"],
        )
    )

    return {
        "investigation_id": investigation_id,
        "correlation_version": "1.0",
        "authentication_observation_count":
            len(observations),
        "correlation_window_seconds":
            int(CORRELATION_WINDOW.total_seconds()),
        "minimum_failed_signins":
            MIN_FAILED_SIGNINS,
        "findings": findings,
        "cross_source_counts_combined": False,
        "compromise_established": False,
        "action_executed": False,
        "requires_human_review": True,
    }

# Alert creation time is not necessarily the underlying
# endpoint activity time.
ALERT_CORRELATION_WINDOW = timedelta(minutes=30)

DEFENDER_NAMESPACE = re.compile(
    r"ms[.]defender[.]([0-9a-f]{32})"
)


def correlate_identity_and_alerts(
    batches,
    *,
    investigation_id,
):

    from datetime import datetime
    from microsoft_entities import validate_entity_details

    batches = tuple(batches)

    authentication = correlate_authentication(
        batches,
        investigation_id=investigation_id,
    )

    alerts_by_account = defaultdict(list)
    email_records = []
    file_records = []
    process_records = []
    network_records = []
    records = {}

    for raw_batch in batches:

        batch = QualifiedEvidenceBatch.model_validate(
            raw_batch
        )

        for record in batch.records:

            records[record.evidence_id] = record
            if record.event_type == "email_processing":
                email_records.append(record)
            if record.event_type == "endpoint_file_activity":
                file_records.append(record)
            if record.event_type == "endpoint_process_creation":
                process_records.append(record)
            if record.event_type == "endpoint_network_connection":
                network_records.append(record)
            if record.event_type != "security_alert":
                continue

            namespace = record.provenance.source_namespace

            match = DEFENDER_NAMESPACE.fullmatch(namespace)

            if match is None:
                continue

            if (
                record.source_system != "Microsoft Defender XDR"
                or record.provenance.adapter_id
                != "microsoft.defender_alerts.v1"
                or record.provenance.acquisition_kind
                != "live_query"
                or record.mode != "live"
            ):
                raise ValueError("Invalid Defender correlation source")

            validate_entity_details(
                record.details,
                "defender_alerts",
            )

            details = parse_details(record.details)

            severity = details.get("severity")

            if severity not in (
                "high", "medium", "low",
                "informational",
            ):
                severity = "unknown"

            for entity in details["entities"]:

                if entity["entity_type"] != "account_entity":
                    continue

                key = (
                    match.group(1),
                    entity["entity_id"],
                )

                alerts_by_account[key].append({
                    "evidence_id": record.evidence_id,
                    "event_time": record.event_time,
                    "severity": severity,
                })

    relationships = []

    for finding in authentication["findings"]:

        match = SOURCE_NAMESPACE.fullmatch(
            finding["source_namespace"]
        )

        tenant = match.group(1) or match.group(2)

        successful_at = datetime.fromisoformat(
            finding["successful_signin_at"]
        )

        key = (
            tenant,
            finding["account_entity"],
        )

        candidates = sorted(
            alerts_by_account.get(key, []),
            key=lambda item: (
                item["event_time"],
                item["evidence_id"],
            ),
        )

        for alert in candidates:

            elapsed = (
                alert["event_time"] - successful_at
            )

            if not (
                timedelta(0)
                < elapsed
                <= ALERT_CORRELATION_WINDOW
            ):
                continue

            relationships.append({
                "relationship":
                    "authentication_sequence_and_related_alert",
                "account_entity":
                    finding["account_entity"],
                "authentication_source":
                    finding["source_namespace"],
                "successful_signin_at":
                    finding["successful_signin_at"],
                "alert_created_at":
                    alert["event_time"].isoformat(),
                "elapsed_seconds":
                    elapsed.total_seconds(),
                "alert_severity":
                    alert["severity"],
                "authentication_evidence_ids":
                    finding["supporting_evidence_ids"],
                "alert_evidence_id":
                    alert["evidence_id"],
                "hypothesis":
                    "possible_account_compromise_requires_investigation",
                "relationship_basis": [
                    "matching_account_reference",
                    "matching_tenant_scope",
                    "bounded_alert_creation_time",
                ],
                "compromise_established": False,
                "causation_established": False,
                "endpoint_execution_established": False,
                "requires_human_review": True,
            })

    result = {
        "investigation_id": investigation_id,
        "correlation_version": "1.1",
        "authentication": authentication,
        "cross_source_relationships": relationships,
        "alert_window_seconds":
            int(ALERT_CORRELATION_WINDOW.total_seconds()),
        "compromise_established": False,
        "causation_established": False,
        "action_executed": False,
        "requires_human_review": True,
    }

    if email_records:
        from email_evidence import associate_email_and_authentication

        result["correlation_version"] = "1.2"
        result["email_authentication_relationships"] = associate_email_and_authentication(
            email_records, authentication["findings"], records,
        )
    if file_records:
        from file_evidence import group_file_path_observations

        result["correlation_version"] = "1.3"
        result["file_path_relationships"] = group_file_path_observations(file_records)
    if network_records:
        from endpoint_correlation import correlate_network_activity

        result["correlation_version"] = "1.4"
        result["endpoint_activity_relationships"] = correlate_network_activity(
            network_records, process_records, file_records, authentication["findings"], records,
        )
    return result


def summarize_correlation_for_planner(correlation):

    authentication = correlation["authentication"]["findings"]
    relationships = correlation["cross_source_relationships"]

    return {
        "failed_signins_followed_by_success": bool(authentication),
        "same_ip_authentication_sequence": any(
            item["same_ip_observed"]
            for item in authentication
        ),
        "related_defender_alert": bool(relationships),
        "related_high_severity_alert": any(
            item["alert_severity"] == "high"
            for item in relationships
        ),
        "compromise_established": False,
        "causation_established": False,
        "requires_human_review": True,
    }
