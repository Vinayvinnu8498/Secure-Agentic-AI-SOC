
import json

from datetime import datetime, timezone, timedelta
from uuid import uuid4

import pytest

from correlation_identity import (
    CorrelationIdentity,
    EntityType,
)

from safe_evidence import (
    QualifiedEvidenceRecord,
    QualifiedEvidenceBatch,
    EvidenceProvenance,
)

from investigation_correlation import (
    correlate_authentication,
)


TENANT = "11111111111141118111111111111111"
WORKSPACE = "22222222222242228222222222222222"

CASE = str(uuid4())

ENTRA = f"ms.entra.{TENANT}"
SENTINEL = f"ms.sentinel.{TENANT}.{WORKSPACE}"

BASE = datetime(
    2026, 11, 18, 10, 0, tzinfo=timezone.utc
)

ACQUIRED = BASE + timedelta(days=1)

IDENTITY = CorrelationIdentity(bytes(range(32)))


def entity(value, kind):

    return IDENTITY.derive(
        tenant_id=TENANT,
        case_id=CASE,
        entity_type=kind,
        value=value,
    )


def event(
    identifier,
    minute,
    *,
    successful=False,
    account="analyst@example.test",
    ip="192.0.2.45",
    namespace=ENTRA,
):

    details = {
        "account_entity": entity(
            account, EntityType.ACCOUNT
        ),
        "ip_entity": entity(
            ip, EntityType.IP_ADDRESS
        ),
    }

    if namespace.startswith("ms.entra."):

        details["status"] = {
            "errorCode": 0 if successful else 50126
        }

        source = "Microsoft Entra ID"
        adapter = "microsoft.entra_signins.v1"

    else:

        details["result_type"] = (
            "0" if successful else "50126"
        )

        source = "Microsoft Sentinel"
        adapter = "microsoft.sentinel_signins.v1"

    return QualifiedEvidenceRecord(
        source_system=source,
        source_event_id=identifier,
        event_type="identity_signin",
        event_time=BASE + timedelta(minutes=minute),
        ingested_at=ACQUIRED,
        case_id=CASE,
        mode="live",
        details=json.dumps(details),
        provenance=EvidenceProvenance(
            source_namespace=namespace,
            adapter_id=adapter,
            acquisition_kind="live_query",
            acquired_at=ACQUIRED,
        ),
    )


def batch(records):

    return QualifiedEvidenceBatch(
        contract_version="3.0",
        case_id=CASE,
        mode="live",
        records=tuple(records),
    )


def correlate(records):

    return correlate_authentication(
        [batch(records)],
        investigation_id=CASE,
    )


def failures(count=5, **kwargs):

    return [
        event(f"failure-{index}", index, **kwargs)
        for index in range(count)
    ]


def test_failed_signins_followed_by_success():

    records = failures() + [
        event("success", 8, successful=True)
    ]

    result = correlate(records)

    assert len(result["findings"]) == 1

    finding = result["findings"][0]

    assert finding["failure_count"] == 5
    assert finding["window_seconds"] == 480
    assert finding["same_ip_observed"] is True

    assert finding["mitre_candidate"] == "T1110"

    assert finding["supporting_evidence_ids"] == [
        record.evidence_id for record in records
    ]

    assert finding["compromise_established"] is False
    assert finding["causation_established"] is False
    assert finding["requires_human_review"] is True

    assert result["action_executed"] is False


def test_unrelated_account_not_correlated():

    records = failures() + [
        event(
            "success",
            8,
            successful=True,
            account="other@example.test",
        )
    ]

    assert correlate(records)["findings"] == []


def test_insufficient_failed_attempts():

    records = failures(4) + [
        event("success", 8, successful=True)
    ]

    assert correlate(records)["findings"] == []


def test_failure_events_without_success():

    assert correlate(failures())["findings"] == []


def test_outside_correlation_window():

    records = failures() + [
        event("success", 30, successful=True)
    ]

    assert correlate(records)["findings"] == []


def test_exact_window_boundary():

    records = failures() + [
        event("success", 15, successful=True)
    ]

    result = correlate(records)

    assert len(result["findings"]) == 1
    assert result["findings"][0]["window_seconds"] == 900


def test_simultaneous_events_do_not_establish_sequence():

    records = [
        event(f"failure-{index}", 5)
        for index in range(5)
    ]

    records.append(
        event("success", 5, successful=True)
    )

    assert correlate(records)["findings"] == []


def test_success_before_failures():

    records = [
        event("success", -1, successful=True),
        *failures(),
    ]

    assert correlate(records)["findings"] == []


def test_missing_account_identity():

    records = failures(account=None) + [
        event(
            "success",
            8,
            successful=True,
            account=None,
        )
    ]

    result = correlate(records)

    assert result["findings"] == []
    assert result["authentication_observation_count"] == 0


def test_same_account_different_ip():

    records = failures() + [
        event(
            "success",
            8,
            successful=True,
            ip="192.0.2.99",
        )
    ]

    result = correlate(records)

    assert len(result["findings"]) == 1

    assert result["findings"][0][
        "same_ip_observed"
    ] is False


def test_cross_source_counts_not_combined():

    records = failures(3)

    records += [
        event(
            f"sentinel-failure-{index}",
            index + 3,
            namespace=SENTINEL,
        )
        for index in range(3)
    ]

    records.append(
        event("success", 8, successful=True)
    )

    result = correlate(records)

    assert result["findings"] == []
    assert result["cross_source_counts_combined"] is False


def test_mirrored_source_records_not_double_counted():

    records = failures() + [
        event("success", 8, successful=True)
    ]

    records += [
        event(
            f"sentinel-failure-{index}",
            index,
            namespace=SENTINEL,
        )
        for index in range(5)
    ]

    result = correlate(records)

    assert len(result["findings"]) == 1
    assert result["findings"][0]["failure_count"] == 5


def test_duplicate_evidence_rejected():

    evidence = batch(failures())

    with pytest.raises(ValueError):

        correlate_authentication(
            [evidence, evidence],
            investigation_id=CASE,
        )


def test_cross_case_evidence_rejected():

    with pytest.raises(PermissionError):

        correlate_authentication(
            [batch(failures())],
            investigation_id=str(uuid4()),
        )


def test_input_order_does_not_change_correlation():

    records = failures() + [
        event("success", 8, successful=True)
    ]

    assert correlate(records) == correlate(
        list(reversed(records))
    )


def test_repeated_success_does_not_reuse_failures():

    records = failures() + [
        event("success-1", 8, successful=True),
        event("success-2", 9, successful=True),
    ]

    result = correlate(records)

    assert len(result["findings"]) == 1


def test_correlation_output_excludes_raw_entities():

    records = failures() + [
        event("success", 8, successful=True)
    ]

    output = json.dumps(correlate(records))

    assert "analyst@example.test" not in output
    assert "192.0.2.45" not in output

    assert "failure-0" not in output


def test_sentinel_authentication_sequence():

    records = failures(namespace=SENTINEL) + [
        event(
            "sentinel-success",
            8,
            successful=True,
            namespace=SENTINEL,
        )
    ]

    result = correlate(records)

    assert len(result["findings"]) == 1
    assert result["findings"][0]["failure_count"] == 5

    assert result["findings"][0][
        "source_namespace"
    ] == SENTINEL

from investigation_correlation import correlate_identity_and_alerts


def defender_alert(
    minute=12,
    *,
    account="analyst@example.test",
    tenant=TENANT,
):

    reference = entity(account, EntityType.ACCOUNT)

    entities = (
        [{
            "entity_type": "account_entity",
            "entity_id": reference,
        }]
        if reference is not None
        else []
    )

    return QualifiedEvidenceRecord(
        source_system="Microsoft Defender XDR",
        source_event_id="defender-alert-001",
        event_type="security_alert",
        event_time=BASE + timedelta(minutes=minute),
        ingested_at=ACQUIRED,
        case_id=CASE,
        mode="live",
        details=json.dumps({
            "title": "Suspicious activity",
            "severity": "high",
            "status": "new",
            "category": "Execution",
            "entities": entities,
        }),
        provenance=EvidenceProvenance(
            source_namespace=f"ms.defender.{tenant}",
            adapter_id="microsoft.defender_alerts.v1",
            acquisition_kind="live_query",
            acquired_at=ACQUIRED,
        ),
    )


def identity_alert_result(alert):

    records = failures() + [
        event("success", 8, successful=True),
        alert,
    ]

    return correlate_identity_and_alerts(
        [batch(records)],
        investigation_id=CASE,
    )


def test_identity_defender_relationship():

    alert = defender_alert()

    result = identity_alert_result(alert)
    relationships = result["cross_source_relationships"]

    assert len(relationships) == 1

    relationship = relationships[0]

    assert relationship["elapsed_seconds"] == 240
    assert relationship["alert_severity"] == "high"
    assert relationship["alert_evidence_id"] == alert.evidence_id

    assert len(
        relationship["authentication_evidence_ids"]
    ) == 6

    assert relationship["compromise_established"] is False
    assert relationship["causation_established"] is False
    assert relationship["endpoint_execution_established"] is False
    assert relationship["requires_human_review"] is True
    assert result["action_executed"] is False


@pytest.mark.parametrize("account", [
    "different@example.test",
    None,
    "[REDACTED]",
])
def test_unrelated_defender_account_rejected(account):

    result = identity_alert_result(
        defender_alert(account=account)
    )

    assert result["cross_source_relationships"] == []


@pytest.mark.parametrize("minute", [7, 8, 39, 120])
def test_defender_alert_outside_window(minute):

    result = identity_alert_result(
        defender_alert(minute)
    )

    assert result["cross_source_relationships"] == []


def test_defender_exact_window_boundary():

    result = identity_alert_result(
        defender_alert(38)
    )

    assert len(
        result["cross_source_relationships"]
    ) == 1


def test_cross_tenant_alert_rejected():

    result = identity_alert_result(
        defender_alert(tenant=uuid4().hex)
    )

    assert result["cross_source_relationships"] == []


def test_invalid_defender_entity_reference_rejected():

    alert = defender_alert()
    details = json.loads(alert.details)

    details["entities"][0]["entity_id"] = (
        "invalid-entity-reference"
    )

    altered = alert.model_copy(update={
        "details": json.dumps(details)
    })

    with pytest.raises(ValueError):
        identity_alert_result(altered)


def test_normalized_defender_cross_source_relationship(
    monkeypatch,
):

    import asyncio

    from microsoft_evidence import AuthorizedMicrosoftEvidence
    from review_service import ReviewerContext

    monkeypatch.setenv(
        "SOC_CORRELATION_KEY",
        bytes(range(32)).hex(),
    )

    class FixtureConnector:

        workspace_id = None

        async def retrieve(
            self, capability, *, start, end, limit
        ):

            assert capability == "defender_alerts"

            return {
                "capability": capability,
                "truncated": False,
                "records": [{
                    "id": "normalized-defender-001",
                    "createdDateTime": (
                        BASE + timedelta(minutes=12)
                    ).isoformat(),
                    "title": "Suspicious activity",
                    "severity": "high",
                    "status": "new",
                    "category": "Execution",
                    "evidence": [
                        {
                            "@odata.type":
                                "#microsoft.graph.security.userEvidence",
                            "userAccount": {
                                "userPrincipalName":
                                    "ANALYST@example.test",
                            },
                        },
                        {
                            "@odata.type":
                                "#microsoft.graph.security.deviceEvidence",
                            "azureAdDeviceId":
                                "33333333-3333-4333-8333-333333333333",
                        },
                    ],
                }],
            }

    service = AuthorizedMicrosoftEvidence(
        FixtureConnector(),
        tenant_id=TENANT,
        allowed_capabilities={"defender_alerts"},
    )

    result = asyncio.run(
        service.retrieve(
            ReviewerContext(
                "correlation-test-analyst",
                "security_analyst",
            ),
            case_id=CASE,
            capability="defender_alerts",
            start=BASE,
            end=BASE + timedelta(hours=1),
        )
    )

    assert result["record_count"] == 1

    serialized = json.dumps(result).lower()

    assert "analyst@example.test" not in serialized
    assert (
        "33333333-3333-4333-8333-333333333333"
        not in serialized
    )

    normalized_batch = QualifiedEvidenceBatch.model_validate(
        result["qualified_evidence"]
    )

    details = json.loads(
        normalized_batch.records[0].details
    )

    assert {
        item["entity_type"]
        for item in details["entities"]
    } == {
        "account_entity",
        "entra_device_entity",
    }

    signins = batch(
        failures() + [
            event("success", 8, successful=True)
        ]
    )

    correlated = correlate_identity_and_alerts(
        [signins, normalized_batch],
        investigation_id=CASE,
    )

    assert len(
        correlated["cross_source_relationships"]
    ) == 1

    assert correlated["compromise_established"] is False
    assert correlated["action_executed"] is False

# P5.4 final presentation reconciliation (not native event deduplication).
from correlation_review import build_correlation_review


def test_possible_mirrors_preserve_source_findings():
    records = failures() + [event("success", 8, successful=True)]
    records += failures(namespace=SENTINEL) + [
        event("sentinel-success", 8, successful=True, namespace=SENTINEL)
    ]
    records.append(defender_alert())
    result = build_correlation_review([batch(records)], investigation_id=CASE)
    mirror = result["mirror_reconciliation"]
    assert len(result["correlation"]["authentication"]["findings"]) == 2
    assert len(result["correlation"]["cross_source_relationships"]) == 2
    assert len(mirror["authentication_groups"]) == 1
    assert mirror["authentication_groups"][0]["status"] == "possible_mirror"
    assert mirror["authentication_groups"][0]["equivalence_established"] is False
    assert mirror["authentication_groups"][0]["finding_indices"] == [0, 1]
    assert len(mirror["relationship_groups"]) == 1
    assert mirror["relationship_groups"][0]["relationship_indices"] == [0, 1]
    assert mirror["provider_counts_combined"] is False
    assert mirror["all_source_findings_retained"] is True
    assert result["requires_human_review"] is True
    assert result["action_executed"] is False
    assert "analyst@example.test" not in json.dumps(result)
    assert "192.0.2.45" not in json.dumps(result)
    assert result == build_correlation_review([batch(list(reversed(records)))], investigation_id=CASE)


def test_different_sequences_are_not_grouped_as_mirrors():
    records = failures() + [event("success", 8, successful=True)]
    records += failures(namespace=SENTINEL) + [
        event("sentinel-success", 9, successful=True, namespace=SENTINEL)
    ]
    result = build_correlation_review([batch(records)], investigation_id=CASE)
    groups = result["mirror_reconciliation"]["authentication_groups"]
    assert len(groups) == 2
    assert all(group["status"] == "source_specific" for group in groups)


def test_missing_ip_does_not_create_mirror_group():
    records = [event(f"failure-{i}", i, ip=None) for i in range(5)]
    records += [event("success", 8, successful=True, ip=None)]
    records += [event(f"sentinel-failure-{i}", i, namespace=SENTINEL, ip=None) for i in range(5)]
    records += [event("sentinel-success", 8, successful=True, namespace=SENTINEL, ip=None)]
    result = build_correlation_review([batch(records)], investigation_id=CASE)
    assert len(result["correlation"]["authentication"]["findings"]) == 2
    assert all(g["status"] == "source_specific" for g in result["mirror_reconciliation"]["authentication_groups"])
