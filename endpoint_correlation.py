"""Bounded associations between admitted network and investigation observations."""

from collections import defaultdict
from datetime import datetime, timedelta

from file_evidence import FILE_NAMESPACE, validate_file_record
from network_evidence import NETWORK_NAMESPACE, validate_network_record
from process_evidence import PROCESS_NAMESPACE, validate_process_record


def correlate_network_activity(network, processes, files, findings, records):
    from investigation_correlation import SOURCE_NAMESPACE

    processes_by_image = defaultdict(list)
    files_by_service = defaultdict(list)
    auth_by_account = defaultdict(list)
    for record in processes:
        details = validate_process_record(record)
        tenant = PROCESS_NAMESPACE.fullmatch(record.provenance.source_namespace).group(1)
        key = (record.case_id, tenant, details["device_entity"], details["image_entity"])
        processes_by_image[key].append(record)
    for record in files:
        details = validate_file_record(record)
        port = {"smb": 445, "nfs": 2049}.get(details["request_protocol"])
        if port is None:
            continue
        tenant = FILE_NAMESPACE.fullmatch(record.provenance.source_namespace).group(1)
        key = (record.case_id, tenant, details["device_entity"], port)
        files_by_service[key].append(record)
    for finding in findings:
        source = SOURCE_NAMESPACE.fullmatch(finding["source_namespace"])
        evidence_ids = finding["supporting_evidence_ids"]
        case_id = records[evidence_ids[0]].case_id
        tenant = source.group(1) or source.group(2)
        key = (case_id, tenant, finding["account_entity"])
        auth_by_account[key].append((datetime.fromisoformat(finding["successful_signin_at"]), evidence_ids))

    links = []
    for record in sorted(network, key=lambda item: item.evidence_id):
        details = validate_network_record(record)
        tenant = NETWORK_NAMESPACE.fullmatch(record.provenance.source_namespace).group(1)
        scope = (record.case_id, tenant)
        device_key = (*scope, details["device_entity"])
        observed_at = record.event_time
        # A matching image name and device can correspond to several instances.
        process_ids = [
            candidate.evidence_id
            for candidate in processes_by_image[(*device_key, details["image_entity"])]
            if timedelta(0) < observed_at - candidate.event_time <= timedelta(minutes=10)
        ]
        file_ids = []
        if details["action"] == "success" and details["protocol"] == "tcp":
            file_ids = [
                candidate.evidence_id
                for candidate in files_by_service[(*device_key, details["remote_port"])]
                if timedelta(0) < candidate.event_time - observed_at <= timedelta(minutes=5)
            ]
        auth_ids = [
            evidence_id
            for sign_in, ids in auth_by_account[(*scope, details["account_entity"])]
            if timedelta(0) < observed_at - sign_in <= timedelta(minutes=30)
            for evidence_id in ids
        ]
        for kind, ids, basis in (
            ("process_creation_and_network_connection", process_ids,
             ["matching_device_and_image_references", "connection_within_ten_minutes_after_creation"]),
            ("file_activity_and_network_connection", file_ids,
             ["matching_device_reference", "compatible_reported_service", "file_event_within_five_minutes_after_connection"]),
            ("authentication_sequence_and_network_connection", auth_ids,
             ["matching_reported_account_references", "connection_within_thirty_minutes_after_signin"]),
        ):
            if not ids:
                continue
            links.append({
                "kind": kind,
                "network_evidence_id": record.evidence_id,
                "evidence_ids": sorted(set(ids) | {record.evidence_id}),
                "relationship_basis": ["same_case", "same_tenant", *basis],
                "causation_established": False,
                "requires_human_review": True,
            })
    return links
