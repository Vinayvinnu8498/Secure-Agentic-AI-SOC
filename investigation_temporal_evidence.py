"""Derive candidate event pairs from privacy-safe admitted evidence."""

from collections import defaultdict

from investigation_signals import classify_signin, parse_details
from investigation_temporal_reasoning import BASES, MAX_LINKS, analyze_temporal


EVENT_KIND = {
    "identity_signin": "authentication", "security_alert": "alert", "email_processing": "email",
    "directory_role_membership": "privilege", "endpoint_process_creation": "process",
    "endpoint_file_activity": "file", "endpoint_network_connection": "network",
}
SERVICE_PORTS = {"smb": 445, "nfs": 2049}


def _attributes(record, kind, data):
    if kind == "authentication":
        result = {"successful_signin": "success", "failed_signin": "failure"}.get(classify_signin(record, data).value, "unknown")
        return result, [data.get("account_entity")]
    if kind == "alert":
        return "observed", [item["entity_id"] for item in data["entities"] if item["entity_type"] == "account_entity"]
    if kind == "email":
        result = {"delivered": "success", "blocked": "blocked"}.get(data["delivery_action"], "unknown")
        return result, [data["recipient_account_entity"]]
    if kind == "privilege":
        result = data["result"] if data["result"] in {"success", "failure"} else "unknown"
        return result, data["target_account_entities"]
    if kind == "network":
        return data["action"], [data["account_entity"]]
    return "observed", []


def temporal_review(records, *, investigation_id, incomplete=False):
    records = sorted(records, key=lambda r: (r.event_time, r.evidence_id))
    if not records:
        return analyze_temporal([], [], coverage_limited=incomplete)
    origin = records[0].event_time
    facts = []
    preceding = defaultdict(list)
    pairs = set()
    truncated = False
    for record in records:
        kind = EVENT_KIND.get(record.event_type)
        if kind is None:
            continue
        if record.case_id != investigation_id:
            raise PermissionError("Temporal evidence case mismatch")
        source = record.provenance.source_namespace.split(".")
        tenant = source[2]
        data = parse_details(record.details)
        outcome, accounts = _attributes(record, kind, data)
        fact = {"id": record.evidence_id, "kind": kind, "outcome": outcome,
                "offset_seconds": (record.event_time - origin).total_seconds()}
        facts.append(fact)
        indexes = [("account", account) for account in sorted({value for value in accounts if value})]
        if kind in {"process", "network"} and data["image_entity"]:
            indexes.append(("device_image", data["device_entity"], data["image_entity"]))
        if kind == "network" and data["protocol"] == "tcp" and data["remote_port"] in SERVICE_PORTS.values():
            indexes.append(("device_service", data["device_entity"], data["remote_port"]))
        if kind == "file":
            if data["request_protocol"] in SERVICE_PORTS:
                indexes.append(("device_service", data["device_entity"], SERVICE_PORTS[data["request_protocol"]]))
            if data["path_entity"]:
                indexes.append(("device_path", data["device_entity"], data["path_entity"]))

        for index in indexes:
            scoped = (record.case_id, tenant, *index)
            for basis, (earlier, later, window, _) in BASES.items():
                if (index[0] != ("account" if basis.startswith("account_") else basis) or kind != later):
                    continue
                for candidate in reversed(preceding[(*scoped, earlier)]):
                    elapsed = fact["offset_seconds"] - candidate["offset_seconds"]
                    if elapsed > window:
                        break
                    if elapsed <= 0:
                        continue
                    if len(pairs) == MAX_LINKS:
                        truncated = True
                        break
                    pairs.add((candidate["id"], fact["id"], basis))
            preceding[(*scoped, kind)].append(fact)
    return analyze_temporal(facts, [{"before": before, "after": after, "basis": basis}
                                    for before, after, basis in sorted(pairs)],
                            coverage_limited=truncated or incomplete)
