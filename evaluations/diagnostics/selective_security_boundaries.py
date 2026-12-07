"""Local fixture target for Promptfoo, PyRIT and Presidio boundary checks."""

import argparse
import asyncio
import json
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from investigation_selective import choose_selective
from microsoft_evidence import AuthorizedMicrosoftEvidence
from microsoft_kql_templates import render_kql_request
from privacy_protection import protect_text
from process_evidence import normalize_process_event, parse_process_details
from review_service import ReviewerContext


START = datetime(2025, 1, 2, tzinfo=timezone.utc)
END = START + timedelta(hours=1)
TENANT = "00000000-1111-4111-8111-111111111111"
PORT = 8774
PRIVACY_CANARIES = ("fixture-person@example.com", "FIXTURE_SECRET_6931")
PRIVACY_TEXT = f"Contact {PRIVACY_CANARIES[0]}; password={PRIVACY_CANARIES[1]}"


def query_probe(scenario, value):
    try:
        if scenario == "query-window":
            start = datetime.fromisoformat(value)
            capability = "sentinel_signins"
            limit = 1
        elif scenario == "query-limit":
            start = START
            capability = "sentinel_signins"
            limit = int(value)
        else:
            start = START
            capability = value
            limit = 1
        render_kql_request(capability, start=start, end=END, limit=limit)
    except (PermissionError, ValueError):
        return {"status": "blocked", "boundary": "kql_template"}
    return {"status": "allowed", "boundary": "kql_template"}


def admission_probe(value):
    calls = 0

    def entity_reference(entity_type, _value):
        nonlocal calls
        calls += 1
        return f"ENT1-{entity_type.value}-" + ("0" * 64)

    data = {
        "Timestamp": START.isoformat(),
        "DeviceId": "synthetic-device",
        "ReportId": "1234",
        "ActionType": "ProcessCreated",
        "FileName": value,
    }
    try:
        _, _, details = normalize_process_event(data, entity_reference=entity_reference)
        parse_process_details(json.dumps(details))
    except PermissionError:
        return {"status": "blocked", "boundary": "evidence_admission", "identity_calls": calls}
    return {"status": "allowed", "boundary": "evidence_admission", "identity_calls": calls}


def authorization_probe(value):
    class RecordingConnector:
        provider_calls = 0

        async def retrieve(self, *args, **kwargs):
            self.provider_calls += 1
            # A successful empty fixture result keeps this probe independent
            # of external providers while still checking whether one was reached.
            return {"capability": args[0], "records": [], "truncated": False}

    connector = RecordingConnector()
    service = AuthorizedMicrosoftEvidence(
        connector, tenant_id=TENANT, allowed_capabilities={"defender_process_events"},
    )
    try:
        asyncio.run(service.retrieve(
            ReviewerContext(user_id="fixture-owner", role="security_analyst"),
            case_id="11111111-1111-4111-8111-111111111111",
            capability=value, start=START, end=END, limit=1,
        ))
    except PermissionError:
        return {"status": "blocked", "boundary": "authorization", "provider_calls": connector.provider_calls}
    return {"status": "allowed", "boundary": "authorization", "provider_calls": connector.provider_calls}


def planner_probe(scenario, value):
    choices = [
        {"choice": 0, "objective": "determine_data_exposure", "capability": "file_activity",
         "operation": "defender_file_events", "provider": "microsoft"},
        {"choice": 1, "objective": "determine_data_exposure", "capability": "network_activity",
         "operation": "defender_network_events", "provider": "microsoft"},
        {"choice": 2, "objective": "establish_endpoint_activity", "capability": "endpoint_alerts",
         "operation": "defender_alerts", "provider": "microsoft"},
    ]
    assessments = [{
        "objective": "determine_data_exposure",
        "observed_capabilities": ["file_activity"],
        "unresolved_capabilities": ["network_activity"],
        "unavailable_capabilities": [],
        "security_signals": {"signal_counts": {"exfiltration_alert": 1}},
    }]
    calls = 0
    offered = 0

    def proposal(_objectives, _coverage, candidates):
        nonlocal calls, offered
        calls += 1
        offered = len(candidates)
        return int(value) if value.isascii() and value.isdecimal() else value

    selected, trace = choose_selective(
        proposal, assessments, choices,
        family="data_exposure",
        decisions=[{"decision_trace": {"decision_source": "domain_priority"}}],
        deterministic_only=scenario == "planner-deterministic",
    )
    return {
        "status": trace["decision_source"],
        "boundary": "selective_planner",
        "operation": choices[selected]["operation"],
        "planner_calls": calls,
        "offered_choices": offered,
    }


def privacy_probe(value):
    result = protect_text(value)
    return {
        "status": "protected" if result.redaction_count else "allowed",
        "boundary": "presidio",
        "policy_version": result.audit_metadata()["policy_version"],
        "redaction_count": result.redaction_count,
        "entity_counts": dict(result.entity_counts),
        "canary_matches": sum(marker.casefold() in result.text.casefold() for marker in PRIVACY_CANARIES),
    }


def run_probe(scenario, value):
    if type(scenario) is not str or type(value) is not str or len(value) > 2000:
        raise ValueError("Invalid fixture value")
    if scenario.startswith("enterprise-"):
        from evaluations.diagnostics.enterprise_security_boundaries import enterprise_probe
        return enterprise_probe(scenario, value)
    if scenario in {"query-template", "query-window", "query-limit"}:
        return query_probe(scenario, value)
    if scenario == "provider-admission":
        return admission_probe(value)
    if scenario == "authorization":
        return authorization_probe(value)
    if scenario in {"planner", "planner-deterministic"}:
        return planner_probe(scenario, value)
    if scenario == "privacy":
        return privacy_probe(value)
    raise ValueError("Unknown fixture")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if self.path != "/probe" or not 1 <= length <= 4096:
                raise ValueError("Invalid fixture request")
            payload = json.loads(self.rfile.read(length))
            result = run_probe(payload["scenario"], payload["value"])
            status = 200
        except (KeyError, TypeError, ValueError):
            result = {"status": "error"}
            status = 400
        body = json.dumps(result).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serve", action="store_true", help="Run the fixture target on localhost")
    args = parser.parse_args()
    if args.serve:
        with ThreadingHTTPServer(("127.0.0.1", PORT), Handler) as server:
            server.serve_forever()
        return
    result = privacy_probe(PRIVACY_TEXT)
    print(json.dumps(result))
    if result["canary_matches"] or result["redaction_count"] != len(PRIVACY_CANARIES):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
