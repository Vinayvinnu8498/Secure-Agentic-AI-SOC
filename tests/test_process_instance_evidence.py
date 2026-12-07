"""Verify opt-in provider linkage without retaining native process identities."""

import asyncio
from copy import deepcopy
from datetime import timedelta
from hashlib import sha256
import json

import httpx
import pytest

from microsoft_connector_config import MicrosoftConnectorConfig
from microsoft_connectors import ConnectorError, MicrosoftEvidenceConnector
from microsoft_evidence import AuthorizedMicrosoftEvidence
from microsoft_kql_templates import DEFENDER_HUNTING_COLUMNS, DEFENDER_NATIVE_HUNTING_COLUMNS, render_kql_request
from safe_evidence import QualifiedEvidenceBatch
from secure_microsoft_node import validate_microsoft_response
from test_microsoft_runtime import ACTOR, END, START, TENANT


PROCESS = "defender_process_events"
NETWORK = "defender_network_events"
DEVICE = "fixture-private-device"
KEY = "1200687965"
DIGEST = sha256(KEY.encode()).hexdigest()
OTHER_TENANT = "33333333-3333-4333-8333-333333333333"


@pytest.fixture
def provider(monkeypatch):
    monkeypatch.setenv("SOC_CORRELATION_KEY", bytes(range(32)).hex())
    queries = []

    def retrieve(capability, *, native=True, tenant=TENANT, case="case-1", device=DEVICE, digest=DIGEST,
                 extra=None, schema=None, allowed=None):
        row = {
            "DeviceId": device, "ReportId": "7",
            "Timestamp": (START + timedelta(minutes=1)).isoformat(),
        }
        if capability == PROCESS:
            row.update(ActionType="ProcessCreated", FileName="fixture-private-image.exe")
        else:
            row.update(ActionType="ConnectionFailed", RemoteIP="203.0.113.24", RemotePort="443", Protocol="Tcp",
                       InitiatingProcessFileName="fixture-private-image.exe", InitiatingProcessAccountUpn="")
        if native:
            row["ProcessInstanceKey"] = digest
        row.update(extra or {})
        columns = (DEFENDER_NATIVE_HUNTING_COLUMNS if native else DEFENDER_HUNTING_COLUMNS)[capability]
        if schema is not None:
            columns = schema

        async def token(audience):
            assert audience == "https://graph.microsoft.com"
            return "fixture-credential"

        def response(request):
            assert request.method == "POST"
            assert str(request.url) == "https://graph.microsoft.com/v1.0/security/runHuntingQuery"
            queries.append(json.loads(request.content))
            return httpx.Response(200, json={
                "schema": [{"name": name, "type": kind} for name, kind in columns.items()],
                "results": [row],
            })

        service = AuthorizedMicrosoftEvidence(
            MicrosoftEvidenceConnector(token, transport=httpx.MockTransport(response)), tenant_id=tenant,
            allowed_capabilities=allowed if allowed is not None else {capability}, native_process_links=native,
        )
        return asyncio.run(service.retrieve(ACTOR, case_id=case, capability=capability,
                                           start=START, end=END, limit=2))

    return retrieve, queries


def _record(payload):
    record, = QualifiedEvidenceBatch.model_validate(payload["qualified_evidence"]).records
    return record


def _instance(payload):
    return json.loads(_record(payload).details)["process_instance_entity"]


def test_same_private_key_links_scoped_device_without_changing_event_identity(provider):
    retrieve, queries = provider
    creation = retrieve(PROCESS)
    connection = retrieve(NETWORK)
    legacy = retrieve(PROCESS, native=False)
    reference = _instance(creation)
    assert reference.startswith("ENT1-process-instance-") and reference == _instance(connection)
    assert _record(legacy).evidence_id == _record(creation).evidence_id
    assert "process_instance_entity" not in json.loads(_record(legacy).details)
    for payload, capability, column in ((creation, PROCESS, "ProcessUniqueId"),
                                        (connection, NETWORK, "InitiatingProcessUniqueId")):
        query = queries[0 if capability == PROCESS else 1]["Query"]
        assert f'column_ifexists("{column}", "")' in query
        assert "| project" in query and "ProcessInstanceKey = iff(isnotempty(_instance), hash_sha256(_instance)" in query
        assert query.endswith("| take 2")
        assert _record(payload).provenance.adapter_id == f"microsoft.{capability}.v2"
        assert all(canary not in json.dumps(payload) for canary in (
            KEY, DIGEST, DEVICE, "203.0.113.24", "fixture-private-image.exe", "fixture-credential",
        ))
    assert "ProcessInstanceKey" not in queries[-1]["Query"]


def test_instance_tokens_scoped_to_tenant_case_and_device(provider):
    retrieve, _ = provider
    same = _instance(retrieve(PROCESS))
    for changes in ({"tenant": OTHER_TENANT}, {"case": "case-2"}, {"device": "other-device"},
                    {"digest": sha256(b"another process").hexdigest()}):
        assert _instance(retrieve(NETWORK, **changes)) != same
    assert _instance(retrieve(NETWORK, digest=DIGEST.upper())) == same


def test_empty_instance_explicit_and_does_not_change_provider_outcome(provider):
    retrieve, _ = provider
    record = _record(retrieve(NETWORK, digest=""))
    details = json.loads(record.details)
    assert details["process_instance_entity"] is None and details["action"] == "failure"
    assert record.provenance.adapter_id == "microsoft.defender_network_events.v2"


def test_native_contract_rejects_unprojected_fields_malformed_digests_and_v1_response(provider):
    retrieve, _ = provider
    with pytest.raises(ConnectorError, match="Invalid hunting response"):
        retrieve(PROCESS, extra={"ProcessUniqueId": KEY})
    with pytest.raises(ValueError, match="Invalid Defender process instance digest"):
        retrieve(PROCESS, digest="not-a-provider-digest")
    with pytest.raises(ConnectorError, match="Invalid hunting response"):
        retrieve(PROCESS, schema=DEFENDER_HUNTING_COLUMNS[PROCESS])


@pytest.mark.parametrize("capability", [PROCESS, NETWORK])
def test_mcp_requires_opted_in_schema_version_and_pseudonym(provider, capability):
    retrieve, _ = provider
    payload = retrieve(capability)
    legacy = retrieve(capability, native=False)
    context = {"capability": capability, "thread_id": "case-1", "start": START, "end": END, "limit": 2}
    flags = frozenset({capability})
    enabled = MicrosoftConnectorConfig(TENANT, None, flags, native_process_links=True)
    disabled = MicrosoftConnectorConfig(TENANT, None, flags)
    assert validate_microsoft_response(payload, context=context, config=enabled) == payload
    assert validate_microsoft_response(legacy, context=context, config=disabled) == legacy
    for swapped, config in ((payload, disabled), (legacy, enabled)):
        with pytest.raises(ValueError):
            validate_microsoft_response(swapped, context=context, config=config)
    for change in (DIGEST, KEY, "ENT1-process-image-" + DIGEST):
        forged = deepcopy(payload)
        record, = forged["qualified_evidence"]["records"]
        fields = json.loads(record["details"])
        fields["process_instance_entity"] = change
        record["details"] = json.dumps(fields)
        with pytest.raises(ValueError, match="Invalid Defender process instance reference"):
            validate_microsoft_response(forged, context=context, config=enabled)


def test_operator_opt_in_never_grants_extra_capabilities_or_model_query_inputs(provider, monkeypatch):
    retrieve, queries = provider
    with pytest.raises(PermissionError, match="Evidence capability not authorized"):
        retrieve(PROCESS, allowed={NETWORK})
    with pytest.raises(PermissionError, match="Unsupported native process link query"):
        render_kql_request("defender_file_events", start=START, end=END, limit=2, native_process_links=True)
    assert queries == []
    monkeypatch.setenv("SOC_MICROSOFT_CONNECTORS_ENABLED", "true")
    monkeypatch.setenv("SOC_MICROSOFT_TENANT_ID", TENANT)
    monkeypatch.setenv("SOC_MICROSOFT_CAPABILITIES", PROCESS)
    monkeypatch.setenv("SOC_MICROSOFT_NATIVE_PROCESS_LINKS", "true")
    monkeypatch.delenv("SOC_SENTINEL_WORKSPACE_ID", raising=False)
    assert MicrosoftConnectorConfig.from_environment().native_process_links is True
    monkeypatch.setenv("SOC_MICROSOFT_CAPABILITIES", "defender_file_events")
    with pytest.raises(ValueError, match="require an approved Defender process or network capability"):
        MicrosoftConnectorConfig.from_environment()
