"""Provider-contract and report-policy acceptance; no real cloud or model calls."""
import asyncio
import copy
import json
from datetime import timedelta

import httpx
import pytest

from correlation_identity import EntityType
from privilege_evidence import normalize_role_change, parse_role_details
from microsoft_connectors import MicrosoftEvidenceConnector
from microsoft_entities import validate_entity_details
from investigation_capabilities import resolve_microsoft_bindings, IncidentFamily, build_investigation_plan
from adaptive_investigation import EvidenceCapability, InvestigationProgress
from adaptive_graph_state import initialize_adaptive_state, validate_adaptive_checkpoint
from adaptive_claim_contract import compile_adaptive_contract, render_adaptive_report, verify_adaptive_report, validate_synthesis_input
from safe_evidence import QualifiedEvidenceRecord, EvidenceProvenance
from test_investigation_correlation import CASE, BASE, TENANT, ACQUIRED, IDENTITY, event, failures, batch

OP = 'entra_role_changes'


def raw_role(*, minute=12, target='analyst@example.test', actor='administrator@example.test', operation='Add member to role', result='success'):
    return {'id': 'role-audit-fixture', 'category': 'RoleManagement',
            'activityDisplayName': operation, 'activityDateTime': (BASE + timedelta(minutes=minute)).isoformat(),
            'result': result, 'initiatedBy': {'user': {'userPrincipalName': actor}, 'app': None},
            'targetResources': [{'type': 'User', 'userPrincipalName': target},
                                {'type': 'Role', 'displayName': 'untrusted raw role display name'}]}


def normalize(item):
    return normalize_role_change(item, entity_reference=lambda kind, value: IDENTITY.derive(
        tenant_id=TENANT, case_id=CASE, entity_type=kind, value=value))


def role_record(**kw):
    item = raw_role(**kw)
    return QualifiedEvidenceRecord(source_system='Microsoft Entra ID', source_event_id=item['id'],
        event_type='directory_role_membership', event_time=BASE+timedelta(minutes=kw.get('minute', 12)),
        ingested_at=ACQUIRED, case_id=CASE, mode='live', details=json.dumps(normalize(item)),
        provenance=EvidenceProvenance(source_namespace='ms.entra_audit.'+TENANT,
            adapter_id='microsoft.entra_role_changes.v1', acquisition_kind='live_query', acquired_at=ACQUIRED))


def state_for(records, *, role_outcome=None):
    bindings = resolve_microsoft_bindings(configured_operations=frozenset({OP, 'entra_signins'}),
                                          granted_operations=frozenset({OP, 'entra_signins'}))
    plan = build_investigation_plan(incident_family=IncidentFamily.PRIVILEGE, bindings=bindings)
    state = initialize_adaptive_state(investigation_id=CASE, incident_family=IncidentFamily.PRIVILEGE, plan=plan)
    state['execution_scope'] = {'owner_id': 'fixture-analyst', 'start': BASE.isoformat(),
                               'end': (BASE+timedelta(hours=2)).isoformat()}
    state['qualified_evidence_batches'] = [batch(records).model_dump(mode='json')] if records else []
    for objective, cap, operation in [('assess_privilege_changes', 'privilege_activity', OP),
                                      ('establish_identity_activity', 'identity_signins', 'entra_signins')]:
        ids = [r.evidence_id for r in records if (r.event_type == 'directory_role_membership') == (cap == 'privilege_activity')]
        outcome = (role_outcome if cap == 'privilege_activity' and role_outcome else 'observed' if ids else 'empty')
        state['decisions'].append({'objective': objective, 'capability': cap, 'operation': operation})
        state['observations'].append({'objective': objective, 'capability': cap, 'outcome': outcome,
                                    'record_count': len(ids), 'evidence_ids': ids, 'truncated': outcome == 'partial'})
    state['progress'] = InvestigationProgress(attempted_capabilities=plan.authorized_capabilities,
        retrieval_count=2, record_count=len(records), planner_decisions=2).model_dump(mode='json')
    state['stop_reason'] = 'capabilities_exhausted'
    validate_adaptive_checkpoint(state, investigation_id=CASE)
    return state


def report_for(state):
    contract = compile_adaptive_contract(state, investigation_id=CASE)
    validate_synthesis_input(contract[1])
    outcome = 'model_agreed' if state['progress']['record_count'] else 'no_evidence'
    report = render_adaptive_report(contract, contract[2], outcome,
        model_proposed_focus=contract[2] if outcome == 'model_agreed' else None)
    assert verify_adaptive_report(state, report, investigation_id=CASE) == report
    return report, contract[1]


def test_privilege_capability_requires_both_grants():
    for configured, granted in [({OP}, set()), (set(), {OP}), ({OP}, {'entra_signins'})]:
        assert not resolve_microsoft_bindings(configured_operations=frozenset(configured), granted_operations=frozenset(granted))
    bindings = resolve_microsoft_bindings(configured_operations=frozenset({OP}), granted_operations=frozenset({OP}))
    assert len(bindings) == 1 and bindings[0].capability == EvidenceCapability.PRIVILEGE_ACTIVITY


def test_fixed_read_only_graph_query_and_boundary():
    calls = []
    async def token(audience):
        assert audience == 'https://graph.microsoft.com'
        return 'fixture-token'
    def handler(request):
        calls.append(request)
        assert request.method == 'GET' and request.url.path == '/v1.0/auditLogs/directoryAudits'
        assert request.url.host == 'graph.microsoft.com'
        assert request.url.params['$top'] == '2'
        query = request.url.params['$filter']
        assert 'activityDateTime ge' in query and 'activityDateTime le' in query
        assert "activityDisplayName eq 'Add member to role'" in query
        assert "activityDisplayName eq 'Remove member from role'" in query
        return httpx.Response(200, json={'value': [raw_role(), raw_role(minute=60)]})
    connector = MicrosoftEvidenceConnector(token, transport=httpx.MockTransport(handler))
    result = asyncio.run(connector.retrieve(OP, start=BASE, end=BASE+timedelta(hours=1), limit=2))
    assert result['records'] == [raw_role()] and result['truncated'] is True and len(calls) == 1


def test_normalization_separates_actor_and_target_and_excludes_raw_data():
    details = normalize(raw_role())
    assert details['operation'] == 'add_member' and details['result'] == 'success'
    assert details['initiator_account_entity'] != details['target_account_entities'][0]
    serialized = json.dumps(details)
    for value in ('administrator@example.test', 'analyst@example.test', 'untrusted raw role display name'):
        assert value not in serialized
    validate_entity_details(serialized, OP)


@pytest.mark.parametrize('mutation', ['category', 'operation', 'initiator', 'targets', 'target_type'])
def test_malformed_or_unrelated_provider_records_rejected(mutation):
    raw = raw_role()
    if mutation == 'category': raw['category'] = 'GroupManagement'
    if mutation == 'operation': raw['activityDisplayName'] = 'Add eligible member to role'
    if mutation == 'initiator': raw['initiatedBy'] = 'invalid'
    if mutation == 'targets': raw['targetResources'] = [None]
    if mutation == 'target_type': raw['targetResources'][0]['Type'] = 'Group'
    with pytest.raises(ValueError): normalize(raw)


@pytest.mark.parametrize('mutation', ['extra', 'duplicate', 'invalid_ref', 'duplicate_target', 'result'])
def test_normalized_contract_rejects_invalid_fields(mutation):
    details = normalize(raw_role())
    if mutation == 'extra': details['attack_confirmed'] = True
    if mutation == 'invalid_ref': details['initiator_account_entity'] = 'invented'
    if mutation == 'duplicate_target': details['target_account_entities'] *= 2
    if mutation == 'result': details['result'] = 'approved'
    raw = json.dumps(details)
    if mutation == 'duplicate': raw = raw[:-1] + ', "operation":"remove_member"}'
    with pytest.raises(ValueError): parse_role_details(raw)


@pytest.mark.parametrize('kw,linked', [({}, True), ({'target':'other@example.test'}, False),
    ({'target': None, 'actor':'analyst@example.test'}, False), ({'result':'failure'}, False),
    ({'result':'timeout'}, False), ({'result':'unknownFutureValue'}, False),
    ({'operation':'Remove member from role'}, False), ({'minute':8}, False),
    ({'minute':7}, False), ({'minute':38}, True), ({'minute':39}, False)])
def test_role_association_requires_explicit_target_success_and_bounded_time(kw, linked):
    records = failures() + [event('success', 8, successful=True), role_record(**kw)]
    report, model_input = report_for(state_for(records))
    assert bool(report['role_associations']) is linked
    assert report['assessment'] == ('possible_security_incident' if linked else 'suspicious_activity_observed')
    assert report['compromise_established'] is False and report['causation_established'] is False
    assert report['action_executed'] is False and report['requires_human_review'] is True
    if linked:
        link = report['role_associations'][0]
        assert link['role_evidence_id'] == records[-1].evidence_id
        assert link['unauthorized_privilege_change_established'] is False
        assert report['selected_focus'] == 'review_role_activity'
    assert model_input['role_association_present'] is linked
    assert 'ENT1-' not in json.dumps(model_input) and 'E3-' not in json.dumps(model_input)
    assert report['report_version'] == '1.2'
    assert all(x['technique_id'] == 'T1110' for x in report['mitre_candidates'])


@pytest.mark.parametrize('result,signal', [('success','directory_role_add_reported'), ('failure','directory_role_change_failed'), ('timeout','directory_role_change_unknown')])
def test_standalone_role_activity_is_inconclusive(result, signal):
    report, _ = report_for(state_for([role_record(result=result)]))
    assert report['assessment'] == 'inconclusive'
    assert report['observed_facts'][0]['observations'] == [signal]
    assert report['observed_facts'][0]['time_semantics'] == 'directory_audit_activity'
    assert not report['hypotheses'] and not report['mitre_candidates']


@pytest.mark.parametrize('outcome', ['empty','partial','unavailable'])
def test_empty_or_partial_privilege_coverage_is_not_proof_of_safety(outcome):
    report, projection = report_for(state_for([], role_outcome=outcome))
    assert report['assessment'] == 'insufficient_evidence'
    assert report['retrieval_coverage'][0]['outcome'] == outcome
    assert 'effective_privileges_not_established' in report['missing_evidence']
    assert not projection['role_activity_present']


@pytest.mark.parametrize('alter', ['causal', 'authorization', 'remove_role_fact', 'role_result', 'role_time'])
def test_report_tampering_rejected(alter):
    state = state_for(failures() + [event('success', 8, successful=True), role_record()])
    report, _ = report_for(state)
    altered = copy.deepcopy(report)
    if alter == 'causal': altered['role_associations'][0]['causation_established'] = True
    if alter == 'authorization': altered['role_associations'][0]['unauthorized_privilege_change_established'] = True
    if alter == 'remove_role_fact': altered['role_activity'] = []
    if alter == 'role_result': altered['role_activity'][0]['result'] = 'failure'
    if alter == 'role_time': altered['role_associations'][0]['elapsed_seconds'] = 1
    with pytest.raises(ValueError): verify_adaptive_report(state, altered, investigation_id=CASE)


def test_cross_tenant_role_record_rejected():
    role = role_record()
    foreign = role.model_copy(update={'provenance': role.provenance.model_copy(update={'source_namespace':'ms.entra_audit.'+'2'*32})})
    state = state_for(failures() + [event('success', 8, successful=True), foreign])
    with pytest.raises(ValueError): compile_adaptive_contract(state, investigation_id=CASE)


def test_existing_v11_report_shape_and_focus_preserved():
    from test_adaptive_synthesis import state_for as legacy_state, report_for as legacy_report, scenario_records
    report = legacy_report(legacy_state(scenario_records('correlated')))
    assert report['report_version'] == '1.1'
    assert 'role_activity' not in report and 'role_associations' not in report
    assert report['selected_focus'] == 'review_alert_association'
