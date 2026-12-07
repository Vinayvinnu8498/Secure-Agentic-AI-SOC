"""Acceptance of native evidence discrimination; synthetic component fixtures."""
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
import json
import pytest
from investigation_verification import verification_readiness, project_verification_readiness

CASE = 'fixture-case'
T0 = datetime(2025, 1, 1, tzinfo=timezone.utc)
CAPS = {'endpoint_processes', 'network_activity'}

def record(eid, kind, instance, minute, *, device='a', tenant='1', case=CASE, image='b', version=2):
    operation = 'defender_process_events' if kind == 'process' else 'defender_network_events'
    return SimpleNamespace(evidence_id=eid, case_id=case, event_time=T0+timedelta(minutes=minute),
        event_type='endpoint_process_creation' if kind=='process' else 'endpoint_network_connection',
        source_system='Microsoft Defender XDR',
        provenance=SimpleNamespace(source_namespace=f'ms.defender_{kind}.{tenant*32}',
          adapter_id=f'microsoft.{operation}.v{version}', acquisition_kind='live_query'),
        details=json.dumps({'device_entity':'ENT1-defender-device-'+device*64,
            'image_entity':'ENT1-process-image-'+image*64,
            'process_instance_entity':None if instance is None else 'ENT1-process-instance-'+instance*64}))

def assess(records, *, allowed=CAPS, enabled=True, limited=False):
    report={'investigation_id':CASE,'temporal_review':{'facts':[{'id':r.evidence_id,'outcome':'observed'} for r in records],
        'hypotheses':[], 'coverage_limited':limited}, 'retrieval_coverage':[]}
    return verification_readiness(report,records,allowed_capabilities=allowed,native_enabled=enabled)

def test_native_match_excludes_rival_without_causation():
    result=assess([record('P1','process','c',1),record('P2','process','d',2),record('N','network','c',3)])
    group,=result['groups']
    assert {c['evidence_id']:c['relationship'] for c in group['candidates']} == {
        'P1':'provider_reported_instance_match','P2':'provider_reported_distinct_instances'}
    assert group['discrimination']['reported_matching_observed_candidates']==1
    assert group['discrimination']['reported_distinct_observed_candidates']==1
    assert not group['causation_established'] and not group['event_equivalence_established']
    assert result['requires_human_review'] and not result['action_executed']
    projection=json.dumps(project_verification_readiness(result))
    assert 'ENT1-' not in projection and CASE not in projection and 'P1' not in projection

@pytest.mark.parametrize('minute', [0,1])
def test_matching_instance_conflicting_time(minute):
    group,=assess([record('P','process','c',1),record('N','network','c',minute)])['groups']
    assert group['candidates'][0]['relationship']=='matching_instance_conflicting_time_order'
    assert group['investigative_priority']=='reconcile_conflicting_or_multiple_source_reports'

@pytest.mark.parametrize('kwargs',[{'device':'e'},{'tenant':'2'}])
def test_foreign_scope_never_links(kwargs):
    assert assess([record('P','process','c',1,**kwargs),record('N','network','c',2)])['groups']==[]

def test_foreign_case_rejected():
    with pytest.raises(PermissionError):
        assess([record('P','process','c',1,case='foreign'),record('N','network','c',2)])

@pytest.mark.parametrize('allowed,enabled',[(set(),True),(CAPS,False),({'endpoint_processes'},True)])
def test_missing_native_identity_does_not_grant_lookup(allowed,enabled):
    group,=assess([record('P','process',None,1),record('N','network','c',2)],allowed=allowed,enabled=enabled)['groups']
    assert group['candidates'][0]['relationship']=='entity_and_time_only'
    assert not group['native_fields_in_authorized_bounded_read']
    assert not group['exact_native_lookup_authorized']
    assert group['investigative_priority']=='unresolved_without_source_native_verifier'

def test_incomplete_coverage_stays_explicit():
    result=assess([record('P','process','c',1),record('N','network','c',2)],limited=True)
    assert result['coverage_limited']
    assert result['groups'][0]['investigative_priority']=='review_incomplete_coverage'

def test_long_running_process_native_link():
    group,=assess([record('P','process','c',1),record('N','network','c',60,image='e')])['groups']
    assert group['candidates'][0]['relationship']=='provider_reported_instance_match'
