"""Local vault acceptance. Owner and audit boundaries stubbed explicitly."""
import base64
from copy import deepcopy
import json
import sqlite3
from contextlib import closing
from types import SimpleNamespace
import pytest
import managed_report_exports as m

CASE='fixture-case'
OWNER=SimpleNamespace(user_id='fixture-owner')
OTHER=SimpleNamespace(user_id='fixture-other')
CANARY='synthetic-private-report-marker'

@pytest.fixture
def setup(tmp_path,monkeypatch):
    clock=[1700000000]
    events=[]
    def owner(actor,case):
        if actor.user_id!=OWNER.user_id or case!=CASE:
            raise PermissionError('denied')
    def audit(event,outcome,**kwargs):
        events.append(event)
        return {'event_type':event,'outcome':outcome}
    monkeypatch.setattr(m,'require_authorized_owner',owner)
    monkeypatch.setattr(m.audit_log,'write_audit_event',audit)
    monkeypatch.setattr(m,'_now',lambda:clock[0])
    vault=m.ManagedReportVault(tmp_path/'vault.sqlite3',60)
    vault.initialize()
    view={'thread_id':CASE,'analysis_status':'human_approved','review':{'decision':'approve','reviewer_id':OWNER.user_id},
          'report_review_pending':False,'action_executed':False,'conclusion_established':False,
          'report_sha256':'a'*64,'report':{'sample':CANARY}}
    return vault,view,clock,events

def raw(envelope):
    return json.dumps(envelope).encode()

def count(vault):
    with closing(sqlite3.connect(vault.path)) as conn:
        return conn.execute('SELECT count(*) FROM managed_report_export_keys_v1').fetchone()[0]

def test_round_trip_no_plaintext_at_rest(setup):
    vault,view,_,events=setup
    first=vault.export(OWNER,CASE,view)
    second=vault.export(OWNER,CASE,view)
    assert first['ciphertext']!=second['ciphertext'] and first['artifact_id']!=second['artifact_id']
    assert CANARY not in json.dumps(first) and CANARY.encode() not in vault.path.read_bytes()
    assert json.loads(vault.restore(OWNER,CASE,view,raw(first)))==view
    assert events==['adaptive_report_export_created','adaptive_report_export_created','adaptive_report_export_restored']

@pytest.mark.parametrize('field',['ciphertext','expires_at','artifact_id','version'])
def test_tampered_envelope_denied(setup,field):
    vault,view,_,events=setup
    envelope=vault.export(OWNER,CASE,view)
    if field=='ciphertext':
        data=bytearray(base64.b64decode(envelope[field]));data[-1]^=1
        envelope[field]=base64.b64encode(data).decode()
    else: envelope[field]='invalid'
    with pytest.raises(m.ExportUnavailable): vault.restore(OWNER,CASE,view,raw(envelope))
    assert events==['adaptive_report_export_created']

def test_cross_owner_and_case_denied(setup):
    vault,view,_,_=setup
    e=vault.export(OWNER,CASE,view)
    for actor,case in [(OTHER,CASE),(OWNER,'foreign-case')]:
        with pytest.raises(PermissionError): vault.export(actor,case,view)
        with pytest.raises(PermissionError): vault.restore(actor,case,view,raw(e))
        with pytest.raises(PermissionError): vault.revoke(actor,case,e['artifact_id'])
    assert count(vault)==1

def test_revocation_persists_on_reopen(setup):
    vault,view,_,_=setup
    e=vault.export(OWNER,CASE,view)
    vault.revoke(OWNER,CASE,e['artifact_id'])
    assert count(vault)==0
    with pytest.raises(m.ExportUnavailable): m.ManagedReportVault(vault.path,60).restore(OWNER,CASE,view,raw(e))

def test_expiration_and_purge(setup):
    vault,view,clock,_=setup
    e=vault.export(OWNER,CASE,view)
    clock[0]+=60
    with pytest.raises(m.ExportUnavailable): vault.restore(OWNER,CASE,view,raw(e))
    assert vault.purge_expired()==1 and count(vault)==0
    clock[0]-=60
    with pytest.raises(m.ExportUnavailable): vault.restore(OWNER,CASE,view,raw(e))

def test_audit_failure_rolls_back_operations(setup,monkeypatch):
    vault,view,_,_=setup
    e=vault.export(OWNER,CASE,view)
    monkeypatch.setattr(m.audit_log,'write_audit_event',lambda *a,**k:None)
    with pytest.raises(RuntimeError): vault.export(OWNER,CASE,view)
    with pytest.raises(RuntimeError): vault.restore(OWNER,CASE,view,raw(e))
    with pytest.raises(RuntimeError): vault.revoke(OWNER,CASE,e['artifact_id'])
    assert count(vault)==1

def test_unapproved_or_changed_report_denied(setup):
    vault,view,_,_=setup
    e=vault.export(OWNER,CASE,view)
    changed=deepcopy(view);changed['analysis_status']='unverified'
    with pytest.raises(m.ExportUnavailable): vault.export(OWNER,CASE,changed)
    changed=deepcopy(view);changed['report']['sample']='changed'
    with pytest.raises(m.ExportUnavailable): vault.restore(OWNER,CASE,changed,raw(e))

def test_active_limit(setup):
    vault,view,_,_=setup
    for _ in range(m.MAX_ACTIVE_PER_CASE): vault.export(OWNER,CASE,view)
    with pytest.raises(m.ExportLimit): vault.export(OWNER,CASE,view)
    assert count(vault)==m.MAX_ACTIVE_PER_CASE

def test_missing_vault_never_recreated(setup):
    vault,view,_,_=setup
    vault.path.unlink()
    with pytest.raises(sqlite3.Error): vault.export(OWNER,CASE,view)
    assert not vault.path.exists()
