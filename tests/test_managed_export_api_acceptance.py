"""Local authenticated API acceptance; no live providers or model inference."""
import base64
import json
import os
import sqlite3
from contextlib import closing

import jwt
import pytest
from fastapi.testclient import TestClient

import audit_log
import managed_report_exports as m
from test_adaptive_checkpoint_freshness import fresh_authority, owned_fresh_report


@pytest.fixture
def api(owned_fresh_report, tmp_path, monkeypatch):
    app, headers, url, snapshot, _ = owned_fresh_report
    path = tmp_path / 'export-vault.sqlite3'
    monkeypatch.setenv('SOC_MANAGED_REPORT_EXPORT_DB', str(path))
    monkeypatch.setenv('SOC_MANAGED_REPORT_EXPORT_TTL_SECONDS', '60')
    m.ManagedReportVault.from_environment().initialize()
    clock = [1700000000]
    monkeypatch.setattr(m, '_now', lambda: clock[0])
    claims = jwt.decode(headers['Authorization'].split()[1], options={'verify_signature': False})
    claims['sub'] = 'fixture-unrelated-owner'
    other = {'Authorization': 'Bearer ' + jwt.encode(claims, os.environ['SOC_JWT_SECRET'], algorithm='HS256')}
    return app, headers, other, url, path, clock


def approve(client, url, headers):
    pending = client.get(url, headers=headers)
    assert pending.status_code == 200, pending.text
    response = client.post(url + '/review', headers=headers, json={'decision':'approve', 'report_sha256':pending.json()['report_sha256']})
    assert response.status_code == 200, response.text
    assert response.json()['analysis_status'] == 'human_approved'
    return response.json()


def create(client, url, headers):
    r = client.post(url + '/exports', headers=headers)
    assert r.status_code == 201, r.text
    assert set(r.json()) == {'version','artifact_id','expires_at','ciphertext'}
    assert 'no-store' in r.headers.get('cache-control','')
    return r.json()


def count(path):
    with closing(sqlite3.connect(path)) as db:
        return db.execute('SELECT count(*) FROM managed_report_export_keys_v1').fetchone()[0]


def events():
    return [json.loads(x)['event_type'] for x in audit_log.AUDIT_LOG_PATH.read_text(encoding='utf-8').splitlines()]


def test_roundtrip_reopen_and_revoke(api):
    app,h,other,url,path,clock=api
    with TestClient(app) as c:
        assert c.post(url+'/exports',headers=h).status_code == 404
        approved=approve(c,url,h)
        e=create(c,url,h)
        assert approved['report_sha256'] not in json.dumps(e)
        assert json.dumps(approved['report'],sort_keys=True).encode() not in path.read_bytes()
    with TestClient(app) as c:
        restored=c.post(url+'/exports/restore',headers=h,json=e)
        assert restored.status_code == 200, restored.text
        assert restored.json()==approved
        assert 'no-store' in restored.headers['cache-control']
        assert c.delete(url+'/exports/'+e['artifact_id'],headers=h).status_code==204
    with TestClient(app) as c:
        assert c.post(url+'/exports/restore',headers=h,json=e).status_code==404
    assert count(path)==0
    for action in ('created','restored','revoked'):
        assert events().count('adaptive_report_export_'+action)==1


def test_cross_owner_denial(api):
    app,h,other,url,path,clock=api
    with TestClient(app) as c:
        approve(c,url,h)
        e=create(c,url,h)
        assert c.post(url+'/exports',headers=other).status_code==404
        assert c.post(url+'/exports/restore',headers=other,json=e).status_code==404
        assert c.delete(url+'/exports/'+e['artifact_id'],headers=other).status_code==404
        assert c.post(url+'/exports',headers={}).status_code in (401,403)
        assert c.post(url+'/exports/restore',headers=h,json=e).status_code==200
    assert count(path)==1
    assert events().count('adaptive_report_export_created')==1
    assert events().count('adaptive_report_export_restored')==1
    assert 'adaptive_report_export_revoked' not in events()


def test_malformed_tampered_and_oversized(api):
    app,h,other,url,path,clock=api
    with TestClient(app) as c:
        approve(c,url,h)
        e=create(c,url,h)
        data=bytearray(base64.b64decode(e['ciphertext'])); data[-1]^=1
        tampered={**e,'ciphertext':base64.b64encode(data).decode()}
        for raw in (b'{',json.dumps(tampered).encode(),b'{"version":"x","version":"y"}'):
            r=c.post(url+'/exports/restore',headers=h,content=raw)
            assert r.status_code==404,r.text
        assert c.post(url+'/exports/restore',headers=h,content=b'x'*(m.MAX_ENVELOPE_BYTES+1)).status_code==413
        assert c.post(url+'/exports/restore',headers=h,json=e).status_code==200
    assert count(path)==1
    assert events().count('adaptive_report_export_restored')==1


def test_expiration_and_purge(api):
    app,h,other,url,path,clock=api
    with TestClient(app) as c:
        approve(c,url,h)
        e=create(c,url,h)
    clock[0]+=60
    with TestClient(app) as c:
        assert c.post(url+'/exports/restore',headers=h,json=e).status_code==404
    assert m.ManagedReportVault.from_environment().purge_expired()==1
    clock[0]-=60
    with TestClient(app) as c:
        assert c.post(url+'/exports/restore',headers=h,json=e).status_code==404
    assert count(path)==0


def test_export_audit_failure_rolls_back(api,monkeypatch):
    app,h,other,url,path,clock=api
    with TestClient(app) as c:
        approve(c,url,h)
        e=create(c,url,h)
        original=audit_log.write_audit_event
        def failure(event,*args,**kwargs):
            if event.startswith('adaptive_report_export_'):
                raise RuntimeError('synthetic audit outage')
            return original(event,*args,**kwargs)
        with monkeypatch.context() as patch:
            patch.setattr(audit_log,'write_audit_event',failure)
            for r in (c.post(url+'/exports',headers=h),c.post(url+'/exports/restore',headers=h,json=e),c.delete(url+'/exports/'+e['artifact_id'],headers=h)):
                assert r.status_code==503,r.text
                assert 'synthetic audit outage' not in r.text
            assert count(path)==1
        assert c.post(url+'/exports/restore',headers=h,json=e).status_code==200
    assert events().count('adaptive_report_export_created')==1
    assert events().count('adaptive_report_export_restored')==1
    assert 'adaptive_report_export_revoked' not in events()
