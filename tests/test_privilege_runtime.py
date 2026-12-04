"""P5.6 directory-role integration over real local MCP, SQLite and API.

Cloud OAuth/Graph responses and model recommendations are fixtures. The
existing authorization, admission, privacy, audit and review code is real.
"""
import asyncio
import json
import time
from uuid import UUID
from datetime import timedelta

import httpx
import httpx2
import jwt
import pytest

import test_microsoft_runtime as runtime_fixture
from test_microsoft_runtime import environment, ACTOR, START, END, create_microsoft_mcp_token
from test_mcp_tool_execution import execute_mcp_request


@pytest.fixture(autouse=True)
def stable_fixture(monkeypatch):
    # Stable synthetic identities, not a production secret or permission.
    monkeypatch.setattr(runtime_fixture, 'uuid4', lambda: UUID('aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'))
    monkeypatch.setenv('SOC_CORRELATION_KEY', bytes(range(32)).hex())


def test_privilege_mcp_adaptive_report_and_review(environment, monkeypatch, tmp_path):
    import adaptive_graph as adaptive
    import audit_log
    import llm_client
    import microsoft_runtime
    import main
    import persistent_state
    from auth import JWT_ISSUER, JWT_AUDIENCE, JWT_ALGORITHM
    from mcp_server import mcp
    from microsoft_connectors import MicrosoftEvidenceConnector
    from adaptive_runtime import start_authorized_adaptive_run
    from investigation_capabilities import IncidentFamily
    from adaptive_graph_state import validate_adaptive_checkpoint
    from fastapi.testclient import TestClient

    env = environment
    case = env['thread_id']
    token = create_microsoft_mcp_token(monkeypatch, ACTOR)
    log = tmp_path/'privilege-audit.jsonl'
    monkeypatch.setattr(audit_log, 'AUDIT_LOG_PATH', log)
    monkeypatch.setattr(microsoft_runtime, 'write_audit_event', audit_log.write_audit_event)
    monkeypatch.setenv('SOC_MICROSOFT_CAPABILITIES', 'entra_signins,entra_role_changes')
    requests = []
    account = 'analyst@example.test'
    def provider(request):
        assert request.url.host == 'graph.microsoft.com' and request.method == 'GET'
        assert request.headers['Authorization'] == 'Bearer fixture-token'
        requests.append(request.url.path)
        if request.url.path.endswith('/signIns'):
            records = [{'id': f'role-fixture-signin-{i}',
                        'createdDateTime': (START+timedelta(hours=2, minutes=i)).isoformat(),
                        'userPrincipalName': account, 'ipAddress':'192.0.2.45',
                        'status':{'errorCode':50126}} for i in range(5)]
            records.append({'id':'role-fixture-success', 'createdDateTime':(START+timedelta(hours=2, minutes=8)).isoformat(),
                            'userPrincipalName':account,'ipAddress':'192.0.2.45','status':{'errorCode':0}})
        elif request.url.path.endswith('/directoryAudits'):
            assert 'activityDisplayName eq' in request.url.params['$filter']
            records = [{'id':'role-fixture-add', 'category':'RoleManagement',
                'activityDisplayName':'Add member to role', 'activityDateTime':(START+timedelta(hours=2,minutes=12)).isoformat(),
                'result':'success','initiatedBy':{'user':{'userPrincipalName':'administrator@example.test'}},
                'targetResources':[{'type':'User','userPrincipalName':account},{'type':'Role','displayName':'Fixture role'}]}]
        else:
            raise AssertionError('Unexpected provider path')
        return httpx.Response(200, json={'value':records})
    class Connector(MicrosoftEvidenceConnector):
        def __init__(self, token_provider, *, workspace_id=None):
            super().__init__(token_provider,workspace_id=workspace_id,transport=httpx.MockTransport(provider))
    monkeypatch.setattr(microsoft_runtime,'MicrosoftEvidenceConnector',Connector)

    # Enabling a capability is insufficient: the current grant excludes it.
    denied = asyncio.run(execute_mcp_request(token, 'lookup_microsoft_evidence', {
        'thread_id':case,'capability':'entra_role_changes','start':START.isoformat(),'end':END.isoformat(),'limit':50}))
    assert denied.is_error and not requests and not env['calls']

    env['grants'][case]['capabilities'] = ['entra_signins','entra_role_changes']
    env['grant_path'].write_text(json.dumps(env['grants']),encoding='utf-8')
    monkeypatch.setattr(adaptive,'select_adaptive_decision_with_ollama',lambda objectives, assessments, choices:
        next((i for i,x in enumerate(choices) if x['capability']=='identity_signins'),0))
    monkeypatch.setattr(llm_client,'select_adaptive_synthesis_focus',lambda projection: 'review_role_activity')
    app = mcp.streamable_http_app()
    original = adaptive.execute_adaptive_retrieval
    async def retrieve_with_transport(**kwargs):
        return await original(**kwargs, transport=httpx2.ASGITransport(app=app))
    monkeypatch.setattr(adaptive,'execute_adaptive_retrieval',retrieve_with_transport)
    saver = persistent_state.create_checkpointer(tmp_path/'adaptive_investigations.sqlite3')
    config = {'configurable':{'thread_id':case,'checkpoint_ns':''}}
    graph = adaptive.build_adaptive_graph(checkpointer=saver)
    async def run():
        async with mcp.session_manager.run():
            return await start_authorized_adaptive_run(graph,actor=ACTOR,thread_id=case,
                incident_family=IncidentFamily.PRIVILEGE,start=START,end=END)
    try:
        result = asyncio.run(run())
        assert result['progress']['record_count']==7, result
        assert result['progress']['retrieval_count']==2
        assert requests == ['/v1.0/auditLogs/signIns','/v1.0/auditLogs/directoryAudits']
        state = graph.get_state(config).values
        validate_adaptive_checkpoint(state,investigation_id=case)
        report = state['synthesis_report']
        assert report['assessment']=='possible_security_incident'
        assert report['selected_focus']=='review_role_activity'
        assert report['report_version']=='1.2'
        assert len(report['role_activity'])==1 and len(report['role_associations'])==1
        assert report['role_associations'][0]['elapsed_seconds']==240
        assert report['role_associations'][0]['unauthorized_privilege_change_established'] is False
        assert report['compromise_established'] is False and report['causation_established'] is False
        raw = json.dumps(state)
        for forbidden in (account,'administrator@example.test','192.0.2.45','fixture-secret','fixture-token','Fixture role'):
            assert forbidden not in raw
    finally:
        saver.conn.close()

    # Re-open SQLite via the real owner-bound P5.5 endpoint after acquisition
    # is disabled. Review confirms a provisional report, not compromise.
    monkeypatch.setenv('SOC_MICROSOFT_CONNECTORS_ENABLED','false')
    import os
    secret = os.environ['SOC_JWT_SECRET']
    def headers(user):
        now=int(time.time())
        return {'Authorization':'Bearer '+jwt.encode({'sub':user,'role':'security_analyst',
            'iss':JWT_ISSUER,'aud':JWT_AUDIENCE,'iat':now,'nbf':now,'exp':now+300},secret,algorithm=JWT_ALGORITHM)}
    url=f'/alerts/agent/investigations/{case}/adaptive/report'
    with TestClient(main.app) as client:
        assert client.get(url).status_code in (401,403)
        assert client.get(url,headers=headers('other-analyst')).status_code==404
        response=client.get(url,headers=headers(ACTOR.user_id))
        assert response.status_code==200,response.text
        assert 'no-store' in response.headers['Cache-Control']
        view=response.json()
        assert view['report']==report
        assert client.post(url+'/review',headers=headers(ACTOR.user_id),json={'decision':'approve','report_sha256':'0'*64}).status_code==409
        approved=client.post(url+'/review',headers=headers(ACTOR.user_id),json={'decision':'approve','report_sha256':view['report_sha256']})
        assert approved.status_code==200,approved.text
        assert approved.json()['analysis_status']=='human_approved'
        assert approved.json()['action_executed'] is False
        assert client.get(url,headers=headers(ACTOR.user_id)).json()['analysis_status']=='human_approved'
    assert len(requests)==2
    events=[json.loads(line) for line in log.read_text(encoding='utf-8').splitlines()]
    role_audits=[e for e in events if e.get('capability')=='entra_role_changes']
    assert [e['outcome'] for e in role_audits]==['requested','denied','requested','authorized','completed']
    assert any(e.get('event_type')=='adaptive_report_review_approved' for e in events)
    assert 'fixture-token' not in log.read_text(encoding='utf-8')
