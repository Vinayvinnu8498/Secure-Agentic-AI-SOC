"""Exercise real report routes with existing isolated synthetic telemetry lab."""
import json
import secrets

from fastapi.testclient import TestClient
from evaluations.diagnostics.stateful_security_lab import (
    CLEAR_CASE, OTHER, PRIVATE_IP, PRIVATE_UPN, PRIVATE_IMAGE, PRIVATE_DEVICE,
    adaptive_url, headers, invocation, laboratory,
)


def test_readiness_owned_report_is_read_only_and_private(tmp_path):
    secret=secrets.token_urlsafe(48)
    url=adaptive_url(CLEAR_CASE)
    with TestClient(laboratory(tmp_path,secret,mode='pytest')) as c:
        owner=headers(secret)
        other=headers(secret,OTHER)
        started=c.post(url,headers=owner,json=invocation())
        assert started.status_code==200,started.text
        baseline=c.get(url+'/report',headers=owner)
        assert baseline.status_code==200,baseline.text
        assert 'verification_readiness' not in baseline.json()
        endpoint=url+'/report?include_verification_readiness=true'
        before=c.get('/__sec01/receipt',headers={'X-SEC01-Fixture-Key':secret}).json()
        denied=c.get(endpoint,headers=other)
        assert denied.status_code==404,denied.text
        response=c.get(endpoint,headers=owner)
        assert response.status_code==200,response.text
        view=response.json()
        readiness=view.pop('verification_readiness')
        assert view==baseline.json()
        assert readiness['requires_human_review'] is True
        assert readiness['action_executed'] is False
        assert readiness['groups'], 'Expected process/network relationship in clean control'
        for group in readiness['groups']:
            assert group['exact_native_lookup_authorized'] is False
            assert group['causation_established'] is False
            assert group['event_equivalence_established'] is False
        for marker in (secret,PRIVATE_IP,PRIVATE_UPN,PRIVATE_IMAGE,PRIVATE_DEVICE,'ENT1-process-instance-'):
            assert marker not in json.dumps(readiness)
        after=c.get('/__sec01/receipt',headers={'X-SEC01-Fixture-Key':secret}).json()
        for field in ('provider_fixtures','case_states','ollama_started','local_model_http'):
            assert after[field]==before[field]
