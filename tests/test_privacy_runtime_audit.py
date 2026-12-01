"""Exercise privacy audit ordering and count-only records with local transport mocks."""
import io
import json

import pytest

import audit_log
import llm_client as llm
from privacy_protection import PrivacyProtectionError


@pytest.fixture(autouse=True)
def isolated_audit(tmp_path, monkeypatch):
    path = tmp_path / 'audit.jsonl'
    monkeypatch.setattr(audit_log, 'AUDIT_LOG_PATH', path)
    return path


def records(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def test_alert_audit_precedes_transport(monkeypatch, isolated_audit):
    def transport(request, timeout):
        event, = records(isolated_audit)
        assert event['outcome'] == 'success'
        assert event['workflow'] == 'standard_alert'
        assert event['entity_counts'] == {'EMAIL_ADDRESS': 1, 'SENSITIVE_FIELD': 1}
        assert event['redaction_count'] == 2
        assert event['actor_id'] == 'analyst-001'
        assert event['thread_id'] == 'thread-001'
        assert event['alert_id'] == 'SOC-001'
        assert b'analyst@example.com' not in request.data
        assert b'DEMO_KEY_1234' not in request.data
        return io.BytesIO(json.dumps({'done': True, 'done_reason': 'stop', 'response': json.dumps({'recommendation': 'source_event'})}).encode())
    monkeypatch.setattr(llm, 'urlopen', transport)
    with llm.privacy_audit_context(alert_id='SOC-001', thread_id='thread-001', actor_id='analyst-001'):
        llm.analyze_alert_with_ollama({'description': 'Contact analyst@example.com', 'api_key': 'DEMO_KEY_1234'})
    assert 'DEMO_KEY_1234' not in isolated_audit.read_text()
    assert 'analyst@example.com' not in isolated_audit.read_text()


def test_context_reset_and_zero_counts(monkeypatch, isolated_audit):
    monkeypatch.setattr(llm, 'urlopen', lambda *a, **k: io.BytesIO(json.dumps({'done': True, 'done_reason': 'stop', 'response': json.dumps({'recommendation': 'source_event'})}).encode()))
    with llm.privacy_audit_context(actor_id='analyst-001'):
        llm.analyze_alert_with_ollama({'description': 'Failed login'})
    llm.analyze_alert_with_ollama({'description': 'Failed login'})
    first, second = records(isolated_audit)
    assert first['actor_id'] == 'analyst-001'
    assert second['actor_id'] is None
    assert second['redaction_count'] == 0


def test_engine_failure_audited(monkeypatch, isolated_audit):
    def fail(text):
        raise PrivacyProtectionError('Local privacy protection failed')
    monkeypatch.setattr(llm, 'protect_text', fail)
    monkeypatch.setattr(llm, 'urlopen', lambda *a, **k: pytest.fail('Unexpected model request'))
    with pytest.raises(PrivacyProtectionError):
        llm.analyze_alert_with_ollama({'description': 'Synthetic alert'})
    event, = records(isolated_audit)
    assert event['outcome'] == 'failed'


def test_audit_failure_blocks_transport(monkeypatch):
    def fail(*args, **kwargs):
        raise OSError('Synthetic write failure')
    monkeypatch.setattr(audit_log, 'write_audit_event', fail)
    monkeypatch.setattr(llm, 'urlopen', lambda *a, **k: pytest.fail('Unexpected model request'))
    with pytest.raises(PrivacyProtectionError, match='Privacy audit unavailable'):
        llm.analyze_alert_with_ollama({'description': 'Synthetic alert'})


def test_structured_denial_audited(monkeypatch, isolated_audit):
    monkeypatch.setattr(llm, 'urlopen', lambda *a, **k: pytest.fail('Unexpected model request'))
    case = {'case_id': 'CASE-001', 'events': [{'event_id': 'EV-001', 'details': 'Contact analyst@example.com'}]}
    with pytest.raises(PrivacyProtectionError):
        llm.analyze_evidence_case_with_ollama(case)
    event, = records(isolated_audit)
    assert event['workflow'] == 'structured_evidence'
    assert event['outcome'] == 'denied'
    assert event['entity_counts'] == {'EMAIL_ADDRESS': 1}
    assert 'analyst@example.com' not in isolated_audit.read_text()


def test_copilot_counts(monkeypatch, isolated_audit):
    monkeypatch.setattr(llm, 'urlopen', lambda *a, **k: io.BytesIO(b'{"message":{"content":"Review"}}'))
    llm.answer_approved_report_with_ollama('Contact analyst@example.com', 'Contact +1 202-555-0147')
    event, = records(isolated_audit)
    assert event['workflow'] == 'soc_copilot'
    assert event['entity_counts'] == {'EMAIL_ADDRESS': 1, 'PHONE_NUMBER': 1}


def test_planner_counts(monkeypatch, isolated_audit):
    response = json.dumps({'message': {'content': json.dumps({'decision': 'authentication'})}}).encode()
    monkeypatch.setattr(llm, 'urlopen', lambda *a, **k: io.BytesIO(response))
    llm.plan_next_evidence_category_with_ollama({'description': 'Contact analyst@example.com'}, None, ['authentication'])
    event, = records(isolated_audit)
    assert event['workflow'] == 'agentic_planner'
    assert event['entity_counts'] == {'EMAIL_ADDRESS': 1}


def test_standalone_scope(monkeypatch, isolated_audit):
    with llm.privacy_audit_context(), llm.privacy_processing('standalone_baseline') as counts:
        case = llm.prepare_private_evidence_case({'case_id': 'CASE-001', 'events': [{'event_id': 'EV-001', 'details': 'Failed login'}], 'scenario': 'Contact analyst@example.com'}, counts)
    assert 'analyst@example.com' not in case['scenario']
    event, = records(isolated_audit)
    assert event['workflow'] == 'standalone_baseline'
    assert event['actor_id'] is None
    assert event['entity_counts'] == {'EMAIL_ADDRESS': 1}
