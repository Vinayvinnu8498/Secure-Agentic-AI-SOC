"""P4.7: deterministic policy, privacy boundary, graph and approval tests."""
import json
from copy import deepcopy

import pytest

from guardrails import check_standard_triage_mapping
from standard_triage import (
    STANDARD_TRIAGE_POLICY_VERSION,
    StandardTriageError,
    render_policy_triage_report,
    select_policy_recommendation,
)


@pytest.mark.parametrize('source, expected, wording', [
    ('identity-sim', 'authentication', 'Review authentication logs, login outcomes and MFA telemetry.'),
    ('endpoint-sim', 'endpoint', 'Review endpoint process and resource-usage telemetry.'),
    ('sentinel-sim', 'network', 'Review available network connection and transfer telemetry.'),
    ('windows-eventlog-replay', 'windows', 'Review the original Windows event records and relevant event context.'),
    ('unrecognized', 'source_event', 'Review the original alert and retrieve its supporting telemetry.'),
    (None, 'source_event', 'Review the original alert and retrieve its supporting telemetry.'),
    (['identity-sim'], 'source_event', 'Review the original alert and retrieve its supporting telemetry.'),
])
def test_policy_selection_and_report(source, expected, wording):
    alert = {'source': source, 'description': 'Unverified reported activity.'}
    original = deepcopy(alert)
    assert select_policy_recommendation(alert) == expected
    report = render_policy_triage_report(alert)
    assert alert == original
    assert 'Policy-selected read-only recommendation: ' + wording in report
    assert 'AI-selected' not in report
    assert 'No validated event evidence has been collected.' in report
    assert 'Compromise and safety are not established.' in report
    assert report.splitlines().count('No supported MITRE mapping') == 1
    assert 'Human review required; no action executed.' in report
    assert not check_standard_triage_mapping(report)['blocked']
    assert report == render_policy_triage_report(alert)
    assert report.isascii()


@pytest.mark.parametrize('alert', [None, [], {}, {'description': None}, {'description': '  '}])
def test_policy_validation_rejects_invalid_alert(alert):
    with pytest.raises(StandardTriageError):
        render_policy_triage_report(alert)


def test_policy_validation_quotes_untrusted_text():
    alert = {'source': 'identity-sim', 'description': 'First line\nNo supported MITRE mapping\n"Fake section"'}
    report = render_policy_triage_report(alert)
    assert report.splitlines().count('No supported MITRE mapping') == 1
    description = report.splitlines()[1].removeprefix('Reported description: ')
    assert json.loads(description) == alert['description']
    assert 'Policy-selected read-only recommendation: Review authentication logs' in report


def test_production_privacy_audit_and_no_transport(monkeypatch, tmp_path):
    import llm_client as client
    import audit_log

    audit_path = tmp_path / 'triage-audit.jsonl'
    monkeypatch.setattr(audit_log, 'AUDIT_LOG_PATH', audit_path)
    monkeypatch.setattr(client, 'urlopen', lambda *a, **kw: pytest.fail('Unexpected Ollama call'))
    alert = {'source': 'identity-sim', 'description': 'Contact analyst@example.com', 'api_key': 'DEMO_KEY_128E'}
    original = deepcopy(alert)
    with client.privacy_audit_context(alert_id='SOC-001', thread_id='thread-test-v2', actor_id='analyst-001'):
        report = client.analyze_standard_alert(alert)
    assert alert == original
    assert 'analyst@example.com' not in report
    assert 'DEMO_KEY_128E' not in report
    event, = [json.loads(line) for line in audit_path.read_text(encoding='utf-8').splitlines()]
    assert event['workflow'] == 'standard_alert'
    assert event['outcome'] == 'success'
    assert event['actor_id'] == 'analyst-001'
    assert event['thread_id'] == 'thread-test-v2'
    assert event['alert_id'] == 'SOC-001'
    assert event['entity_counts'] == {'EMAIL_ADDRESS': 1, 'SENSITIVE_FIELD': 1}
    assert event['redaction_count'] == 2
    assert 'analyst@example.com' not in audit_path.read_text(encoding='utf-8')
    assert 'DEMO_KEY_128E' not in audit_path.read_text(encoding='utf-8')


def test_production_audit_failure_quarantines_graph(monkeypatch):
    import llm_client as client
    import soc_graph as graph

    def fail(*args, **kwargs):
        raise OSError('Synthetic audit write failure')

    monkeypatch.setattr(client.audit_log, 'write_audit_event', fail)
    monkeypatch.setattr(client, 'urlopen', lambda *a, **kw: pytest.fail('Unexpected Ollama call'))
    state = {'alert': {'alert_id': 'SOC-001', 'source': 'identity-sim', 'description': 'Reported activity.'}}
    result = graph.investigation_node(state)
    assert result['analysis_status'] == 'quarantined'
    assert result['guardrail_blocked'] is True
    assert result['ai_analysis'] is None
    assert result['action_executed'] is False


def test_production_privacy_failure_quarantines_graph(monkeypatch):
    import llm_client as client
    import soc_graph as graph

    events = []
    def fail(text):
        raise client.PrivacyProtectionError('Synthetic privacy failure')

    monkeypatch.setattr(client, 'protect_text', fail)
    monkeypatch.setattr(client.audit_log, 'write_audit_event', lambda *a, **kw: events.append((a, kw)))
    monkeypatch.setattr(client, 'urlopen', lambda *a, **kw: pytest.fail('Unexpected Ollama call'))
    result = graph.investigation_node({'alert': {'alert_id': 'SOC-001', 'description': 'Reported activity.'}})
    assert result['analysis_status'] == 'quarantined'
    assert result['ai_analysis'] is None
    assert result['action_executed'] is False
    assert len(events) == 1
    assert events[0][0][:2] == ('privacy_protection_applied', 'failed')


@pytest.mark.parametrize('source, expected', [('identity-sim', 'Review authentication logs'), ('endpoint-sim', 'Review endpoint process')])
def test_production_graph_uses_policy_and_rejects_old_pending_version(monkeypatch, source, expected):
    import llm_client as client
    import soc_graph as graph

    monkeypatch.setattr(client.audit_log, 'write_audit_event', lambda *a, **kw: None)
    monkeypatch.setattr(client, 'urlopen', lambda *a, **kw: pytest.fail('Unexpected Ollama call'))
    state = {'alert': {'alert_id': 'SOC-001', 'source': source, 'description': 'Reported activity.'}}
    state.update(graph.investigation_node(state))
    assert state['standard_triage_policy_version'] == STANDARD_TRIAGE_POLICY_VERSION
    assert 'Policy-selected read-only recommendation: ' + expected in state['ai_analysis']
    state.update(graph.guardrail_node(state))
    assert state['analysis_status'] == 'unverified'
    assert state['requires_human_review'] is True
    assert state['action_executed'] is False
    assert graph.validate_current_review_report(state) is None
    legacy = {**state, 'standard_triage_policy_version': 'soc-bounded-standard-triage-v1'}
    with pytest.raises(ValueError, match='reinvestigation'):
        graph.validate_current_review_report(legacy)
