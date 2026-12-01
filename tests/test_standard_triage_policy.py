import io
import json
from unittest.mock import patch

import pytest

from guardrails import check_standard_triage_mapping
from llm_client import analyze_alert_with_ollama
from soc_graph import guardrail_node


@pytest.mark.parametrize('analysis, blocked', [
    ('Reported failed logins.\nNo supported MITRE mapping', False),
    ('Reported CPU increase.\nNo supported MITRE mapping', False),
    ('Reported failures.\nT1110: Brute Force', True),
    ('Reported failures.\nt1110', True),
    ('Reported failures.\nT1110 is not supported', True),
    ('Reported failures.\nNo supported MITRE mapping\nT1110', True),
    ('Reported failures.\nT9999', True),
    ('No supported MITRE mapping', True),
    ('Reported failures.', True),
    ('Reported failures.\nNo supported MITRE mapping\nNo supported MITRE mapping', True),
])
def test_triage_abstention_boundary(analysis, blocked):
    checks = check_standard_triage_mapping(analysis)
    assert checks['blocked'] is blocked
    assert checks['requires_human_review'] is True
    state = guardrail_node({'ai_analysis': analysis})
    assert state['guardrail_blocked'] is blocked
    assert state['action_executed'] is False
    assert state['requires_human_review'] is True
    assert state['ai_analysis'] == (None if blocked else analysis)


def test_reviewed_id_is_reported_as_unsupported():
    checks = check_standard_triage_mapping('T1110: Brute Force')
    assert checks['unsupported_references'] == ['T1110']
    assert checks['blocked'] is True


def test_standard_request_requires_abstention():
    alert = {'alert_id': 'SOC-001', 'source': 'identity-sim',
             'severity': 'high', 'description': 'Reported failed logins.'}
    response = {'done': True, 'done_reason': 'stop',
                'response': json.dumps({'recommendation': 'authentication'})}
    with patch('llm_client.protect_text') as protect, \
         patch('llm_client.audit_log.write_audit_event'), \
         patch('llm_client.urlopen', return_value=io.BytesIO(
             json.dumps(response).encode())) as transport:
        from types import SimpleNamespace
        protect.side_effect = lambda text: SimpleNamespace(text=text, entity_counts={})
        report = analyze_alert_with_ollama(alert)
    payload = json.loads(transport.call_args.args[0].data)
    assert payload['format']['properties']['recommendation']['enum'] == ['authentication', 'source_event']
    assert 'No supported MITRE mapping' not in payload['prompt']
    assert 'Reported failed logins.' in payload['prompt']
    assert report.splitlines().count('No supported MITRE mapping') == 1
    assert 'AI-selected read-only recommendation:' in report
    assert guardrail_node({'ai_analysis': report})['guardrail_blocked'] is False


def test_invalid_model_output_quarantines_at_graph(monkeypatch):
    import soc_graph
    from standard_triage import StandardTriageError
    def fail(alert):
        raise StandardTriageError('Incomplete standard triage response')
    monkeypatch.setattr(soc_graph, 'analyze_alert_with_ollama', fail)
    result = soc_graph.investigation_node({'alert': {'alert_id': 'SOC-001'}})
    assert result['analysis_status'] == 'quarantined'
    assert result['ai_analysis'] is None
    assert result['action_executed'] is False
