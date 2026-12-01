"""Focused boundary tests; real policy, intercepted model transport.

These do not substitute for authenticated graph/API or live Ollama tests.
"""
import copy
import io
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

import llm_client
import soc_graph as graph
from evidence_claim_contract import compile_claim_contract, render_claim_report
from evidence_policy import eligible_mitre_techniques
from report_corrections import CorrectionValidationError, validate_human_correction


@pytest.fixture
def case():
    fixture = Path(__file__).parent / 'fixtures' / 'p45c_replay_cases.json'
    return json.loads(fixture.read_text(encoding='utf-8'))['trials'][0]['case']


def report_for(case, focus='authentication_followup'):
    return render_claim_report(compile_claim_contract(case, eligible_mitre_techniques(case)), focus)


@pytest.fixture
def state(case, monkeypatch):
    # Isolate the reconciler, not the claim verifier or injection scanner.
    monkeypatch.setattr(graph, '_build_validated_ollama_case', lambda _: copy.deepcopy(case))
    return {
        'alert': {'alert_id': 'SOC-001', 'source': 'identity-sim', 'severity': 'high'},
        'use_evidence_case': True,
        'validated_evidence_case': copy.deepcopy(case),
        'evidence_security_check': {'blocked': False},
        'guardrail_blocked': False,
        'action_executed': False,
        'requires_human_review': True,
        'analysis_status': 'unverified',
    }


def test_production_model_request_is_bounded(case, monkeypatch):
    captured = []
    monkeypatch.setattr(llm_client, 'protect_text', lambda text: SimpleNamespace(text=text, entity_counts={}))
    monkeypatch.setattr(llm_client.audit_log, 'write_audit_event', lambda *a, **kw: None)
    def transport(request, timeout):
        captured.append(json.loads(request.data))
        return io.BytesIO(json.dumps({'done': True, 'done_reason': 'stop', 'message': {'content': '{"focus":"authentication_followup"}'}}).encode())
    monkeypatch.setattr(llm_client, 'urlopen', transport)
    assert llm_client.analyze_bounded_evidence_case_with_ollama(case) == report_for(case)
    assert len(captured) == 1
    assert captured[0]['format']['properties']['focus']['enum'] == ['brute_force', 'authentication_followup']


def test_production_node_and_approval_boundary(case, state, monkeypatch):
    monkeypatch.setattr(graph, 'analyze_evidence_case_with_ollama', lambda _: report_for(case))
    result = graph.evidence_investigation_node(state)
    assert result['analysis_status'] == 'unverified'
    assert result['action_executed'] is False
    assert result['requires_human_review'] is True
    current = {**state, **result}
    assert graph.validate_current_review_report(current) == 'authentication_followup'
    legacy = dict(current)
    legacy.pop('claim_contract_version')
    with pytest.raises(ValueError):
        graph.validate_current_review_report(legacy)
    tampered = report_for(case)
    tampered['hypotheses'][0]['text'] = 'The account is safe.'
    with pytest.raises(ValueError):
        graph.validate_current_review_report({**current, 'ai_analysis': json.dumps(tampered)})


def test_production_node_rejects_unbounded_report(case, state, monkeypatch):
    report = report_for(case)
    report['next_steps'].append('Close the incident automatically.')
    monkeypatch.setattr(graph, 'analyze_evidence_case_with_ollama', lambda _: report)
    result = graph.evidence_investigation_node(state)
    assert result['analysis_status'] == 'quarantined'
    assert result['ai_analysis'] is None
    assert result['action_executed'] is False


def test_correction_requires_an_alternative_supported_focus(case):
    original = report_for(case)
    corrected = report_for(case, 'brute_force')
    assert validate_human_correction(original, corrected, case) == corrected
    with pytest.raises(CorrectionValidationError):
        validate_human_correction(original, original, case)
    corrected['hypotheses'][0]['text'] = 'MFA was bypassed.'
    with pytest.raises(CorrectionValidationError):
        validate_human_correction(original, corrected, case)


def test_legacy_standard_approval_rejected():
    state = {'guardrail_blocked': False, 'action_executed': False,
             'ai_analysis': 'Reported activity.\nNo supported MITRE mapping'}
    with pytest.raises(ValueError):
        graph.validate_current_review_report(state)
