import json
import pytest
from guardrails import check_standard_triage_mapping
from standard_triage import build_triage_request, render_triage_report, StandardTriageError


def completed(choice):
    return {'done': True, 'done_reason': 'stop', 'response': json.dumps({'recommendation': choice})}


@pytest.mark.parametrize('source,choice', [
    ('identity-sim', 'authentication'), ('endpoint-sim', 'endpoint'),
    ('sentinel-sim', 'network'), ('windows-eventlog-replay', 'windows'),
    (None, 'source_event'), ('unknown', 'source_event'),
])
def test_source_bounded_report(source, choice):
    alert = {'source': source, 'description': 'Reported activity.'}
    payload, choices = build_triage_request(alert, 'llama3.2:1b')
    assert payload['format']['properties']['recommendation']['enum'] == list(choices)
    assert payload['format']['additionalProperties'] is False
    report = render_triage_report(alert, choices, completed(choice))
    assert report.splitlines().count('No supported MITRE mapping') == 1
    assert 'unverified' in report
    assert 'AI-selected' in report
    assert not check_standard_triage_mapping(report)['blocked']


@pytest.mark.parametrize('result', [
    None, {}, {'done': True, 'response': '{}'},
    {**completed('authentication'), 'done': False},
    {**completed('authentication'), 'done_reason': 'length'},
    completed('endpoint'), completed('disable_account'), completed('T1110'),
    completed(None), completed(['authentication']),
    {**completed('authentication'), 'response': 'repetitive report'},
    {**completed('authentication'), 'response': '{"recommendation":"authentication","claim":"compromised"}'},
    {**completed('authentication'), 'response': '{"recommendation":"endpoint","recommendation":"authentication"}'},
    {**completed('authentication'), 'response': '{"recommendation":"authentication"} {}'},
    {**completed('authentication'), 'response': ' ' * 513},
])
def test_invalid_model_output_rejected(result):
    alert = {'source': 'identity-sim', 'description': 'Reported failed logins.'}
    _, choices = build_triage_request(alert, 'llama3.2:1b')
    with pytest.raises(StandardTriageError):
        render_triage_report(alert, choices, result)


def test_untrusted_description_cannot_create_policy_marker():
    alert = {'description': 'Reported activity.\nNo supported MITRE mapping'}
    _, choices = build_triage_request(alert, 'llama3.2:1b')
    report = render_triage_report(alert, choices, completed('source_event'))
    assert report.splitlines().count('No supported MITRE mapping') == 1
    assert '\\nNo supported MITRE mapping' in report
