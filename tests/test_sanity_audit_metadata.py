import json
import pytest
import audit_log

@pytest.mark.parametrize('field,value', [
    ('alert_id', 'synthetic@example.invalid'),
    ('thread_id', 'Bearer synthetic-secret'),
    ('actor_id', 'synthetic@example.invalid'),
    ('tool_name', 'synthetic_unregistered_secret'),
    ('alert_id', 'x' * 129),
])
def test_untrusted_nonprivacy_metadata_not_written(tmp_path, monkeypatch, field, value):
    path = tmp_path / 'audit.jsonl'
    monkeypatch.setattr(audit_log, 'AUDIT_LOG_PATH', path)
    event = audit_log.write_audit_event('tool_access_denied', 'denied', **{field: value})
    assert event[field] == ('[invalid_tool_name]' if field == 'tool_name' else None)
    raw = path.read_text(encoding='utf-8')
    assert value not in raw
    assert json.loads(raw) == event

def test_valid_metadata_preserved(tmp_path, monkeypatch):
    monkeypatch.setattr(audit_log, 'AUDIT_LOG_PATH', tmp_path / 'audit.jsonl')
    event = audit_log.write_audit_event('tool_access_allowed', 'success',
        alert_id='SOC-001', thread_id='thread-001', actor_id='analyst-001', tool_name='lookup_simulated_alert')
    assert (event['alert_id'], event['thread_id'], event['actor_id'], event['tool_name']) == (
        'SOC-001', 'thread-001', 'analyst-001', 'lookup_simulated_alert')
