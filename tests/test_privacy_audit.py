"""Count-only privacy audit contract tests."""
import json
import pytest
import audit_log


@pytest.fixture
def audit_path(tmp_path, monkeypatch):
    path = tmp_path / 'audit.jsonl'
    monkeypatch.setattr(audit_log, 'AUDIT_LOG_PATH', path)
    return path


def metadata():
    return dict(workflow='agentic_planner', policy_version='soc-privacy-v1',
                redaction_count=2, entity_counts={'EMAIL_ADDRESS': 1, 'SENSITIVE_FIELD': 1})


def test_privacy_record(audit_path):
    event = audit_log.write_audit_event('privacy_protection_applied', 'success',
        alert_id='SOC-001', thread_id='test-thread', actor_id='analyst-001',
        privacy_metadata=metadata())
    assert json.loads(audit_path.read_text()) == event
    assert event['redaction_count'] == 2
    assert event['entity_counts'] == metadata()['entity_counts']
    assert set(event) == {'timestamp','event_type','outcome','alert_id','thread_id',
        'actor_id','tool_name','workflow','policy_version','redaction_count','entity_counts'}


@pytest.mark.parametrize('changes', [
    {'raw_prompt': 'DEMO_SECRET'}, {'workflow': 'DEMO_SECRET'},
    {'policy_version': 'DEMO_SECRET'}, {'redaction_count': True},
    {'redaction_count': 3}, {'entity_counts': {'DEMO_SECRET': 2}},
    {'entity_counts': {'EMAIL_ADDRESS': -1}},
    {'entity_counts': {'EMAIL_ADDRESS': True}},
])
def test_invalid_metadata_rejected(audit_path, changes):
    with pytest.raises(ValueError):
        audit_log.write_audit_event('privacy_protection_applied', 'success',
                                    privacy_metadata={**metadata(), **changes})
    assert not audit_path.exists()


def test_legacy_contract(audit_path):
    event = audit_log.write_audit_event('investigation_started', 'success')
    assert set(event) == {'timestamp','event_type','outcome','alert_id','thread_id','actor_id','tool_name'}
    with pytest.raises(ValueError):
        audit_log.write_audit_event('investigation_started', 'success', privacy_metadata=metadata())
    assert len(audit_path.read_text().splitlines()) == 1


@pytest.mark.parametrize("workflow,version,allowed", [
    ("alert_ingress", "soc-privacy-v2", True),
    ("soc_copilot", "soc-privacy-v2", True),
    ("alert_ingress", "soc-privacy-v1", False),
    ("agentic_planner", "soc-privacy-v2", False),
])
def test_ip_address_counts_only_in_strict_workflows(audit_path, workflow, version, allowed):
    fields = {"workflow": workflow, "policy_version": version, "redaction_count": 1, "entity_counts": {"IP_ADDRESS": 1}}
    if allowed:
        event = audit_log.write_audit_event("privacy_protection_applied", "success", privacy_metadata=fields)
        assert event["entity_counts"] == {"IP_ADDRESS": 1}
    else:
        with pytest.raises(ValueError):
            audit_log.write_audit_event("privacy_protection_applied", "success", privacy_metadata=fields)
        assert not audit_path.exists()


def test_invalid_identifier(audit_path):
    with pytest.raises(ValueError):
        audit_log.write_audit_event('privacy_protection_applied', 'success',
            actor_id='analyst@example.com', privacy_metadata=metadata())
    assert not audit_path.exists()


@pytest.mark.parametrize('outcome', ['denied', 'failed', 'success'])
def test_zero_counts(audit_path, outcome):
    event = audit_log.write_audit_event('privacy_protection_applied', outcome,
        privacy_metadata={**metadata(), 'redaction_count': 0, 'entity_counts': {}})
    assert event['redaction_count'] == 0
