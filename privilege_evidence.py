"""Bounded Entra directory role-membership evidence (not attack attribution)."""
import json
import re
from datetime import datetime
from correlation_identity import EntityType

ROLE_NAMESPACE = re.compile(r"ms\.entra_audit\.([0-9a-f]{32})")
SENTINEL_ROLE_NAMESPACE = re.compile(r"ms\.sentinel_audit\.([0-9a-f]{32})\.([0-9a-f]{32})")
ACCOUNT = re.compile(r"ENT1-account-[0-9a-f]{64}")
OPERATIONS = {"Add member to role": "add_member", "Remove member from role": "remove_member"}
RESULTS = frozenset({"success", "failure", "timeout", "unknown"})


def normalize_role_change(item, *, entity_reference):
    if not isinstance(item, dict) or item.get('category') != 'RoleManagement':
        raise ValueError('Unexpected role audit category')
    operation = item.get('activityDisplayName')
    if type(operation) is not str or operation not in OPERATIONS:
        raise ValueError('Unexpected role membership operation')
    result = item.get('result')
    result = result if type(result) is str and result in RESULTS else 'unknown'
    initiated = item.get('initiatedBy')
    if initiated is None:
        initiated = {}
    if not isinstance(initiated, dict):
        raise ValueError('Invalid audit initiator')
    user, app = initiated.get('user'), initiated.get('app')
    if any(value is not None and not isinstance(value, dict) for value in (user, app)):
        raise ValueError('Invalid audit initiator type')
    actor = entity_reference(EntityType.ACCOUNT, user.get('userPrincipalName')) if user is not None else None
    targets = item.get('targetResources')
    if targets is None:
        targets = []
    if not isinstance(targets, list) or len(targets) > 100:
        raise ValueError('Invalid role audit target inventory')
    references = set()
    for target in targets:
        if not isinstance(target, dict):
            raise ValueError('Invalid audit target')
        kind = target.get('type', target.get('Type'))
        if 'type' in target and 'Type' in target and target['type'] != target['Type']:
            raise ValueError('Conflicting audit target types')
        if kind != 'User':
            continue  # Never treat role, group, app or display name as a user.
        ref = entity_reference(EntityType.ACCOUNT, target.get('userPrincipalName'))
        if ref is not None:
            references.add(ref)
    details = {'operation': OPERATIONS[operation], 'result': result,
               'initiator_account_entity': actor, 'target_account_entities': sorted(references)}
    validate_role_change(details)
    return details


def validate_role_change(details):
    if type(details) is not dict or set(details) != {'operation', 'result', 'initiator_account_entity', 'target_account_entities'}:
        raise ValueError('Invalid role membership detail contract')
    if type(details['operation']) is not str or details['operation'] not in OPERATIONS.values():
        raise ValueError('Unsupported role operation')
    if type(details['result']) is not str or details['result'] not in RESULTS:
        raise ValueError('Unsupported role result')
    actor = details['initiator_account_entity']
    targets = details['target_account_entities']
    if actor is not None and (type(actor) is not str or not ACCOUNT.fullmatch(actor)):
        raise ValueError('Invalid initiating account reference')
    if (type(targets) is not list or len(targets) > 100
            or any(type(v) is not str or not ACCOUNT.fullmatch(v) for v in targets)
            or targets != sorted(set(targets))):
        raise ValueError('Invalid role target account references')
    return details


def parse_role_details(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('Duplicate role audit field')
            result[key] = value
        return result
    if type(raw) is not str or len(raw) > 20000:
        raise ValueError('Invalid role detail length')
    return validate_role_change(json.loads(raw, object_pairs_hook=unique))


def validate_role_record(record):
    provenance = record.provenance
    namespace = provenance.source_namespace
    if SENTINEL_ROLE_NAMESPACE.fullmatch(namespace):
        from sentinel_audit_evidence import SENTINEL_AUDIT_EVENT_REFERENCE

        valid_source = (
            record.source_system == 'Microsoft Sentinel'
            and provenance.adapter_id == 'microsoft.sentinel_role_changes.v1'
            and SENTINEL_AUDIT_EVENT_REFERENCE.fullmatch(record.source_event_id) is not None
        )
    else:
        valid_source = (
            record.source_system == 'Microsoft Entra ID'
            and provenance.adapter_id == 'microsoft.entra_role_changes.v1'
            and ROLE_NAMESPACE.fullmatch(namespace) is not None
        )
    if (record.event_type != 'directory_role_membership'
            or not valid_source or provenance.acquisition_kind != 'live_query' or record.mode != 'live'):
        raise ValueError('Invalid role evidence provenance')
    return parse_role_details(record.details)


def role_signal(details):
    validate_role_change(details)
    if details['result'] == 'success':
        return ('directory_role_add_reported' if details['operation'] == 'add_member'
                else 'directory_role_remove_reported')
    return ('directory_role_change_failed' if details['result'] == 'failure'
            else 'directory_role_change_unknown')


def role_associations(role_records, auth_findings, records):
    """Consume existing validated authentication findings without changing P5.4.

    The account must be explicitly listed as a target, not merely the actor.
    The successful addition must follow the sequence within 30 minutes.
    This is an association of reported observations, not proof of an attack,
    exact role entitlement, actor identity, authorization or causal linkage.
    """
    from investigation_correlation import SOURCE_NAMESPACE
    links = []
    for role in sorted(role_records, key=lambda r: (r.event_time, r.evidence_id)):
        details = validate_role_record(role)
        if details['operation'] != 'add_member' or details['result'] != 'success':
            continue
        namespace = role.provenance.source_namespace
        tenant = (ROLE_NAMESPACE.fullmatch(namespace) or SENTINEL_ROLE_NAMESPACE.fullmatch(namespace)).group(1)
        for finding in auth_findings:
            source = SOURCE_NAMESPACE.fullmatch(finding['source_namespace'])
            if source is None or tenant != (source.group(1) or source.group(2)):
                continue
            if finding['account_entity'] not in details['target_account_entities']:
                continue
            elapsed = (role.event_time - datetime.fromisoformat(finding['successful_signin_at'])).total_seconds()
            if not 0 < elapsed <= 1800:
                continue
            ids = list(finding['supporting_evidence_ids']) + [role.evidence_id]
            if any(eid not in records for eid in ids):
                raise ValueError('Unknown role association evidence')
            links.append({'relationship': 'authentication_sequence_and_listed_role_target',
                          'account_entity': finding['account_entity'],
                          'authentication_source': finding['source_namespace'],
                          'role_evidence_id': role.evidence_id, 'evidence_ids': ids,
                          'elapsed_seconds': elapsed,
                          'relationship_basis': ['same_tenant', 'explicit_listed_target_account', 'bounded_activity_time', 'reported_successful_addition'],
                          'causation_established': False, 'compromise_established': False,
                          'unauthorized_privilege_change_established': False,
                          'requires_human_review': True})
    return links
