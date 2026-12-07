"""Versioned, deterministic claim inventory for admitted adaptive evidence.

No free-form provider text or model text becomes a report statement. A digest
binds the report to the snapshot; it is not a signature or storage attestation.
"""
import hashlib
import json
from collections import defaultdict
from datetime import datetime, timezone

from adaptive_investigation import InvestigationPlan, InvestigationProgress, StopReason, OBJECTIVE_CAPABILITIES
from investigation_evaluation import RetrievalObservation, assess_objectives
from investigation_signals import extract_security_signals, parse_details, classify_signin
from correlation_review import build_correlation_review
from investigation_correlation import SOURCE_NAMESPACE, DEFENDER_NAMESPACE
from microsoft_entities import validate_entity_details
from safe_evidence import QualifiedEvidenceBatch

from email_evidence import EMAIL_NAMESPACE, validate_email_record
from file_evidence import FILE_NAMESPACE, validate_file_record
from network_evidence import NETWORK_NAMESPACE, validate_network_record
from process_evidence import PROCESS_NAMESPACE, validate_process_record
from privilege_evidence import ROLE_NAMESPACE, SENTINEL_ROLE_NAMESPACE, validate_role_record, role_associations

VERSION = '1.1'
FOCUS_POLICY_VERSION = '1.0'
SOURCE_CONTRACTS = {
    'defender_network_events': ('Microsoft Defender XDR', 'endpoint_network_connection', 'network_activity'),
    'defender_file_events': ('Microsoft Defender XDR', 'endpoint_file_activity', 'file_activity'),
    'defender_process_events': ('Microsoft Defender XDR', 'endpoint_process_creation', 'endpoint_processes'),
    'defender_email_events': ('Microsoft Defender XDR', 'email_processing', 'email_activity'),
    'entra_signins': ('Microsoft Entra ID', 'identity_signin', 'identity_signins'),
    'sentinel_signins': ('Microsoft Sentinel', 'identity_signin', 'identity_signins'),
    'defender_alerts': ('Microsoft Defender XDR', 'security_alert', 'endpoint_alerts'),
    'entra_role_changes': ('Microsoft Entra ID', 'directory_role_membership', 'privilege_activity'),
    'sentinel_role_changes': ('Microsoft Sentinel', 'directory_role_membership', 'privilege_activity'),
}
FOCUSES = {
    'review_coverage': 'Collect or review missing authorized telemetry before strengthening the assessment.',
    'review_authentication': 'Review authentication failure reasons, MFA outcome and verified account ownership.',
    'review_alert_association': 'Review the associated alert and obtain verified endpoint activity and device/account linkage.',
    'review_provider_alert': 'Review the provider alert and obtain its underlying activity evidence.',
    'review_network_activity': 'Review the reported connections, remote endpoint, access authorization and any independent evidence of data transfer.',
    'review_file_activity': 'Review the reported file operations and obtain authorized evidence of file contents, access authorization, and any transfer or destination.',
    'review_process_activity': 'Review the reported process creation and obtain authorized evidence about the image, its execution context and effects.',
    'review_email_activity': 'Verify the provider verdict, reported delivery and recipient identity, then review any user interaction and later authentication in authorized records.',
    'review_role_activity': 'Verify the reported role membership operation, affected principal, role scope, approval and business justification using authorized records.',
    'reconcile_observations': 'Reconcile possible mirrored or conflicting provider observations before relying on event equivalence.',
}


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=True,
        separators=(',', ':'), allow_nan=False).encode('ascii')).hexdigest()


def utc(value):
    return value.astimezone(timezone.utc).isoformat()


def _public_activity_details(details):
    return {key: value for key, value in details.items() if key != 'process_instance_entity'}


def compile_adaptive_contract(state, *, investigation_id):
    # The caller runs existing checkpoint validation first. Do not call the
    # report-aware validator here: it independently invokes this compiler.
    if state.get('investigation_id') != investigation_id:
        raise PermissionError('Report case mismatch')
    if state.get('stop_reason') is None or any(state.get(k) is not None for k in
            ('selected_decision', 'selected_binding', 'selected_decision_trace')):
        raise ValueError('Report requires terminated collection')
    stop = StopReason(state['stop_reason']).value
    if any(state.get(k) is not v for k, v in (
            ('action_executed', False), ('conclusion_established', False),
            ('requires_human_review', True))):
        raise PermissionError('Invalid investigation safety flags')
    plan = InvestigationPlan.model_validate(state['plan'])
    progress = InvestigationProgress.model_validate(state['progress'])
    observations = tuple(RetrievalObservation.model_validate(x) for x in state['observations'])
    batches = tuple(QualifiedEvidenceBatch.model_validate(x) for x in state['qualified_evidence_batches'])
    records = {}
    tenants = set()
    native_process_evidence = False
    scope = state.get('execution_scope')
    if scope is not None:
        if set(scope) != {'owner_id', 'start', 'end'} or not scope['owner_id']:
            raise ValueError('Invalid report execution scope')
        start, end = (datetime.fromisoformat(scope[k]) for k in ('start', 'end'))
        if start.utcoffset() is None or end.utcoffset() is None or not start < end:
            raise ValueError('Invalid report window')
    for batch in batches:
        if batch.case_id != investigation_id or batch.mode != 'live':
            raise ValueError('Invalid adaptive evidence scope')
        for r in batch.records:
            namespace = r.provenance.source_namespace
            match = SOURCE_NAMESPACE.fullmatch(namespace)
            defender = DEFENDER_NAMESPACE.fullmatch(namespace)
            role = ROLE_NAMESPACE.fullmatch(namespace)
            sentinel_role = SENTINEL_ROLE_NAMESPACE.fullmatch(namespace)
            email = EMAIL_NAMESPACE.fullmatch(namespace)
            process = PROCESS_NAMESPACE.fullmatch(namespace)
            file_source = FILE_NAMESPACE.fullmatch(namespace)
            network_source = NETWORK_NAMESPACE.fullmatch(namespace)
            if match:
                tenant = match.group(1) or match.group(2)
                operation = 'entra_signins' if match.group(1) else 'sentinel_signins'
            elif defender:
                tenant, operation = defender.group(1), 'defender_alerts'
            elif role or sentinel_role:
                tenant = (role or sentinel_role).group(1)
                operation = 'entra_role_changes' if role else 'sentinel_role_changes'
                validate_role_record(r)
            elif email:
                tenant, operation = email.group(1), 'defender_email_events'
                validate_email_record(r)
            elif process:
                tenant, operation = process.group(1), 'defender_process_events'
                validate_process_record(r)
            elif file_source:
                tenant, operation = file_source.group(1), 'defender_file_events'
                validate_file_record(r)
            elif network_source:
                tenant, operation = network_source.group(1), 'defender_network_events'
                validate_network_record(r)
            else:
                raise ValueError('Unsupported adaptive report source')
            source, event_type, capability = SOURCE_CONTRACTS[operation]
            native_adapter = (operation in {'defender_process_events', 'defender_network_events'}
                              and r.provenance.adapter_id == 'microsoft.' + operation + '.v2')
            if (r.evidence_id in records or r.source_system != source or r.event_type != event_type
                    or (r.provenance.adapter_id != 'microsoft.' + operation + '.v1' and not native_adapter)
                    or r.provenance.acquisition_kind != 'live_query' or r.mode != 'live'
                    or (scope is not None and not start <= r.event_time < end)):
                raise ValueError('Invalid report evidence provenance')
            if native_adapter:
                native_process_evidence = True
                validate_entity_details(r.details, operation, native_process_links=True)
            else:
                validate_entity_details(r.details, operation)
            tenants.add(tenant)
            records[r.evidence_id] = (r, capability, operation)
    if len(tenants) > 1 or len(records) != progress.record_count:
        raise ValueError('Report evidence scope or count mismatch')
    seen = set()
    coverage = []
    decisions = state['decisions']
    if (len(decisions) != progress.retrieval_count or len(observations) > len(decisions)
            or len(decisions) - len(observations) > (1 if stop == 'policy_rejected' else 0)):
        raise ValueError('Report retrieval history mismatch')
    if {d['capability'] for d in decisions} != {x.value for x in progress.attempted_capabilities}:
        raise ValueError('Report attempted capability mismatch')
    for item, decision in zip(observations, decisions):
        if (decision.get('objective') != item.objective.value or decision.get('capability') != item.capability.value
                or item.capability not in OBJECTIVE_CAPABILITIES[item.objective]
                or decision.get('operation') not in SOURCE_CONTRACTS
                or SOURCE_CONTRACTS[decision['operation']][2] != item.capability.value):
            raise ValueError('Report retrieval decision mismatch')
        ids = item.evidence_ids
        if (item.capability not in plan.authorized_capabilities or item.objective not in plan.objectives
                or len(ids) != item.record_count or len(set(ids)) != len(ids)
                or seen.intersection(ids) or any(i not in records or records[i][1] != item.capability.value
                    or records[i][2] != decision['operation'] for i in ids)):
            raise ValueError('Report retrieval coverage mismatch')
        outcome = item.outcome.value
        if (outcome == 'observed' and (not ids or item.truncated)
                or outcome in ('empty', 'unavailable') and (ids or item.truncated)
                or outcome == 'partial' and not item.truncated):
            raise ValueError('Report retrieval outcome mismatch')
        seen.update(ids)
        coverage.append(item.model_dump(mode='json'))
    if seen != set(records):
        raise ValueError('Report citation coverage mismatch')
    review = build_correlation_review(batches, investigation_id=investigation_id)
    correlation = review['correlation']
    if 'correlation' in state and state['correlation'] != correlation:
        raise ValueError('Report correlation mismatch')
    signals = defaultdict(list)
    for signal in extract_security_signals(batches, investigation_id=investigation_id):
        signals[signal.evidence_id].append(signal.signal.value)
    role_records = [r for r, capability, _ in records.values() if capability == 'privilege_activity']
    privilege_scope = 'privilege_activity' in {x.value for x in plan.authorized_capabilities}
    email_records = [r for r, capability, _ in records.values() if capability == 'email_activity']
    email_scope = 'email_activity' in {x.value for x in plan.authorized_capabilities}
    process_records = [r for r, capability, _ in records.values() if capability == 'endpoint_processes']
    process_scope = 'endpoint_processes' in {x.value for x in plan.authorized_capabilities}
    file_records = [r for r, capability, _ in records.values() if capability == 'file_activity']
    file_scope = 'file_activity' in {x.value for x in plan.authorized_capabilities}
    network_records = [r for r, capability, _ in records.values() if capability == 'network_activity']
    network_scope = 'network_activity' in {x.value for x in plan.authorized_capabilities}
    version = '1.2' if privilege_scope else VERSION
    if email_scope:
        version = '1.3'
    if process_scope:
        version = '1.4'
    if file_scope:
        version = '1.5'
    if network_scope:
        version = '1.6'
    reasoning_policy = state.get('reasoning_policy')
    selective_review = reasoning_policy in {'selective', 'evidence_guided', 'verification_driven'}
    if selective_review:
        version += '-' + reasoning_policy
    temporal_version = state.get('temporal_policy_version')
    if reasoning_policy in ('evidence_guided', 'verification_driven') and temporal_version:
        version += '-temporal-' + temporal_version
    if reasoning_policy == 'verification_driven':
        version += '-verification-1.0'
    if native_process_evidence:
        version += '-native-process-1.0'
    time_semantics = {
        'endpoint_alerts': 'alert_creation',
        'privilege_activity': 'directory_audit_activity',
        'email_activity': 'email_processing_event',
        'endpoint_processes': 'process_creation_event',
        'file_activity': 'file_system_event',
        'network_activity': 'network_connection_event',
        'identity_signins': 'sign_in_event',
    }
    facts = []
    for eid, (r, capability, operation) in sorted(records.items()):
        facts.append({'evidence_id': eid, 'source_system': r.source_system,
            'source_namespace': r.provenance.source_namespace, 'event_type': r.event_type,
            'recorded_time': utc(r.event_time),
            'time_semantics': time_semantics[capability],
            'observations': sorted(signals[eid])})
    auth = correlation['authentication']['findings']
    related = correlation['cross_source_relationships']
    # Report each source finding independently. A possible mirror is never a
    # proven duplicate or another independent incident.
    hypotheses = []
    counterevidence = []
    conflicts = []
    for i, finding in enumerate(auth):
        ids = list(finding['supporting_evidence_ids'])
        hypotheses.append({'id': f'auth-{i}', 'kind': 'possible_password_guessing',
            'supporting_evidence_ids': ids, 'contradicting_evidence_ids': [],
            'alternative_explanations': ['legitimate_authentication_retries'],
            'missing_evidence': ['failure_cause', 'mfa_outcome', 'verified_account_owner'],
            'assessment': 'plausible_not_established'})
        account = finding['account_entity']
        for eid, (r, capability, _) in sorted(records.items()):
            if capability != 'endpoint_alerts':
                continue
            details = parse_details(r.details)
            entities = {e['entity_id'] for e in details['entities'] if e['entity_type'] == 'account_entity'}
            # Only contradict the specific *listed account match* proposition,
            # not account compromise or the possibility of other involvement.
            if entities and account not in entities:
                counterevidence.append({'proposition': 'alert_lists_authentication_account',
                    'authentication_finding_index': i, 'alert_evidence_id': eid,
                    'evidence_ids': ids + [eid], 'interpretation': 'listed_accounts_do_not_match'})
    for i, relationship in enumerate(related):
        hypotheses.append({'id': f'related-{i}', 'kind': 'possible_account_security_incident',
            'supporting_evidence_ids': relationship['authentication_evidence_ids'] + [relationship['alert_evidence_id']],
            'contradicting_evidence_ids': [],
            'alternative_explanations': ['unrelated_alert_activity_despite_shared_account'],
            'missing_evidence': ['verified_endpoint_activity', 'causal_link', 'verified_account_owner'],
            'assessment': 'plausible_not_established'})
    role_links = role_associations(role_records, auth, records)
    for i, link in enumerate(role_links):
        hypotheses.append({'id': f'role-{i}', 'kind': 'possible_account_role_change_association',
            'supporting_evidence_ids': link['evidence_ids'], 'contradicting_evidence_ids': [],
            'alternative_explanations': ['authorized_administrative_change', 'independent_activity_for_same_account'],
            'missing_evidence': ['role_scope', 'change_authorization', 'causal_link', 'verified_actor_identity'],
            'assessment': 'plausible_not_established'})
    email_links = correlation.get('email_authentication_relationships', [])
    for i, link in enumerate(email_links):
        hypotheses.append({'id': f'email-{i}', 'kind': 'possible_email_authentication_association',
            'supporting_evidence_ids': [link['email_evidence_id']] + link['authentication_evidence_ids'],
            'contradicting_evidence_ids': [],
            'alternative_explanations': ['independent_activity_for_matching_address'],
            'missing_evidence': ['verified_recipient_identity', 'user_interaction', 'causal_link'],
            'assessment': 'plausible_not_established'})
    # Opposing reported outcomes for matching entity/time/IP remain distinct
    # observations, NOT proof that the providers disagree about the same event.
    index = defaultdict(list)
    for eid, (r, capability, _) in records.items():
        if capability != 'identity_signins':
            continue
        details = parse_details(r.details)
        account, ip = details.get('account_entity'), details.get('ip_entity')
        outcome = classify_signin(r, details).value
        if account and ip and outcome in ('successful_signin', 'failed_signin'):
            index[(account, ip, utc(r.event_time))].append((eid, r.provenance.source_namespace, outcome))
    for entries in index.values():
        if len({x[2] for x in entries}) > 1:
            conflicts.append({'evidence_ids': sorted(x[0] for x in entries),
                'interpretation': 'opposing_reported_outcomes_same_entity_time',
                'event_equivalence_established': False})
    conflicts.sort(key=lambda x: x['evidence_ids'])
    for hypothesis in hypotheses:
        related_conflicts = [c for c in conflicts if set(c['evidence_ids']) & set(hypothesis['supporting_evidence_ids'])]
        hypothesis['potential_counterevidence_ids'] = sorted({eid for c in related_conflicts for eid in c['evidence_ids']} - set(hypothesis['supporting_evidence_ids']))
        if related_conflicts:
            hypothesis['assessment'] = 'inconclusive_possible_conflict'
            hypothesis['missing_evidence'].append('event_equivalence_and_outcome_verification')
    has_alert = any(v[1] == 'endpoint_alerts' for v in records.values())
    has_high_alert = any('high_severity_alert' in f['observations'] for f in facts)
    if conflicts:
        assessment, preferred = 'inconclusive', 'reconcile_observations'
    elif role_links:
        assessment, preferred = 'possible_security_incident', 'review_role_activity'
    elif related:
        assessment, preferred = 'possible_security_incident', 'review_alert_association'
    elif email_links:
        assessment, preferred = 'possible_security_incident', 'review_email_activity'
    elif auth:
        assessment, preferred = 'suspicious_activity_observed', 'review_authentication'
    elif has_high_alert:
        assessment, preferred = 'suspicious_activity_observed', 'review_provider_alert'
    elif has_alert:
        assessment, preferred = 'inconclusive', 'review_provider_alert'
    elif email_records:
        assessment, preferred = 'suspicious_activity_observed', 'review_email_activity'
    elif role_records:
        assessment, preferred = 'inconclusive', 'review_role_activity'
    elif file_records:
        assessment, preferred = 'inconclusive', 'review_file_activity'
    elif process_records:
        assessment, preferred = 'inconclusive', 'review_process_activity'
    elif network_records:
        assessment, preferred = 'inconclusive', 'review_network_activity'
    else:
        assessment, preferred = 'insufficient_evidence', 'review_coverage'
    eligible = {'review_coverage', preferred}
    if network_records:
        eligible.add('review_network_activity')
    if file_records:
        eligible.add('review_file_activity')
    if process_records:
        eligible.add('review_process_activity')
    if email_records:
        eligible.add('review_email_activity')
    if role_records:
        eligible.add('review_role_activity')
    if auth:
        eligible.add('review_authentication')
    if has_alert:
        eligible.add('review_provider_alert')
    if related:
        eligible.add('review_alert_association')
    gaps = ['compromise_not_established', 'causation_not_established',
            'native_cross_provider_event_equivalence_not_established']
    if not process_records:
        gaps.append('endpoint_execution_not_established')
    if process_scope:
        gaps.extend(['malicious_execution_not_established', 'process_effects_not_established'])
    if any(v[1] == 'identity_signins' for v in records.values()):
        gaps.extend(['mfa_outcome_not_established', 'authentication_actor_not_established'])
    if privilege_scope:
        gaps.extend(['role_scope_not_established', 'role_change_authorization_not_established',
                     'effective_privileges_not_established'])
    if email_scope:
        gaps.extend(['recipient_identity_not_verified', 'user_interaction_not_established',
                     'post_delivery_disposition_not_established'])
    if file_scope:
        gaps.extend(['file_contents_not_established', 'unauthorized_access_not_established',
                     'transfer_destination_not_established', 'data_exfiltration_not_established'])
    if network_scope:
        gaps.extend(['lateral_movement_not_established', 'remote_session_not_established',
                     'transferred_content_not_established'])
        if not file_scope:
            gaps.append('data_exfiltration_not_established')
    objective_coverage = [x.model_dump(mode='json') for x in assess_objectives(plan, observations)]
    # Canonicalize unordered policy collections to make digests stable across
    # Python processes (frozenset serialization order can otherwise change).
    plan_data = plan.model_dump(mode='json')
    plan_data['authorized_capabilities'] = sorted(plan_data['authorized_capabilities'])
    progress_data = progress.model_dump(mode='json')
    progress_data['attempted_capabilities'] = sorted(progress_data['attempted_capabilities'])
    binding = {'investigation_id': investigation_id, 'execution_scope': scope,
        'incident_family': state['incident_family'], 'plan': plan_data, 'progress': progress_data,
        'decisions': state['decisions'], 'observations': coverage, 'stop_reason': stop,
        'records': [records[eid][0].model_dump(mode='json') for eid in sorted(records)],
        'correlation': correlation, 'mirror_reconciliation': review['mirror_reconciliation'], 'policy_version': version}
    report = {'report_version': version, 'claim_policy_version': version,
        'investigation_id': investigation_id, 'evidence_digest': digest(binding),
        'assessment': assessment, 'observed_facts': facts,
        'correlation': correlation, 'mirror_reconciliation': review['mirror_reconciliation'],
        'hypotheses': hypotheses, 'contradicting_evidence': counterevidence,
        'unresolved_conflicts': conflicts, 'missing_evidence': sorted(gaps),
        'retrieval_coverage': coverage, 'objective_coverage': objective_coverage,
        'stop_reason': stop, 'evidence_record_count': len(records),
        'mitre_candidates': [{'technique_id': 'T1110', 'status': 'candidate_not_confirmed',
             'evidence_ids': list(f['supporting_evidence_ids'])} for f in auth],
        'causation_established': False, 'compromise_established': False,
        'action_executed': False, 'requires_human_review': True}
    model_input = {'assessment': assessment, 'authentication_sequence_present': bool(auth),
        'related_alert_present': bool(related), 'provider_alert_present': has_alert,
        'high_severity_alert_present': has_high_alert, 'conflicting_observations_present': bool(conflicts),
        'evidence_record_count': len(records), 'retrieval_outcomes': [x.outcome.value for x in observations],
        'options': sorted(eligible)}
    if privilege_scope:
        # Keep legacy reports and model input byte-compatible. Report v1.2
        # adds only controlled role observations and provisional relationships.
        report['role_activity'] = [dict(evidence_id=r.evidence_id, **parse_details(r.details))
                                   for r in sorted(role_records, key=lambda r: r.evidence_id)]
        report['role_associations'] = role_links
        model_input['role_activity_present'] = bool(role_records)
        model_input['role_association_present'] = bool(role_links)
    if email_scope:
        report['email_activity'] = [
            dict(evidence_id=r.evidence_id, provider_verdict='phishing', **validate_email_record(r))
            for r in sorted(email_records, key=lambda r: r.evidence_id)
        ]
        model_input['email_activity_present'] = bool(email_records)
        model_input['email_association_present'] = bool(email_links)
    if process_scope:
        report['process_activity'] = [
            dict(evidence_id=r.evidence_id, observation='provider_reported_process_creation',
                 **_public_activity_details(validate_process_record(r)))
            for r in sorted(process_records, key=lambda r: r.evidence_id)
        ]
        report['process_creation_observed'] = bool(process_records)
        report['malicious_execution_established'] = False
        model_input['process_activity_present'] = bool(process_records)
    if file_scope:
        report['file_activity'] = [
            dict(evidence_id=r.evidence_id, **validate_file_record(r))
            for r in sorted(file_records, key=lambda r: (r.event_time, r.evidence_id))
        ]
        report['data_exposure_established'] = False
        report['data_exfiltration_established'] = False
        model_input['file_activity_present'] = bool(file_records)
    if network_scope:
        report['network_activity'] = [
            dict(evidence_id=r.evidence_id, **_public_activity_details(validate_network_record(r)))
            for r in sorted(network_records, key=lambda r: (r.event_time, r.evidence_id))
        ]
        report['lateral_movement_established'] = False
        report['data_exfiltration_established'] = False
        model_input['network_activity_present'] = bool(network_records)
    if selective_review:
        from investigation_hypothesis_review import build_hypothesis_review

        report['hypothesis_review'] = build_hypothesis_review(report, records)
    if reasoning_policy in ('evidence_guided', 'verification_driven'):
        from investigation_reasoning_evidence import reasoning_history
        from investigation_temporal_evidence import temporal_review

        history = reasoning_history(state, investigation_id=investigation_id)
        report['reasoning_timeline'] = history
        report['reasoning_reviews'] = history[-1]['reviews'] if history else []
        report['temporal_review'] = temporal_review(
            (record for record, _, _ in records.values()), investigation_id=investigation_id,
            incomplete=(stop == 'policy_rejected' or any(item.truncated or item.outcome.value == 'unavailable'
                                                        for item in observations)),
            version=temporal_version or '1.0',
        )
    if reasoning_policy == 'verification_driven':
        from investigation_discrimination import verification_report

        report['verification_investigation'] = verification_report(state, investigation_id=investigation_id)
    return report, model_input, preferred


def render_adaptive_report(contract, focus, outcome, *, model_proposed_focus=None):
    """Policy decides the first step; model advice is independently bounded.

    Current evidence rules always have one preferred focus. An eligible model
    proposal cannot overrule it. The report records agreement/disagreement,
    not a claim of independent model accuracy or authenticated model provenance.
    """
    report, model_input, preferred = contract
    outcomes = ('model_agreed', 'model_overridden', 'deterministic_only', 'model_unavailable',
                'model_rejected', 'no_evidence', 'policy_limited')
    if type(focus) is not str or focus != preferred or focus not in model_input['options'] or outcome not in outcomes:
        raise ValueError('Invalid policy synthesis selection')
    expected_limited = ('no_evidence' if not report['evidence_record_count'] else
                        'policy_limited' if report['stop_reason'] == 'policy_rejected' else None)
    if expected_limited is not None and outcome != expected_limited:
        raise ValueError('Invalid limited synthesis outcome')
    if expected_limited is None and outcome in ('no_evidence', 'policy_limited'):
        raise ValueError('Unexpected limited synthesis outcome')
    if outcome in ('model_agreed', 'model_overridden'):
        if type(model_proposed_focus) is not str or model_proposed_focus not in model_input['options']:
            raise ValueError('Invalid model advisory focus')
        agrees = model_proposed_focus == preferred
        if (outcome == 'model_agreed') != agrees:
            raise ValueError('Model agreement trace inconsistent')
    else:
        if model_proposed_focus is not None:
            raise ValueError('Unexpected model advisory focus')
        agrees = None
    return {**report, 'synthesis_outcome': outcome, 'selected_focus': focus,
        'focus_decision': {'source': 'deterministic_policy', 'policy_version': FOCUS_POLICY_VERSION,
            'eligible_focus_count': len(model_input['options']),
            'model_proposed_focus': model_proposed_focus, 'model_agrees_with_policy': agrees},
        'recommended_next_steps': [FOCUSES[k] for k in [focus] + [x for x in model_input['options'] if x != focus]],
        'analysis_status': 'quarantined' if outcome == 'model_rejected' else 'unverified'}


def verify_adaptive_report(state, report, *, investigation_id):
    contract = compile_adaptive_contract(state, investigation_id=investigation_id)
    if type(report) is not dict or type(report.get('focus_decision')) is not dict:
        raise ValueError('Invalid report or unsupported pre-correction report version')
    expected = render_adaptive_report(contract, report.get('selected_focus'), report.get('synthesis_outcome'),
        model_proposed_focus=report['focus_decision'].get('model_proposed_focus'))
    # Canonical equality distinguishes booleans from numbers and rejects extra fields.
    if digest(expected) != digest(report):
        raise ValueError('Adaptive report reconciliation failed')
    return expected


def validate_synthesis_input(data):
    flags = {'authentication_sequence_present', 'related_alert_present', 'provider_alert_present',
             'high_severity_alert_present', 'conflicting_observations_present'}
    if type(data) is dict:
        flags.update({'process_activity_present', 'file_activity_present', 'network_activity_present'} & data.keys())
        for activity, association in (
            ('role_activity_present', 'role_association_present'),
            ('email_activity_present', 'email_association_present'),
        ):
            if activity in data or association in data:
                flags.update((activity, association))
    if (type(data) is not dict or set(data) != flags | {'assessment', 'evidence_record_count', 'retrieval_outcomes', 'options'}
            or any(type(data[k]) is not bool for k in flags)
            or data['assessment'] not in ('possible_security_incident', 'suspicious_activity_observed', 'inconclusive', 'insufficient_evidence')
            or type(data['evidence_record_count']) is not int or not 0 <= data['evidence_record_count'] <= 500
            or type(data['retrieval_outcomes']) is not list or len(data['retrieval_outcomes']) > 8
            or any(type(x) is not str or x not in ('observed', 'empty', 'partial', 'unavailable') for x in data['retrieval_outcomes'])
            or type(data['options']) is not list or not 1 <= len(data['options']) <= len(FOCUSES)
            or any(type(x) is not str or x not in FOCUSES for x in data['options'])
            or len(set(data['options'])) != len(data['options'])
            or ('review_network_activity' in data['options'] and data.get('network_activity_present') is not True)
            or ('review_file_activity' in data['options'] and data.get('file_activity_present') is not True)
            or ('review_process_activity' in data['options'] and data.get('process_activity_present') is not True)
            or ('review_email_activity' in data['options'] and data.get('email_activity_present') is not True)
            or (data.get('email_association_present') is True and data.get('email_activity_present') is not True)
            or ('review_role_activity' in data['options'] and data.get('role_activity_present') is not True)
            or (data.get('role_association_present') is True and data.get('role_activity_present') is not True)):
        raise ValueError('Invalid synthesis metadata')
    return data
