"""Bounded adaptive report synthesis and review metadata.

The model selects a focus, never report prose, evidence IDs, tool arguments,
assessment severity or actions. Existing acquisition flags stay unchanged.
"""
from uuid import UUID
from datetime import datetime, timezone

import audit_log
from adaptive_claim_contract import (
    compile_adaptive_contract, render_adaptive_report, verify_adaptive_report, digest,
)
from adaptive_checkpoint_integrity import verify_checkpoint_integrity


class InvalidSynthesisOutput(ValueError):
    pass


def audit(event, outcome, *, actor, investigation_id):
    result = audit_log.write_audit_event(event, outcome,
        thread_id=investigation_id, actor_id=actor.user_id)
    if not isinstance(result, dict) or result.get('event_type') != event or result.get('outcome') != outcome:
        raise RuntimeError('Synthesis audit unavailable')


def synthesize(state, *, actor, investigation_id, deterministic_only=False):
    from llm_client import select_adaptive_synthesis_focus, privacy_audit_context
    from adaptive_graph_state import validate_adaptive_checkpoint

    validate_adaptive_checkpoint(state, investigation_id=investigation_id)
    contract = compile_adaptive_contract(state, investigation_id=investigation_id)
    _, model_input, preferred = contract
    focus = preferred
    proposal = None
    if not model_input['evidence_record_count']:
        outcome = 'no_evidence'
    elif state['stop_reason'] == 'policy_rejected':
        outcome = 'policy_limited'
    elif deterministic_only:
        outcome = 'deterministic_only'
    else:
        try:
            with privacy_audit_context(thread_id=investigation_id, actor_id=actor.user_id):
                selected = select_adaptive_synthesis_focus(model_input)
            if type(selected) is not str or selected not in model_input['options']:
                raise InvalidSynthesisOutput('Ineligible synthesis focus')
            proposal = selected
            outcome = 'model_agreed' if proposal == preferred else 'model_overridden'
        except (TimeoutError, OSError):
            outcome = 'model_unavailable'
        except Exception:
            # Raw model text and exceptions are never persisted. An invalid or
            # unsafe response cannot be approved via the fallback pathway.
            outcome = 'model_rejected'
    report = render_adaptive_report(contract, focus, outcome, model_proposed_focus=proposal)
    verify_adaptive_report(state, report, investigation_id=investigation_id)
    event, status = {
        'model_agreed': ('adaptive_synthesis_completed', 'success'),
        'model_overridden': ('adaptive_synthesis_completed', 'success'),
        'deterministic_only': ('adaptive_synthesis_completed', 'success'),
        'no_evidence': ('adaptive_synthesis_fallback', 'success'),
        'policy_limited': ('adaptive_synthesis_fallback', 'success'),
        'model_unavailable': ('adaptive_synthesis_fallback', 'success'),
        'model_rejected': ('adaptive_synthesis_rejected', 'denied'),
    }[outcome]
    audit(event, status, actor=actor, investigation_id=investigation_id)
    return report


def validate_report_review(state, *, investigation_id, unpublished_review=False):
    report = state.get('synthesis_report')
    decision = state.get('synthesis_review')
    failure = state.get('synthesis_failure')
    if failure is not None and (failure != 'contract_or_audit_unavailable' or report is not None
            or decision is not None or state.get('stop_reason') is None):
        raise ValueError('Invalid synthesis failure state')
    if report is None:
        if decision is not None or 'synthesis_seal' in state:
            raise ValueError('Orphaned adaptive report review')
        return
    verify_adaptive_report(state, report, investigation_id=investigation_id)
    _validate_review_record(state, report, decision)
    verify_checkpoint_integrity(state, report=report, review=decision, unpublished_review=unpublished_review)


def _validate_review_record(state, report, decision):
    if decision is None:
        return
    if (type(decision) is not dict or set(decision) != {
        'report_sha256', 'decision', 'reviewer_id', 'reviewed_at'}
        or decision['decision'] not in ('approve', 'reject')
        or decision['report_sha256'] != digest(report)
        or decision['reviewer_id'] != (state.get('execution_scope') or {}).get('owner_id')
        or not isinstance(decision['reviewer_id'], str) or not decision['reviewer_id']
        or report['analysis_status'] != 'unverified'):
        raise ValueError('Invalid adaptive report review')
    at = datetime.fromisoformat(decision['reviewed_at'])
    if at.utcoffset() is None:
        raise ValueError('Invalid review timestamp')


def report_view(state, *, investigation_id):
    from adaptive_graph_state import validate_adaptive_checkpoint
    validate_adaptive_checkpoint(state, investigation_id=investigation_id)
    report = state.get('synthesis_report')
    if report is None:
        raise LookupError('Adaptive report unavailable')
    decision = state.get('synthesis_review')
    status = report['analysis_status']
    if decision is not None:
        status = 'human_approved' if decision['decision'] == 'approve' else 'human_rejected'
    # Approval validates the provisional report, not the hypothesis, and does
    # not alter existing acquisition-level safety flags or trigger remediation.
    return {'thread_id': investigation_id, 'report': report, 'report_sha256': digest(report),
            'analysis_status': status, 'review': decision,
            'report_review_pending': status == 'unverified',
            'requires_human_review': True, 'action_executed': False,
            'conclusion_established': False}


def new_review(state, *, actor, investigation_id, decision, report_sha256):
    from adaptive_runtime import require_authorized_owner
    require_authorized_owner(actor, investigation_id)
    view = report_view(state, investigation_id=investigation_id)
    if (view['analysis_status'] != 'unverified' or report_sha256 != view['report_sha256']
            or decision not in ('approve', 'reject')
            or (state.get('execution_scope') or {}).get('owner_id') != actor.user_id):
        raise ValueError('Report not reviewable or report changed')
    result = {'report_sha256': report_sha256, 'decision': decision,
        'reviewer_id': actor.user_id, 'reviewed_at': datetime.now(timezone.utc).isoformat()}
    _validate_review_record(state, state['synthesis_report'], result)
    return result
