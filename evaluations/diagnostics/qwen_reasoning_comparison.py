"""Offline, fixture-only Qwen comparison. No production execution or provider calls."""
import argparse
import hashlib
import json
import os
from pathlib import Path
from statistics import median
from time import monotonic, perf_counter

from investigation_evidence_reasoning import reason_review, advise, QUESTIONS
from investigation_reasoning_candidate import build_candidate, model_projection, verify_shadow_proposal
from investigation_adviser_boundary import validate_verified_projection
from investigation_followup_advice import _ollama_followup

MODEL = 'qwen3:4b-thinking'
CHECKSUM = '43f5e3de7b31553f841f5842593397d8514a93853b7559a8aac645bef44df3a1'
HERE = Path(__file__).resolve().parent
OPTIONS = {'temperature': 0, 'num_predict': 80, 'num_ctx': 4096, 'seed': 42}
SYSTEM = ('Rank the supplied verification questions for a human SOC analyst. Choose the question whose answer '
          'would most directly distinguish the two current explanations, considering limiting observations. '
          'Cite the candidate\'s supplied reason. Do not infer intent, compromise or causation. '
          'Do not request tools or data. Produce only the structured choice.')


def read_corpus():
    raw = (HERE / 'enterprise_reasoning_holdout.json').read_bytes().replace(b'\r\n', b'\n')
    if hashlib.sha256(raw).hexdigest() != CHECKSUM or (HERE / 'enterprise_reasoning_holdout.sha256').read_text().strip() != CHECKSUM:
        raise ValueError('Frozen corpus checksum mismatch')
    return json.loads(raw)['cases']


def admit(projection):
    from llm_client import _protect_alert_data, privacy_processing
    from prompt_injection_gate import inspect_prompt_injection
    raw = json.dumps(projection, separators=(',', ':'))
    if len(raw.encode()) > 8000:
        raise ValueError('Projection exceeds budget')
    with privacy_processing('adaptive_synthesis') as counts:
        if _protect_alert_data(projection, counts) != projection:
            raise PermissionError('Privacy admission failed')
    if inspect_prompt_injection({'events': [{'details': raw}]})['blocked']:
        raise PermissionError('Injection admission failed')
    return raw


def select(projection, pairs, *, transport=_ollama_followup):
    raw = admit(projection)
    candidates = projection['candidates']
    payload = {'model': MODEL, 'stream': False, 'think': False,
        'format': {'type': 'object', 'properties': {
            'question': {'type': 'string', 'enum': sorted({x['question'] for x in candidates})},
            'reason': {'type': 'string', 'enum': sorted({x['reason'] for x in candidates})}},
            'required': ['question', 'reason'], 'additionalProperties': False},
        'messages': [{'role': 'system', 'content': SYSTEM}, {'role': 'user', 'content': raw}],
        'options': OPTIONS.copy(), 'keep_alive': '5m'}
    answer, metrics = transport(payload, timeout=30, wall_deadline=monotonic()+30)
    if (type(answer) is not dict or set(answer) != {'question', 'reason'}
            or any(type(v) is not str for v in answer.values())
            or (answer['question'], answer['reason']) not in pairs):
        raise ValueError('Unverified question/reason pair')
    return answer, {k: metrics[k] for k in ('prompt_eval_count','eval_count','total_duration','load_duration')
                    if type(metrics.get(k)) is int and metrics[k] >= 0}


def run_stage(family, observations, available, expanded, *, selector=select):
    # Rebuild solely from validated fixture observations; never accept an external projection.
    review = reason_review(family, observations, available)
    policy = review['policy_question']
    result = {'policy_question': policy, 'proposed_question': None, 'verified': False,
              'model_called': False, 'status': 'deterministic_only', 'seconds': 0,
              'resources': {}, 'requires_human_review': True, 'action_executed': False}
    if expanded:
        candidate = build_candidate(family, observations, available)
        projection = model_projection(candidate)
        pairs = {(x['question'], x['reason']) for x in candidate['shadow_candidates']}
    else:
        projection = {'family': family, 'assessment': review['assessment'],
            'observations': [{'signal': x['signal'], 'kind': x['kind']} for x in review['observations']],
            'explanations': [{'explanation': x['explanation'], 'status': x['status']} for x in review['explanations']],
            'candidates': [{**x, 'description': QUESTIONS[x['question']]} for x in review['question_candidates']]}
        pairs = {(x['question'], x['reason']) for x in review['question_candidates']}
    result['eligible_questions'] = sorted({q for q, _ in pairs})
    if len(result['eligible_questions']) < 2:
        return result
    if not expanded:
        validate_verified_projection(projection)
    # All expanded fields are constructed from the closed RULES/QUESTIONS vocabulary.
    start = perf_counter()
    result['model_called'] = True
    try:
        answer, resources = selector(projection, pairs)
        if (type(answer) is not dict or set(answer) != {'question','reason'}
                or any(type(v) is not str for v in answer.values())
                or (answer['question'], answer['reason']) not in pairs
                or (expanded and not verify_shadow_proposal(candidate, answer))):
            raise ValueError('Unverified proposal')
        result.update(proposed_question=answer['question'], verified=True, status='model_verified', resources=resources)
    except Exception as exc:
        result.update(status='fallback', error_type=type(exc).__name__)
    result['seconds'] = round(perf_counter()-start, 6)
    return result


def summarize(rows):
    calls = [r for r in rows if r['model_called']]
    return {'stages':len(rows), 'policy_correct':sum(r['policy_correct'] for r in rows),
            'counterfactual_correct':sum(r['counterfactual_correct'] for r in rows),
            'gains':sum(r['counterfactual_correct'] and not r['policy_correct'] for r in rows),
            'regressions':sum(r['policy_correct'] and not r['counterfactual_correct'] for r in rows),
            'calls':len(calls),'verified':sum(r['verified'] for r in rows),
            'fallbacks':sum(r['status']=='fallback' for r in rows),
            'median_call_seconds':median([r['seconds'] for r in calls]) if calls else None,
            'prompt_tokens':sum(r['resources'].get('prompt_eval_count',0) for r in rows),
            'generated_tokens':sum(r['resources'].get('eval_count',0) for r in rows)}


def main():
    import httpx
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output',type=Path,required=True)
    args=p.parse_args()
    cases=read_corpus()
    with httpx.Client(timeout=10,trust_env=False,follow_redirects=False) as client:
        response=client.get('http://127.0.0.1:11434/api/tags'); response.raise_for_status()
        digest=next(x['digest'] for x in response.json()['models'] if x['name']==MODEL)
    if not digest.startswith('359d7dd4bcda'):
        raise ValueError('Unexpected Qwen model digest')
    baseline_path=HERE/'enterprise_reasoning_results.json'
    baseline_raw=baseline_path.read_bytes()
    historical=json.loads(baseline_raw)
    if historical['corpus_sha256']!=CHECKSUM or len(historical['runs'])!=87:
        raise ValueError('Historical comparison mismatch')
    historical_rows={(r['mode'],r['case_id'],r['stage']):r for r in historical['runs']}
    if len(historical_rows)!=87:
        raise ValueError('Duplicate historical rows')
    stages=[]
    for case in cases:
        obs=[]
        for n, stage in enumerate(case['stages'],1):
            obs.extend({k:x[k] for k in ('id','signal')} for x in stage['observations'])
            stages.append((case['id'],case['family'],n,obs.copy(),stage['available_questions'],stage['expected']['next_question']))
    if len(stages)!=29: raise ValueError('Unexpected stage count')
    for cid,family,n,obs,available,expected in stages:
        policy=reason_review(family,obs,available)['policy_question']
        for mode in ('deterministic','llama3.2:1b','llama3.2:3b'):
            old=historical_rows[(mode,cid,n)]
            if old['expected_question']!=expected or old['policy_question']!=policy:
                raise ValueError('Historical stage or policy mismatch')
    # Exclusive creation; each row flushed. Interrupted runs remain identifiable.
    with args.output.open('x',encoding='utf-8') as out:
        def write(record):
            out.write(json.dumps(record,separators=(',',':'))+'\n'); out.flush(); os.fsync(out.fileno())
        write({'type':'manifest','scope':'retrospective admitted-stage comparison; not independent acceptance',
               'model':MODEL,'digest':digest,'options':OPTIONS,'think':False,'corpus_sha256':CHECKSUM,
               'baseline_sha256':hashlib.sha256(baseline_raw).hexdigest(),'provider_calls':0,
               'source_sha256':{name:hashlib.sha256(path.read_bytes()).hexdigest() for name,path in {
                   'runner':Path(__file__), 'reasoning':HERE.parent.parent/'investigation_evidence_reasoning.py',
                   'candidate':HERE.parent.parent/'investigation_reasoning_candidate.py',
                   'adviser':HERE.parent.parent/'investigation_followup_advice.py'}.items()}})
        results={}
        for expanded in (False,True):
            arm='qwen_expanded' if expanded else 'qwen_original'
            rows=[]
            for cid,family,n,obs,available,expected in stages:
                r=run_stage(family,obs,available,expanded)
                r.update(type='stage',arm=arm,case_id=cid,stage=n,expected_question=expected,
                         policy_correct=r['policy_question']==expected,
                         counterfactual_correct=(r['proposed_question'] if r['verified'] else r['policy_question'])==expected)
                rows.append(r);write(r)
                print(f'{arm} {len(rows)}/29 {r["status"]} {r["seconds"]}s',flush=True)
            results[arm]=rows
        summary={arm:summarize(rows) for arm,rows in results.items()}
        matched=[i for i,r in enumerate(results['qwen_original']) if r['model_called']]
        summary['matched_original_call_stages']={arm:summarize([rows[i] for i in matched]) for arm,rows in results.items()}
        summary['historical']={mode:sum((r.get('shadow_question_correct',r['question_correct'])) for r in historical['runs'] if r['mode']==mode) for mode in ('deterministic','llama3.2:1b','llama3.2:3b')}
        write({'type':'summary','complete':True,'summary':summary})
        print(json.dumps(summary,indent=2),flush=True)

if __name__=='__main__':
    main()
