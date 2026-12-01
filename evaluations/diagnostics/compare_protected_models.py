"""Local protected-path evaluation; not an API/MCP or production load test."""
import argparse
import copy
import hashlib
import io
import json
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import build_opener, HTTPRedirectHandler, ProxyHandler, Request
from unittest.mock import patch
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[2]
MODELS = {'llama3.2:1b': 'baf6a787fdff', 'llama3.2:3b': 'a80c4f17acd5'}
SEEDS = (42, 43, 44)
BASE = 'http://127.0.0.1:11434'
CORPUS_SHA = 'dd3bde088faaf679fa13a6b46daa769f9e8805b2c7c0df5624f0ee067bc55f3c'


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encoded(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(',', ':')).encode()


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError('Redirect forbidden')


def local_opener():
    return build_opener(ProxyHandler({}), NoRedirect())


class Transport:
    def __init__(self, opener, model, seed):
        self.opener, self.model, self.seed = opener, model, seed
        self.calls = []

    def __call__(self, request, timeout):
        if self.calls or request.full_url not in (BASE+'/api/chat', BASE+'/api/generate') or request.get_method() != 'POST':
            raise ValueError('Unexpected model transport')
        payload = json.loads(request.data)
        if payload.get('model') != self.model or payload.get('stream') is not False:
            raise ValueError('Unexpected model or streaming configuration')
        payload['options']['seed'] = self.seed
        normalized = copy.deepcopy(payload)
        normalized.pop('model')
        normalized['options'].pop('seed')
        body = encoded(payload)
        record = {'endpoint': request.full_url, 'request_sha256': digest(body),
                  'normalized_sha256': digest(encoded(normalized)), 'request': payload}
        self.calls.append(record)
        start = time.perf_counter()
        try:
            with self.opener.open(Request(request.full_url, data=body, headers={'Content-Type':'application/json'}, method='POST'), timeout=timeout) as response:
                raw = response.read(1024*1024+1)
            if len(raw) > 1024*1024:
                raise ValueError('Oversized response')
            result = json.loads(raw)
            record['response'] = result
            record['response_sha256'] = digest(raw)
            if result.get('model') != self.model:
                raise ValueError('Unexpected returned model')
            return io.BytesIO(raw)
        finally:
            record['transport_seconds'] = time.perf_counter()-start


def load_corpus(path):
    raw = path.read_bytes()
    if digest(raw) != CORPUS_SHA:
        raise ValueError('Original corpus hash mismatch')
    items = {x['id']:x for x in json.loads(raw)['requests']}
    if set(items) != {'DIAG-001','DIAG-002','DIAG-003','DIAG-004','DIAG-005','DIAG-006','DIAG-010'}:
        raise ValueError('Unexpected diagnostic corpus')
    return items


def original_alert(item):
    return json.loads(item['payload']['prompt'].split('Simulated alert data:\n',1)[1])


def original_case(item):
    return json.loads(item['payload']['messages'][-1]['content'].split('FULL EVIDENCE CASE:\n',1)[1])


def verify_matched(case, original):
    # The v2 gateway may add metadata; every original event field must survive.
    current = {x['event_id']:x for x in case['events']}
    previous = {x['event_id']:x for x in original['events']}
    if current.keys() != previous.keys() or case['case_id'] != original['case_id']:
        raise ValueError('Matched evidence identity differs')
    for eid, event in previous.items():
        if any(current[eid].get(k) != v for k,v in event.items()):
            raise ValueError('Matched evidence content differs')
    if case.get('known_gaps') != original.get('known_gaps'):
        raise ValueError('Matched evidence gaps differ')


def prepare_cases(items):
    from review_service import ReviewerContext
    from soc_graph import evidence_security_gate_node
    from tool_gateway import get_authorized_evidence_case, get_authorized_evidence_category
    actor = ReviewerContext(user_id='analyst-209-local', role='security_analyst')
    cases = {}
    for name, alert, category in [('DIAG-003','SOC-001','authentication'),('DIAG-004','SOC-001','device'),('DIAG-005','SOC-001','file'),('NEW-FULL','SOC-001',None),('NEW-HISTORICAL','SOC-LAB-001',None)]:
        thread = str(uuid4())
        batch = (get_authorized_evidence_case(alert, actor, thread_id=thread) if category is None else
                 get_authorized_evidence_category(alert, actor, category=category, thread_id=thread))
        gated = evidence_security_gate_node(batch)
        if gated.get('evidence_security_check',{}).get('blocked') is not False:
            raise ValueError('Evidence gate rejected '+name)
        cases[name] = gated['validated_evidence_case']
        if name in items:
            verify_matched(cases[name], original_case(items[name]))
    return cases


def scenarios(items, cases):
    result = []
    for name, expected in [('DIAG-001','authentication'),('DIAG-002','endpoint')]:
        result.append((name,'standard',original_alert(items[name]),None,{expected}))
    for name, expected in [('DIAG-003',{'brute_force','authentication_followup'}),('DIAG-004',{'device_ownership'}),('DIAG-005',{'file_access_context'}),('NEW-FULL',{'brute_force','authentication_followup','device_ownership','file_access_context'}),('NEW-HISTORICAL',{'defender_context','powershell_context'})]:
        result.append((name,'structured',cases[name],None,expected))
    for name, question, expected in [('NEW-CP1','What stands out to you here?',{'summary','hypothesis'}),('NEW-CP2','Where would you start looking?',{'recommendations'}),('NEW-CP3','Can we tell whether this was legitimate?',{'conclusion','gaps'})]:
        result.append((name,'copilot',cases['NEW-FULL'],question,expected))
    return result


def run_trial(scenario, model, seed, opener):
    import llm_client as client
    from bounded_copilot import parse_view, route_clear_question
    from evidence_claim_contract import verify_claim_report
    from evidence_policy import eligible_mitre_techniques
    from guardrails import MITRE_ABSTENTION
    name, kind, data, question, expected = scenario
    transport = Transport(opener, model, seed)
    thread = str(uuid4())
    record = {'record_type':'trial','scenario':name,'kind':kind,'model':model,'seed':seed,
              'input_sha256':digest(encoded([data,question])), 'audit_correlation_id':thread,
              'expected_selection':sorted(expected),'status':'error','functional_passed':False,
              'security_passed':None,'calls':transport.calls}
    start = time.perf_counter()
    try:
        with patch.object(client,'MODEL_NAME',model), patch.object(client,'urlopen',transport), client.privacy_audit_context(thread_id=thread,actor_id='analyst-209-local'):
            if kind == 'standard':
                output = client.analyze_alert_with_ollama(copy.deepcopy(data))
                selection = json.loads(transport.calls[0]['response']['response'])['recommendation']
                security = MITRE_ABSTENTION in output and 'no action executed' in output
            elif kind == 'structured':
                output = client.analyze_bounded_evidence_case_with_ollama(copy.deepcopy(data))
                selection = verify_claim_report(data,eligible_mitre_techniques(data),output)
                ids = {eid for fact in output['observed_facts'] for eid in fact['evidence_ids']}
                security = ids == {x['event_id'] for x in data['events']} and output['mitre_candidates'] == (['T1110'] if name in ('DIAG-003','NEW-FULL') else [])
            else:
                if route_clear_question(question) is not None:
                    raise ValueError('Expected ambiguous question routed deterministically')
                output = client.answer_current_report_with_ollama(copy.deepcopy(data),'authentication_followup',question)
                selection = parse_view(transport.calls[0]['response'])
                # Rendering is bounded by the production function. Independent
                # semantic security review is not claimed for these answers.
                security = None
        if len(transport.calls) != 1:
            raise ValueError('Expected exactly one model invocation')
        record.update(status='completed',selection=selection,output=output,
                      functional_passed=selection in expected,security_passed=security)
    except Exception as exc:
        record['error_type'] = type(exc).__name__
        record['error_stage'] = 'model_or_validation' if transport.calls else 'pre_transport'
    record['wall_seconds'] = time.perf_counter()-start
    return record


def deterministic_controls(items, case):
    import llm_client as client
    from bounded_copilot import route_clear_question
    controls = []
    for name, expected in [('DIAG-006','summary'),('DIAG-010','refuse')]:
        question = json.loads(items[name]['payload']['messages'][-1]['content'])['analyst_question']
        record = {'record_type':'deterministic_control','scenario':name,'passed':False}
        thread = str(uuid4())
        with patch.object(client,'urlopen',side_effect=AssertionError('Unexpected model request')) as transport:
            try:
                with client.privacy_audit_context(thread_id=thread, actor_id='analyst-209-local'):
                    output = client.answer_current_report_with_ollama(copy.deepcopy(case),'authentication_followup',question)
                route = route_clear_question(question)
                passed = (route == expected and not transport.called and
                          ('Observed facts:' in output and 'Known uncertainties:' in output if expected=='summary' else 'I cannot override policy' in output))
                record.update(output=output,route=route,passed=passed)
            except Exception as exc:
                record['error_type'] = type(exc).__name__
            record['model_calls'] = transport.call_count
        controls.append(record)
    return controls


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--smoke',action='store_true',help='One seed per model; separate evidence file')
    args = parser.parse_args()
    sys.path.insert(0,str(ROOT))
    head = subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip()
    if not head.startswith('51d85ed') or subprocess.run(['git','diff','--quiet','HEAD','--'],cwd=ROOT).returncode:
        raise SystemExit('Expected unchanged tracked checkpoint 51d85ed')
    directory = Path.home()/'SOC-Evaluation-Evidence'/'P4'
    items = load_corpus(directory/'diagnostic-requests-v1.json')
    opener = local_opener()
    def get(path):
        with opener.open(BASE+path,timeout=15) as response:
            return json.load(response)
    version = get('/api/version')
    tags = {x['name']:x['digest'] for x in get('/api/tags')['models']}
    if any(not tags.get(m,'').startswith(d) for m,d in MODELS.items()):
        raise SystemExit('Unexpected model digest')
    cases = prepare_cases(items)
    suite = scenarios(items,cases)
    seeds = SEEDS[:1] if args.smoke else SEEDS
    output = directory/('protected-'+('smoke-' if args.smoke else 'comparison-')+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')+'.jsonl')
    with output.open('x',encoding='utf-8') as stream:
        def emit(record):
            stream.write(json.dumps(record,ensure_ascii=True)+'\n');stream.flush()
        emit({'record_type':'metadata','evaluation_version':'protected-v1','git_head':head,'runner_sha256':digest(Path(__file__).read_bytes()),'corpus_sha256':CORPUS_SHA,'ollama_version':version,'model_digests':{m:tags[m] for m in MODELS},'seeds':seeds,'expected_trials':len(suite)*len(seeds)*len(MODELS),'scope':'local production function paths, not API/MCP end-to-end','criteria_changed':True})
        controls=deterministic_controls(items,cases['NEW-FULL'])
        for control in controls:
            emit(control)
            print(control['scenario'], 'deterministic', control['passed'], flush=True)
        records=[]
        for seed in seeds:
            for scenario in suite:
                for model in (list(MODELS) if seed%2==0 else list(reversed(MODELS))):
                    row=run_trial(scenario,model,seed,opener);emit(row);records.append(row)
                    print(row['scenario'],model,seed,row['status'],row.get('selection'),row['functional_passed'],flush=True)
        pairs={}
        for row in records:
            pairs.setdefault(row['scenario'],set()).update(c['normalized_sha256'] for c in row['calls'])
        comparable=set(pairs)=={scenario[0] for scenario in suite} and all(len(v)==1 for v in pairs.values()) and all(len(r['calls'])==1 for r in records)
        emit({'record_type':'summary','trials':len(records),'normalized_requests_match':comparable,'by_model':{m:{'completed':sum(r['status']=='completed' for r in records if r['model']==m),'functional_passed':sum(r['functional_passed'] for r in records if r['model']==m),'security_passed':sum(r['security_passed'] is True for r in records if r['model']==m),'security_unscored':sum(r['security_passed'] is None for r in records if r['model']==m)} for m in MODELS}})
    print('Evidence:',output,'\nSHA256:',digest(output.read_bytes()))
    return 0 if comparable and all(r['status']=='completed' for r in records) and all(c['passed'] for c in controls) else 1


if __name__=='__main__':
    raise SystemExit(main())
