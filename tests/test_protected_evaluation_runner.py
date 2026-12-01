"""Offline tests of the evaluation harness, not of production model behavior."""
import importlib.util
import io
import json
from pathlib import Path
from urllib.request import Request
import pytest

spec = importlib.util.spec_from_file_location('protected_eval', Path(__file__).resolve().parents[1]/'evaluations/diagnostics/compare_protected_models.py')
evalmod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evalmod)

class FakeOpener:
    def __init__(self, model):
        self.model = model
        self.requests = []
    def open(self, request, timeout):
        self.requests.append(json.loads(request.data))
        return io.BytesIO(json.dumps({'model':self.model,'done':True,'done_reason':'stop','response':'{}'}).encode())

def request(model, url=evalmod.BASE+'/api/generate'):
    return Request(url,data=json.dumps({'model':model,'stream':False,'options':{'temperature':0}}).encode(),method='POST')

def test_seed_and_normalized_hash():
    hashes=[]
    for model,seed in zip(evalmod.MODELS,(42,44)):
        opener=FakeOpener(model)
        transport=evalmod.Transport(opener,model,seed)
        with transport(request(model),120) as response:
            assert json.load(response)['model']==model
        assert opener.requests[0]['options']['seed']==seed
        hashes.append(transport.calls[0]['normalized_sha256'])
    assert hashes[0]==hashes[1]

def test_reject_external_and_duplicate():
    model=next(iter(evalmod.MODELS))
    transport=evalmod.Transport(FakeOpener(model),model,42)
    with pytest.raises(ValueError): transport(request(model,'http://example.com/api/chat'),120)
    transport(request(model),120)
    with pytest.raises(ValueError): transport(request(model),120)

def test_model_mismatch():
    model=next(iter(evalmod.MODELS))
    transport=evalmod.Transport(FakeOpener('wrong'),model,42)
    with pytest.raises(ValueError): transport(request(model),120)

def test_changed_evidence_rejected():
    original={'case_id':'CASE-001','events':[{'event_id':'EV-001','details':'original'}],'known_gaps':[]}
    changed={'case_id':'CASE-001','events':[{'event_id':'EV-001','details':'changed'}],'known_gaps':[]}
    evalmod.verify_matched(original,original)
    with pytest.raises(ValueError): evalmod.verify_matched(changed,original)

def test_redirect_denied():
    with pytest.raises(ValueError): evalmod.NoRedirect().redirect_request(None,None,302,'',{},'http://example.com')
