"""Real SDK storage/direct execution; model responses are deterministic test doubles."""
import json
from pathlib import Path
from copy import deepcopy
import hashlib
import pytest
from gltest.direct import VMContext, deploy_contract

ROOT = Path(__file__).resolve().parents[1]
OWNER='0x'+'1'*40
SUBMITTER='0x'+'2'*40
ATTESTOR='0x'+'3'*40
OUTSIDER='0x'+'4'*40

def addr(value):
    from genlayer import Address
    return Address(value)

def load(name): return json.loads((ROOT/'fixtures'/name).read_text())
def sync(b):
    a=json.dumps({k:b[k] for k in ['organization','snapshot_at','records']},sort_keys=True,separators=(',',':'))
    b['source'].update(artifact=a,artifact_bytes=len(a.encode()),artifact_sha256=hashlib.sha256(a.encode()).hexdigest())
    return b

@pytest.fixture
def env():
    vm=VMContext()
    with vm.activate():
        c=deploy_contract(ROOT/'contracts/access_recert.py',vm,sdk_version='v0.2.16')
        vm.sender=addr(OWNER)
        vm.warp('2026-11-27T00:00:00Z')
        yield vm,c

def open_case(vm,c,p=None):
    c.create_review('review-1',json.dumps(p or load('policy.json')))
    c.lock_review('review-1')

def submit(vm,c,b=None,attest=True):
    open_case(vm,c)
    vm.warp('2026-11-29T12:00:00Z')
    vm.sender=addr(SUBMITTER)
    c.submit_evidence('review-1',json.dumps(b or load('compliant-bundle.json')))
    if attest:
        vm.sender=addr(ATTESTOR)
        c.attest_evidence('review-1',json.loads(c.get_review('review-1'))['bundle_hash'])

def assess(vm,c,result=None):
    vm.mock_llm('.*', json.dumps(result or load('semantic-pass.json')))
    c.assess('review-1')
    return json.loads(c.get_review('review-1'))

def test_full_lifecycle_real_sdk(env):
    vm,c=env;submit(vm,c)
    assert assess(vm,c)['outcome']=='COMPLIANT'
    assert vm.run_validator() is True
    with pytest.raises(Exception,match='not finalizable'):c.finalize('review-1')
    vm.warp('2026-11-29T13:00:00Z');c.finalize('review-1')
    assert json.loads(c.get_review('review-1'))['state']=='FINAL'
    prev='0'*64
    h=json.loads(c.audit_head())
    for n in range(h['count']):
        e=json.loads(c.get_event(n));assert e['event']['previous']==prev
        assert hashlib.sha256(json.dumps(e['event'],sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()).hexdigest()==e['hash']
        prev=e['hash']
    assert prev==h['hash']

@pytest.mark.parametrize('kind',['late_review','extra_permission','missing_approval','reordered_approval','late_approval','incomplete_revoke','late_revoke','self_approval'])
def test_proven_breach(env,kind):
    vm,c=env;b=load('compliant-bundle.json');r=b['records'][0]
    if kind=='late_review':r['reviewed_at']=b['snapshot_at']
    elif kind=='extra_permission':r['permissions'].append('root')
    elif kind=='missing_approval':r['approvals'].pop()
    elif kind=='reordered_approval':r['approvals'].reverse()
    elif kind=='late_approval':r['approvals'][1]['at']=b['snapshot_at']
    elif kind=='incomplete_revoke':b['records'][1]['permissions']=['deploy']
    elif kind=='late_revoke':b['records'][1]['revoked_at']=b['snapshot_at']
    elif kind=='self_approval':r['approvals'][0]['approver']=r['subject']
    submit(vm,c,sync(b));assert assess(vm,c)['outcome']=='VIOLATION'

@pytest.mark.parametrize('records,expected',[(0,'INCONCLUSIVE'),(1,'PARTIAL')])
def test_missing_scope(env,records,expected):
    vm,c=env;b=load('compliant-bundle.json');b['records']=b['records'][:records]
    submit(vm,c,sync(b));m=load('semantic-pass.json');m['items']=m['items'][:records]
    assert assess(vm,c,m)['outcome']==expected

def test_unattested_fails_closed(env):
    vm,c=env;submit(vm,c,attest=False)
    vm.sender=addr(OWNER)
    assert assess(vm,c)['outcome']=='INCONCLUSIVE'
    assert not vm._captured_validators

@pytest.mark.parametrize('stage',['lock','submit','attest','challenge'])
def test_unauthorized(env,stage):
    vm,c=env
    if stage=='lock':c.create_review('review-1',json.dumps(load('policy.json')))
    elif stage=='submit':open_case(vm,c)
    else:submit(vm,c,attest=False)
    if stage=='challenge':
        vm.sender=addr(OWNER);assess(vm,c)
    vm.sender=addr(OUTSIDER)
    with pytest.raises(Exception):
        if stage=='lock':c.lock_review('review-1')
        elif stage=='submit':c.submit_evidence('review-1',json.dumps(load('compliant-bundle.json')))
        elif stage=='attest':c.attest_evidence('review-1','a'*64)
        else:c.challenge('review-1','Please reassess.')

def test_challenge_preserves_receipts_and_resets_attestation(env):
    vm,c=env;submit(vm,c);assess(vm,c)
    first=c.get_receipt('review-1',1);evidence=c.get_evidence('review-1',1)
    c.challenge('review-1','Review newly corrected permission evidence.')
    vm.sender=addr(SUBMITTER)
    c.submit_evidence('review-1',json.dumps(load('compliant-bundle.json')))
    assert not json.loads(c.get_review('review-1'))['attested']
    assert c.get_receipt('review-1',1)==first and c.get_evidence('review-1',1)==evidence
    vm.sender=addr(OWNER)
    assert assess(vm,c)['outcome']=='INCONCLUSIVE'

@pytest.mark.parametrize('kind',['hash','bytes','mapping','identity','commit','duplicate_record','duplicate_approval','boolean_time','future_snapshot'])
def test_invalid_evidence(env,kind):
    vm,c=env;open_case(vm,c);vm.warp('2026-11-29T12:00:00Z');vm.sender=addr(SUBMITTER)
    b=load('compliant-bundle.json')
    if kind=='hash':b['source']['artifact_sha256']='0'*64
    elif kind=='bytes':b['source']['artifact_bytes']+=1
    elif kind=='mapping':b['records'][0]['permissions']=[]
    elif kind=='commit':b['source']['commit']='main'
    elif kind=='identity':b['records'][0]['subject']='other';sync(b)
    elif kind=='duplicate_record':b['records'].append(deepcopy(b['records'][0]));sync(b)
    elif kind=='duplicate_approval':b['records'][0]['approvals']*=2;sync(b)
    elif kind=='boolean_time':b['records'][0]['reviewed_at']=True;sync(b)
    elif kind=='future_snapshot':b['snapshot_at']=1796100000;sync(b)
    with pytest.raises(Exception):c.submit_evidence('review-1',json.dumps(b))

@pytest.mark.parametrize('kind',['same_attestor','owner_attestor','self_approver','duplicate_scope','unknown_role','zero_address','duplicate_json','oversize'])
def test_invalid_policy(env,kind):
    vm,c=env;p=load('policy.json')
    if kind=='same_attestor':p['attestor']=SUBMITTER
    elif kind=='owner_attestor':p['attestor']=OWNER
    elif kind=='self_approver':p['roles']['production-admin']['approvers'][0]='user-17'
    elif kind=='duplicate_scope':p['scope']*=2
    elif kind=='unknown_role':p['scope'][0]['role']='root'
    elif kind=='zero_address':p['attestor']='0x'+'0'*40
    raw=json.dumps(p)
    if kind=='duplicate_json':raw=raw[:-1]+',"organization":"other"}'
    elif kind=='oversize':raw=' '*21000
    with pytest.raises(Exception):c.create_review('review-1',raw)

@pytest.mark.parametrize('kind',['forged_quote','missing_item','unknown_status','duplicate_item'])
def test_model_grounding(env,kind):
    vm,c=env;submit(vm,c);m=load('semantic-pass.json')
    if kind=='forged_quote':m['items'][0]['quote']='Totally invented quotation'
    elif kind=='missing_item':m['items'].pop()
    elif kind=='unknown_status':m['items'][0]['status']='COMPLIANT'
    else:m['items'][1]=deepcopy(m['items'][0])
    with pytest.raises(Exception):assess(vm,c,m)
    assert json.loads(c.get_review('review-1'))['state']=='SUBMITTED'

def test_validator_independently_rejects_disagreement(env):
    vm,c=env;submit(vm,c);assess(vm,c)
    vm._llm_mocks.clear();m=load('semantic-pass.json');m['items'][0]['status']='FAIL'
    vm.mock_llm('.*',json.dumps(m))
    assert vm.run_validator() is False

def test_unknown_semantics_no_false_compliance(env):
    vm,c=env;submit(vm,c);m=load('semantic-pass.json')
    m['items'][0].update(status='UNKNOWN',quote='')
    assert assess(vm,c,m)['outcome']=='PARTIAL'

def test_revision_limit(env):
    vm,c=env;submit(vm,c);assess(vm,c)
    for revision in [2,3]:
        vm.sender=addr(ATTESTOR);c.challenge('review-1','Additional evidence')
        vm.sender=addr(SUBMITTER);c.submit_evidence('review-1',json.dumps(load('compliant-bundle.json')))
        vm.sender=addr(ATTESTOR);c.attest_evidence('review-1',json.loads(c.get_review('review-1'))['bundle_hash'])
        assess(vm,c)
    with pytest.raises(Exception):c.challenge('review-1','Fourth round')

def test_replay_and_immutable_lock(env):
    vm,c=env;submit(vm,c)
    with pytest.raises(Exception):c.create_review('review-1',json.dumps(load('policy.json')))
    with pytest.raises(Exception):c.submit_evidence('review-1',json.dumps(load('compliant-bundle.json')))
    with pytest.raises(Exception):c.attest_evidence('review-1','0'*64)


def test_outsider_cannot_close_unattested_submission(env):
    vm,c=env;submit(vm,c,attest=False);vm.sender=addr(OUTSIDER)
    with pytest.raises(Exception,match='awaiting attestation'):c.assess('review-1')

def test_deadlines_enforced(env):
    vm,c=env;open_case(vm,c);vm.sender=addr(SUBMITTER)
    vm.warp('2026-12-07T00:00:00Z')
    with pytest.raises(Exception,match='deadline'):c.submit_evidence('review-1',json.dumps(load('compliant-bundle.json')))

def test_challenge_window_closes(env):
    vm,c=env;submit(vm,c);assess(vm,c);vm.warp('2026-11-29T13:00:00Z')
    with pytest.raises(Exception,match='challenge closed'):c.challenge('review-1','Too late')
