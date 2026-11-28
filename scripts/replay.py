"""Reproduce a synthetic complete lifecycle locally using real SDK storage."""
import json
from pathlib import Path
from gltest.direct import VMContext, deploy_contract
ROOT=Path(__file__).resolve().parents[1]
vm=VMContext()
with vm.activate():
    contract=deploy_contract(ROOT/'contracts/access_recert.py', vm, sdk_version='v0.2.16')
    from genlayer import Address
    vm.sender=Address('0x'+'1'*40)
    vm.warp('2026-11-27T00:00:00Z')
    contract.create_review('local-review-1',(ROOT/'fixtures/policy.json').read_text())
    contract.lock_review('local-review-1')
    vm.warp('2026-11-29T12:00:00Z')
    vm.sender=Address('0x'+'2'*40)
    contract.submit_evidence('local-review-1',(ROOT/'fixtures/compliant-bundle.json').read_text())
    review=json.loads(contract.get_review('local-review-1'))
    vm.sender=Address('0x'+'3'*40)
    contract.attest_evidence('local-review-1',review['bundle_hash'])
    vm.mock_llm('.*',(ROOT/'fixtures/semantic-pass.json').read_text())
    contract.assess('local-review-1')
    assert vm.run_validator() is True
    vm.warp('2026-11-29T13:00:00Z')
    contract.finalize('local-review-1')
    head=json.loads(contract.audit_head())
    output={'mode':'local SDK direct execution; mocked LLM; NOT live consensus',
            'review':json.loads(contract.get_review('local-review-1')),
            'receipt':json.loads(contract.get_receipt('local-review-1',1)),
            'audit_head':head,'events':[json.loads(contract.get_event(n)) for n in range(head['count'])]}
    (ROOT/'evidence/local-replay.json').write_text(json.dumps(output,indent=2)+'\n')
    print(output['review']['state'],output['review']['outcome'],head['count'],'audit events')
