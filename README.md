# AccessRecert

**Privileged user access review verification on GenLayer.**

AccessRecert is a standalone Intelligent Contract for assessing a locked set of organizational access grants. It combines exact checks for permission sets, approval order, review deadlines and revocation timing with independent AI assessment of authorization justifications. It never changes user accounts.

**Deployed contract:** [0x1aaD1E5346Bd52e4464E1D2a19e8a1aBA5769B76](https://explorer-studio.genlayer.com/address/0x1aaD1E5346Bd52e4464E1D2a19e8a1aBA5769B76)  
**Deployment:** [FINALIZED · SUCCESS](https://explorer-studio.genlayer.com/tx/0xf1257f39e2e2e082c57af4c791a216f5a1ad7834c552bcbdb0d5edb92b10cba2) in normal mode with five initial validators. Finalized `audit_head` read verified. The live review lifecycle remains unverified; see [deployment evidence](evidence/deployment.json).

## Workflow

1. An owner creates and locks a policy: organization, scoped grants, role permissions, ordered approvers, justification rules, deadlines, submitter and a separate evidence attestor.
2. The designated submitter submits a bounded inline normalized identity-provider export. The contract checks its exact UTF-8 byte count, SHA-256 and mapping to review records. Each revision is immutable.
3. The designated attestor signs an on-chain call binding the whole evidence bundle hash. The attestor must verify source authenticity, export completeness, timestamps, approvals and the declared archive commit outside the contract.
4. `assess` derives deterministic findings. For attested evidence, a leader and each validator independently invoke the LLM on the same locked data. Validators require identical per-grant semantic decisions and validate quoted evidence locally.
5. The owner or attestor can challenge within the locked window. At most three evidence revisions are allowed; a revision needs a fresh attestation. Any caller can finalize an unchallenged assessment after the window.

## Outcomes

| Outcome | Deterministic meaning |
| --- | --- |
| COMPLIANT | Every scoped grant passes both exact rules and semantic review; evidence is attested. |
| PARTIAL | Some grants pass, other grants remain unknown, and none has a proven breach. |
| VIOLATION | At least one authenticated grant has an exact or semantic breach, even if other records are missing. |
| INCONCLUSIVE | Unattested evidence, or no grant can be confirmed and no authenticated breach is established. |

A failed model call or rejected consensus reverts the transaction and leaves the submission available for retry. It does **not** manufacture an on-chain consensus result. Missing records never pass. Deadlines use deterministic GenVM transaction time.

## Run checks

Python 3.12 is required.

```sh
python -m venv .venv
. .venv/bin/activate
pip install -r requirements-dev.txt
python scripts/make_fixtures.py
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 pytest -q
GENVM_VERSION=v0.2.16 genvm-lint check contracts/access_recert.py --json
GENVM_VERSION=v0.2.16 genvm-lint schema contracts/access_recert.py
```

Tests execute the real GenLayer SDK and persistent storage through `gltest.direct`; LLM responses are mocked. Validator agreement and disagreement are exercised separately using the captured validator. These are local tests, not proof of live multi-validator finality.

## Contract interface

| Method | Caller / purpose |
| --- | --- |
| `create_review(case_id, policy_json)` | Owner creates an immutable policy before review deadline. |
| `lock_review(case_id)` | Owner locks draft. |
| `submit_evidence(case_id, bundle_json)` | Designated submitter; LOCKED or CHALLENGED, within evidence deadline. |
| `attest_evidence(case_id, bundle_hash)` | Separate designated attestor, exact bundle hash. |
| `assess(case_id)` | Anyone after attestation; owner/attestor may record an unattested result, others must wait until evidence deadline. |
| `challenge(case_id, reason)` | Owner or attestor within challenge and evidence deadlines; maximum three revisions. |
| `finalize(case_id)` | Anyone once the challenge window ends. |
| `get_review(case_id)` | Current state and immutable policy. |
| `get_evidence(case_id, revision)` | Exact historical bundle. |
| `get_receipt(case_id, revision)` | Immutable assessment and canonical decision hash. |
| `get_event(sequence)` | Zero-indexed hash-linked audit event. |
| `audit_head()` | Event count and current chain head. |

Source: [contracts/access_recert.py](contracts/access_recert.py). Synthetic inputs: [fixtures](fixtures). See [EVIDENCE.md](EVIDENCE.md), [SECURITY.md](SECURITY.md), [DEPLOYMENT.md](DEPLOYMENT.md) and [docs/SUBMISSION.md](docs/SUBMISSION.md).

## Scope and trust

The contract authenticates a designated wallet's attestation, not the identity provider itself. It does not verify IdP signatures, contact a tenant, enumerate an entire organization, validate that a Git commit exists, or detect omissions outside the locked scope. Archive commit syntax is checked; its contents are attested. Approver identifiers and their timestamps are claims authenticated by that attestor, not individual approver blockchain signatures.

Use pseudonymous identifiers and publishable evidence only. All inputs, justifications and historical records are public and permanent. No credentials, tokens, employee names or sensitive access exports belong on this contract. The contract has no network retrieval, identity-provider integration, account mutation, escrow or compliance certification.

## Official references

- [Equivalence Principle](https://docs.genlayer.com/developers/intelligent-contracts/equivalence-principle): independent validator execution rather than shape-only approval.
- [Transaction context](https://docs.genlayer.com/developers/intelligent-contracts/features/transaction-context): deterministic transaction time.
- [Storage](https://docs.genlayer.com/developers/intelligent-contracts/features/storage): typed contract state.
- [Direct tests](https://docs.genlayer.com/api-references/genlayer-test/direct): local SDK execution and mocks.

MIT licensed. This is an assessment primitive, not an identity-management system.
