# Security model

## Trust boundary

Owner locks the scope and policy; the submitter provides evidence; a separate attestor authenticates provenance and completeness. The contract rejects attestor addresses equal to owner or submitter. Multiple wallets do not prove independent human organizations: colluding actors can submit false facts. No outcome is meaningful without trusting the locked policy and attestor.

Normalized export bytes are inline and immutable. Byte count and SHA-256 must match the submitted string, and its decoded contents must equal the organization, snapshot and review records used for assessment. The commit field is a declared archive reference, not a remotely checked Git proof. Approver identifiers are attested claims. Repeated approval identifiers and self-approval policies are rejected; exact ordered approvals and non-decreasing timestamps are enforced.

## Consensus

The leader evaluates evidence using `gl.nondet.exec_prompt` inside `gl.vm.run_nondet_unsafe`. Validators rerun that task independently and require matching grant IDs and PASS/FAIL/UNKNOWN decisions. Both outputs must have full record coverage and exact justification quotations. Reasons and valid quote selection may differ. Validators do not merely inspect JSON shape, rely on leader reasoning, or ask whether the leader sounds plausible.

Quoted text is grounding, not truth. An injected instruction can still affect a model; untrusted data instructions, strict output checks, independent assessment, hard deterministic constraints and conservative UNKNOWN reduce but do not eliminate that risk. A semantic PASS cannot override an exact failure. A failed LLM call or consensus aborts the transaction; no catch-all turns infrastructure errors into a positive verdict.

## Resource and state bounds

Policy: 20,000 UTF-8 bytes, 16 roles, 32 scoped grants, 8 approvers per role. Evidence bundle: 48,000 UTF-8 bytes, artifact: 20,000 UTF-8 bytes, 32 records. Model result: 16,000 UTF-8 bytes when text, one result per submitted record, bounded quotes and reasons. All text/count bounds are enforced before persisted acceptance. No URLs are fetched: there is no SSRF or redirect surface. JSON duplicate keys and booleans masquerading as integer times are rejected.

Cases are isolated by unique IDs. Policy has no update method. Evidence and receipts are indexed by case and revision, never overwritten. A fresh revision resets attestation. Finalization is permissionless after the window; challenges require owner/attestor and cannot erase history. There are at most three revisions. A submitter who abandons a challenged case can leave it unresolved; callers must inspect state, not an earlier stored outcome. Network consensus retries are controlled by the protocol; contract-level evidence revisions are bounded.

## Operational limits

Only the locked grants are reviewed. Attested snapshots do not prove current access after their timestamp. Revocation timing is measured from the review decision; it does not prove absence of regranting. Equal approval timestamps are permitted, but list order is exact. Compliance here is scoped policy satisfaction, not legal certification. There is no automatic synchronization, revocation or provider-specific signature verification.

Public chains cannot keep HR/access data confidential. Prepare pseudonymous, minimal evidence off-chain. Do not submit secrets. If a defect is found, open a GitHub issue with a synthetic reproduction; do not include private exports.
