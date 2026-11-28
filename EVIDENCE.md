# Evidence format and verification

`fixtures/policy.json` and `fixtures/compliant-bundle.json` are complete synthetic examples. Their dates are fixed for repeatable local tests. Replace dates and addresses before a live review.

The normalized export artifact is an exact UTF-8 JSON string with `organization`, `snapshot_at` and `records`. Bundle `source` contains `provider`, `export_id`, a 40-character lowercase Git commit, `artifact`, its byte length and SHA-256. The normalized records outside the artifact must decode to identical contents. No key-order convention is required for the artifact: its hash covers exact bytes. Policy, bundle, receipt and audit hashes use `json.dumps(sort_keys=True,separators=(',',':'),ensure_ascii=True)` encoded as UTF-8.

Use integer UTC Unix seconds. Snapshot must be on/after the locked review deadline, at/before evidence deadline and at/before submission transaction time. The attestor independently checks source authentication, full scoped coverage and review/revocation records, then calls `attest_evidence` using `bundle_hash` returned by `get_review`.

Role permissions are exact sets for retained access. Required approvers are an ordered list; all approval times must be at/after review and at/before review deadline, in non-decreasing order. A revoked grant must have an empty current permission list and a nonzero revocation time between review and its locked revocation deadline. Pending revocations with no proven breach remain UNKNOWN until overdue. Missing scoped records remain UNKNOWN.

Receipts contain policy and bundle hashes, per-grant deterministic reasons, grounded semantic decisions, authentication status, outcome, assessment time and prior event head. Hash a receipt independently and compare with its stored `hash`. Audit events include actor, transaction time, sequence, payload and previous event hash. Recompute from index zero and compare with `audit_head`.

`evidence/tests.txt` records local tests. `evidence/genvm-check.json` records lint and SDK validation. `evidence/schema.json` is the extracted ABI. Live deployment evidence, when verified, is recorded separately in `evidence/deployment.json`; local fixtures and mocked tests do not establish live LLM consensus.
