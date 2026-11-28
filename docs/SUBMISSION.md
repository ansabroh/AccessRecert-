# Intelligent Contracts submission

**Title:** AccessRecert — Privileged Access Review Verification

**Description:**
AccessRecert is a standalone GenLayer Intelligent Contract for privileged-access recertification. Teams lock scoped grants, role permissions, ordered approvals, justification rules and deadlines. A separate attestor authenticates immutable export evidence. Deterministic checks enforce permissions, approval sequences, deadlines, revocation timing, UTF-8 byte counts and SHA-256 integrity. Leader and validators independently assess justifications and must agree on each grant's decision, with exact evidence quotations. Outcomes are COMPLIANT, PARTIAL, VIOLATION or INCONCLUSIVE. Bounded challenges, immutable revision receipts and a hash-linked audit history preserve accountability. It never modifies user accounts; provenance depends on the designated attestor.

**Evidence:**
- Repository: https://github.com/ansabroh/AccessRecert-
- Contract: https://github.com/ansabroh/AccessRecert-/blob/main/contracts/access_recert.py
- Tests: https://github.com/ansabroh/AccessRecert-/blob/main/tests/test_access_recert.py
- Checks: https://github.com/ansabroh/AccessRecert-/tree/main/evidence
- Security model: https://github.com/ansabroh/AccessRecert-/blob/main/SECURITY.md
- Contract explorer: https://explorer-studio.genlayer.com/address/0x1aaD1E5346Bd52e4464E1D2a19e8a1aBA5769B76
- Finalized deployment transaction: https://explorer-studio.genlayer.com/tx/0xf1257f39e2e2e082c57af4c791a216f5a1ad7834c552bcbdb0d5edb92b10cba2
- Deployment metadata: https://github.com/ansabroh/AccessRecert-/blob/main/evidence/deployment.json

Report local test execution separately from live consensus. This repository is a standalone contract submission; it does not include a frontend or claim organization-wide identity-provider synchronization.
