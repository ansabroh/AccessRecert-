# Deploy AccessRecert

## Verified deployment

- Contract: [0x1aaD1E5346Bd52e4464E1D2a19e8a1aBA5769B76](https://explorer-studio.genlayer.com/address/0x1aaD1E5346Bd52e4464E1D2a19e8a1aBA5769B76)
- Transaction: [finalized deployment](https://explorer-studio.genlayer.com/tx/0xf1257f39e2e2e082c57af4c791a216f5a1ad7834c552bcbdb0d5edb92b10cba2)
- Normal full consensus, five initial validators; execution SUCCESS.
- Finalized `audit_head`: count 0, zero hash.
- Additional live review lifecycle was blocked by automatic approval review before transaction submission. No live semantic-review claim is made.

## Studio built-in wallet

1. Open [GenLayer Studio](https://studio.genlayer.com/), use its built-in wallet and normal full consensus mode.
2. Import `contracts/access_recert.py`. The contract is self-contained and has no constructor parameters.
3. Open Run and Debug, deploy, and wait for transaction finality. An estimated fee, submitted transaction or address alone is not proof of successful deployment.
4. Inspect the extracted schema: seven write methods and five view methods. Call `audit_head` on the deployed contract; it must initially return count zero and a zero hash.
5. Use distinct wallets for owner, submitter and attestor. Replace fixture addresses and dates. Create and lock a policy before its review deadline. Submit a snapshot after the review deadline and before the evidence deadline. Have the separate attestor verify and attest the exact bundle hash, assess, then finalize after the challenge window.

The exact runner is pinned in the contract header. Local lint/schema checks use GenVM v0.2.16. An upgrade requires a new contract deployment; existing review state is not migrated.

## Verification

Save the actual deployment address, transaction hash, finalized execution status, source SHA-256, network and explorer URLs in `evidence/deployment.json`. Read back the contract state. For a real workflow claim also save the review ID, write transaction hashes, `get_receipt`, `get_evidence` and audit events from the deployed instance. No private keys belong in Git.

Local tests mock the LLM. They do not demonstrate live model agreement. If live model consensus fails, report the failure and preserve its transaction evidence; do not describe it as completed adjudication.
