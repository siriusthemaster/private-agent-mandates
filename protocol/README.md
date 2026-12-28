# Private Agent Mandate Vault (protocol layer)

Local research build. Nothing here is deployed, audited or pushed.

Institutions and power users want autonomous AI agents to pay through stealth / HTTP 402 channels
without leaking their treasury graph, and without risking an unbounded drain if the agent is
prompt-injected or its signing key leaks. This layer gives an owner a **private, policy-bound mandate**:
the chain stores only commitments, every agent payment must prove it respects the policy, and the owner
has an instant keystore kill switch.

## Architecture

`src/PrivateAgentMandateVault.sol` (Solidity 0.8.28) holds, per mandate:

| Stored field | Meaning |
| --- | --- |
| `policyCommitment` | `keccak256(abi.encode(domain, perTxCap, dailyCap, epochCap, allowlistRoot, aspRoot, expiry, salt))`. Plaintext caps and recipient lists are never stored. |
| `spendAccumulator` | Commitment to `(epoch, day, spentToday, spentEpoch, salt)`, the epoch spend accumulator. |
| `keystoreRoot`, `keystoreEpoch`, `keystoreNonce` | EIP-8571-style keystore versioning used by the kill switch. |
| `revoked` | Permanent kill flag. |
| `currentAspRoot`, `aspRootUpdatedAt` | Current ASP Proof-of-Innocence root and its publication time. |

`executeMandatePayment(mandateId, witness)` succeeds only if all of these hold:

- **(a) Caps.** `amount <= perTxCap`, `spentToday + amount <= dailyCap` (rolling UTC day), and
  `spentEpoch + amount <= epochCap` (cumulative since the last keystore rotation). The witness opens the
  stored accumulator; a tampered opening fails the commitment check.
- **(b) Private allowlist.** The recipient stealth meta-address id is a leaf of the depth-16 Merkle tree
  whose root is inside the policy commitment.
- **(c) ASP Proof-of-Innocence.** The policy's `aspRoot` equals the current ASP root, the root is not older
  than `ASP_ROOT_MAX_AGE`, and the recipient meta-address id is a leaf of that ASP tree.
- **(d) Active keystore epoch.** The mandate is not revoked, not expired, and the witness carries the
  current `keystoreEpoch`, `keystoreNonce` and `keystoreRoot`.
- **(e) Replay protection.** `nullifier = keccak256(domain, mandateId, epoch, paymentNonce)` must be unused.

The agent signs (EIP-191 personal message) a digest binding chain id, vault, mandate id, recipient stealth
address, recipient meta-address id, amount, nullifier, next accumulator, epoch, nonce and keystore root.
A relayer can submit the witness but cannot redirect or alter it.

**Kill switch.** `revokeMandate()` permanently disables the mandate and bumps epoch and nonce.
`rotateKeystoreRoot(newRoot, newAgent)` bumps epoch and nonce and installs a new root (optionally a new
agent key), which invalidates every witness signed earlier. Both take effect in the block they land.
The owner can withdraw the remaining mandate balance at any time.

## SDK (`sdk/`)

- `src/policy.ts`: compiles a human-readable policy (daily and per-tx caps in ETH or USD with a locally
  supplied ETH/USD price, allowlisted stealth meta-addresses, expiry, ASP root) into the private
  commitment, and builds depth-16 Merkle trees and proofs.
- `src/mandateProver.ts`: local policy check (`checkPayment`) and signed mandate witness builder
  (`buildMandateWitness`). A prompt-injected request that breaks the policy is refused before signing.
- `src/killSwitch.ts`: unsigned calldata for `revokeMandate` and `rotateKeystoreRoot`, plus local mirrors
  of the epoch/nonce transitions.
- `vendor/`: ESM builds of @noble/hashes 1.8.2 and @noble/curves 1.9.8 (MIT), with package imports
  rewritten to relative paths, so the SDK runs with plain Node and no install.

```bash
cd sdk
node --test test/*.test.ts          # unit, adversarial and zero-outbound tests
npm run typecheck                   # needs typescript and @types/node resolvable
```

`sdk/test/fixtures/sdk-vectors.json` holds cross-language vectors. `test/SdkParity.t.sol` checks that
Solidity computes the same policy commitment, spend accumulators, nullifier and digest, and that the
witness signed by the SDK executes on the vault.

## Verification

```bash
sh scripts/fuzz-commit-seeded.sh -vv     # unit + commit-SHA-seeded fuzz + invariants
forge test --match-contract GasBenchmarkTest -vv
slither . --fail-high
```

Adversarial cases covered on-chain and in the SDK: prompt-injected over-cap attempt (per-tx, daily and
epoch), tampered policy or spend opening, unapproved recipient, recipient redirect after signing,
revoked mandate, rotated keystore epoch, replay (exact and refreshed), stale ASP root (by age and by
republish), recipient removed from the ASP set, expired policy, rogue signer, malleable signature,
cross-chain replay.

Stateful invariants (`test/invariants/MandateInvariant.t.sol`): vault balance conservation, cumulative
epoch and daily spend never exceed the caps, a revoked mandate never executes, a nullifier is never reused.

## Gas (measured by `test/GasBenchmark.t.sol`, gasleft delta around each successful call)

| Function | Gas |
| --- | --- |
| `registerMandate` | 203,986 |
| `executeMandatePayment` (first payment of a mandate) | 236,409 |
| `executeMandatePayment` (later payment) | 196,841 |
| `rotateKeystoreRoot` | 45,283 |
| `revokeMandate` | 32,805 |

## Threat model

- **Prompt injection / rogue agent.** The agent key can sign anything, but the vault enforces caps,
  allowlist, innocence and expiry on every payment. The worst case for a compromised agent is spending up
  to the daily cap per day and the epoch cap per keystore epoch, only to allowlisted, innocent recipients.
- **Leaked agent key.** The owner calls `rotateKeystoreRoot` with a new agent key, or `revokeMandate`.
  Pending witnesses from the old epoch stop working immediately.
- **Malicious relayer.** Cannot change recipient, amount, or replay; all are bound by the agent signature
  and the nullifier.
- **Stale compliance data.** Payments stop when the ASP root is older than the configured max age or has
  been replaced, until the owner recommits a policy bound to the new root.

## What proofs and tests do not cover

- **Calldata privacy.** This reference verifier opens the policy and the spend accumulator in calldata.
  Caps, the recipient meta-address id and running spend are visible in transaction data (not in storage
  or getters). Hiding them needs a zero-knowledge proof of the same statement; no ZK circuit or verifier
  is included here.
- **Stealth derivation.** The vault checks allowlist membership of `recipientMetaId` but does not verify
  that `recipient` is a stealth address derived from that meta-address. The agent's signature binds both,
  so this is a policy-authoring responsibility.
- **ASP correctness.** The vault trusts the ASP publisher to publish correct innocence roots. It checks
  freshness and membership only.
- **Owner key.** Whoever holds the owner key can change the policy commitment, rotate, revoke and withdraw.
- **Timing.** Daily windows use `block.timestamp` UTC days; validators can skew timestamps slightly.
- **Front-running the kill switch.** A payment included before the revoke/rotate transaction still executes.
- **Audits and formal proofs.** No external audit, no Halmos run, no deployment. Tests are unit, fuzz,
  invariant and cross-language parity tests on the Foundry EVM.
- **Native ETH only.** ERC-20 and HTTP 402 settlement adapters are not part of this build.
