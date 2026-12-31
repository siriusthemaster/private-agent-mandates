# Private Agent Mandate Vault (protocol layer)

Reference implementation. Not audited and not deployed on mainnet.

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
| `paused`, `guardian` | Pause flag, and an optional owner-chosen guardian key that can only pause. |
| `currentAspRoot`, `aspRootUpdatedAt` | Latest ASP Proof-of-Innocence root and its publication time. |
| `aspRootPublishedAt[root]` | Publication time of every root the ASP publisher has published. |

`executeMandatePayment(mandateId, witness)` succeeds only if all of these hold:

- **(a) Caps.** `amount <= perTxCap`, `spentToday + amount <= dailyCap` (a fixed UTC calendar-day
  bucket, `block.timestamp / 86400`, not a rolling 24 hour window: up to `2 x dailyCap` can land within
  seconds across midnight), and `spentEpoch + amount <= epochCap` (cumulative since the last keystore
  rotation or revoke; a pause and resume or a policy update does not reset it). Size `epochCap` as the
  real cumulative bound. The witness opens the
  stored accumulator; a tampered opening fails the commitment check.
- **(b) Private allowlist.** The pair (recipient stealth meta-address id, payee address) is a leaf
  `keccak256(abi.encode(domain, metaId, recipient))` of the depth-16 Merkle tree whose root is inside the
  policy commitment. The payee address is checked on chain, so the agent cannot choose it.
- **(c) ASP Proof-of-Innocence.** The policy's `aspRoot` was published by the ASP publisher no more than
  `ASP_ROOT_MAX_AGE` ago (`aspRootValid`), and the recipient meta-address id is a leaf of that ASP tree.
  A later republish does not invalidate a recent root, so a routine republish (or a burst of them) does
  not halt mandates; every root still expires `ASP_ROOT_MAX_AGE` after its own publication.
- **(d) Active keystore epoch.** The mandate is not revoked, not paused, not expired, and the witness
  carries the current `keystoreEpoch`, `keystoreNonce` and `keystoreRoot`.
- **(e) Replay protection.** `nullifier = keccak256(nullifierDomain, mandateId, epoch, paymentNonce)` must
  be unused. The nullifier domain is separate from the payment digest domain.

The agent signs `signedPaymentHash(digest)` (EIP-191 version 0x00, vault as intended validator, rejecting generic `personal_sign` and non-canonical `v` outside `{27, 28}`) over a digest binding chain id, vault, mandate id, recipient stealth
address, recipient meta-address id, amount, nullifier, next accumulator, epoch, nonce and keystore root.
A relayer can submit the witness but cannot redirect or alter it.

**Kill switch.** `revokeMandate()` permanently disables the mandate and bumps epoch and nonce.
`rotateKeystoreRoot(newRoot, newAgent)` bumps epoch and nonce and installs a new root (optionally a new
agent key), which invalidates every witness signed earlier. Both take effect in the block they land.
The owner can withdraw the remaining mandate balance at any time, including via `WITHDRAW_ALL` (`type(uint256).max`) so an exit sent alongside a kill switch never reverts if an agent payment lands first. `registerMandate` also checks `expectedIndex` so concurrent registrations cannot silently reorder into mismatched accumulators.

**Guardian pause.** `setGuardian(mandateId, guardian)` lets the owner name a key the agent never holds
(for example a monitoring service). `pauseMandate` (owner or guardian) blocks payments. Only the owner
can `unpauseMandate`, which bumps the keystore nonce, so no witness signed before the resume becomes
valid again. The epoch is kept, so a pause and resume cycle does not refresh the epoch spend budget of
the same agent key; only `rotateKeystoreRoot` starts a new epoch budget. The guardian cannot resume,
withdraw, revoke, rotate or change the policy.

**Policy update.** `updatePolicyCommitment` also bumps the keystore nonce (not the epoch). The agent
digest does not include the policy commitment, so without the bump a witness signed before the update
could be re-opened against the new policy.

## SDK (`sdk/`)

- `src/policy.ts`: compiles a human-readable policy (daily and per-tx caps in ETH or USD with a locally
  supplied ETH/USD price, allowlisted payees as (stealth meta-address, payee address) pairs, expiry, ASP
  root) into the private commitment, and builds depth-16 Merkle trees and proofs.
- `src/mandateProver.ts`: local policy check (`checkPayment`) and signed mandate witness builder
  (`buildMandateWitness`). A prompt-injected request that breaks the policy is refused before signing.
- `src/killSwitch.ts`: unsigned calldata for `revokeMandate`, `rotateKeystoreRoot`, `setGuardian`,
  `pauseMandate` and `unpauseMandate`, plus local mirrors of the epoch/nonce transitions.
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
epoch), tampered policy or spend opening, unapproved recipient, allowlisted meta id with an unlisted
payee address, recipient redirect after signing, revoked mandate, paused mandate, rotated keystore epoch,
replay (exact and refreshed), stale ASP root (by age; a republish no longer halts a recent root),
unpublished ASP root, recipient removed from the ASP set, expired policy, rogue signer, malleable
signature, cross-chain replay.

Halmos properties (`test/halmos/MandateHalmos.t.sol`, `halmos --match-contract MandateHalmos`): signature
recovery rejects high s, bad v and wrong lengths for all inputs; only the owner changes the keystore
state, agent, policy, guardian and revoked flag (the guardian can only set the pause flag); for any two
owner operations epoch and nonce never decrease and revoked is sticky.

Stateful invariants (`test/invariants/MandateInvariant.t.sol`): vault balance conservation, cumulative
epoch and daily spend never exceed the caps, a revoked mandate never executes, a nullifier is never reused.

## Gas (measured by `test/GasBenchmark.t.sol`, gasleft delta around each successful call)

| Function | Gas |
| --- | --- |
| `registerMandate` | 206,940 |
| `executeMandatePayment` (first payment of a mandate) | 236,955 |
| `executeMandatePayment` (later payment) | 197,401 |
| `rotateKeystoreRoot` | 45,328 |
| `pauseMandate` (guardian) | 33,794 |
| `revokeMandate` | 32,839 |

## Threat model

- **Prompt injection / rogue agent.** The agent key can sign anything, but the vault enforces caps,
  allowlist, innocence and expiry on every payment. The worst case for a compromised agent is spending up
  to the daily cap per day and the epoch cap per keystore epoch, only to payee addresses the owner listed
  in the allowlist next to an innocent meta-address id.
- **Leaked agent key.** The owner calls `rotateKeystoreRoot` with a new agent key, or `revokeMandate`.
  Pending witnesses from the old epoch stop working immediately.
- **Malicious relayer.** Cannot change recipient, amount, or replay; all are bound by the agent signature
  and the nullifier.
- **Stale compliance data.** Payments stop when the policy's ASP root is older than the configured max
  age, until the owner recommits a policy bound to a newer root. A republish alone does not stop them, so
  the ASP publisher cannot halt every mandate at once; it can only stop publishing, which takes effect
  after `ASP_ROOT_MAX_AGE`. The flip side: a recipient the ASP removes stays payable under an older root
  until that root ages out, so deployments that need fast removal choose a short `ASP_ROOT_MAX_AGE`.

## What proofs and tests do not cover

- **Calldata privacy.** This reference verifier opens the policy and the spend accumulator in calldata.
  Caps, the recipient meta-address id and running spend are visible in transaction data (not in storage
  or getters). Hiding them needs a zero-knowledge proof of the same statement; no ZK circuit or verifier
  is included here.
- **Stealth derivation.** The vault checks that the (meta-address id, payee address) pair is in the
  allowlist, so the payee is fixed by the owner. It does not verify that the payee is a stealth address
  derived from that meta-address; for one-time stealth payees the owner derives the addresses and lists
  each one. Proving the derivation (one-time public key, view tag) inside the ZK statement is future work.
- **ASP correctness.** The vault trusts the ASP publisher to publish correct innocence roots. It checks
  freshness and membership only.
- **Owner key.** Whoever holds the owner key can change the policy commitment, rotate, revoke and withdraw.
- **Timing.** Daily windows use `block.timestamp` UTC days; validators can skew timestamps slightly.
- **Front-running the kill switch.** A payment included before the revoke, rotate or pause transaction
  still executes. No on-chain change removes this ordering risk. Mitigations: send kill-switch and pause
  transactions through a private relay, keep `perTxCap` and `dailyCap` small, and set a guardian key that
  can react without the owner key (a pause costs about the same gas as a revoke, measured above).
- **Audits and formal proofs.** No external audit and no mainnet deployment. A Sepolia lifecycle is documented in the [Sepolia release note](../docs/sepolia-2026-12-31.md). Halmos covers only the signature
  recovery and kill-switch access-control properties above, not the payment path. Tests are unit, fuzz,
  invariant and cross-language parity tests on the Foundry EVM.
- **Native ETH only.** ERC-20 and HTTP 402 settlement adapters are not part of this build.
