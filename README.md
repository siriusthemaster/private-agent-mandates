# private-agent-mandates

Reference implementation of Private Policy-Bound AI Agent Mandates on Ethereum. Contract storage holds only cryptographic commitments (never plaintext caps or allowlists), every payment enforces bounded spend limits and fresh Association Set Provider (ASP) Proof of Innocence checks, and the owner retains a 1-block EIP-8571-style keystore kill-switch. Independent of any token.

## Architecture

`protocol/src/PrivateAgentMandateVault.sol` (Solidity 0.8.28) stores per mandate:
- `policyCommitment`: `keccak256(abi.encode(domain, perTxCap, dailyCap, epochCap, allowlistRoot, aspRoot, expiry, salt))`
- `spendAccumulator`: commitment to `(epoch, day, spentToday, spentEpoch, salt)`
- `keystoreRoot`, `keystoreEpoch`, `keystoreNonce`, and `revoked`: kill-switch and epoch rotation, effective in the block they land
- `paused` and `guardian`: pause flag, and an optional owner-chosen guardian key that can only pause
- `currentAspRoot`, `aspRootUpdatedAt`, and `aspRootPublishedAt`: latest ASP Proof of Innocence root, and the publication time of every root within the freshness window (`ASP_ROOT_MAX_AGE`)

Full specification, threat model, and SDK details live in [`protocol/README.md`](protocol/README.md).

## #build quickstart

```sh
# 1. compile and run Foundry unit, fuzz, SDK parity, and stateful invariant suites
cd protocol && forge test -vv
# 2. run commit-SHA-seeded fuzzing
cd protocol && sh scripts/fuzz-commit-seeded.sh
# 3. run zero-dependency TypeScript SDK tests (vendored @noble/hashes + @noble/curves)
cd protocol/sdk && npm test
# 4. measure gas benchmarks
cd protocol && forge test --match-contract GasBenchmarkTest -vv
```

## Measured gas benchmarks

Measured by `protocol/test/GasBenchmark.t.sol` (`gasleft()` delta around each successful call):

| Function | Gas |
| --- | ---: |
| `registerMandate` | 206,940 |
| `executeMandatePayment` (first payment of a mandate) | 236,955 |
| `executeMandatePayment` (later payment) | 197,401 |
| `rotateKeystoreRoot` | 45,328 |
| `pauseMandate` (guardian) | 33,794 |
| `revokeMandate` | 32,839 |

Verification summary: 10 Foundry suites / 78 tests (unit, fuzz, SDK parity, stateful single- and multi-mandate invariants, kill-switch and hardening regressions, gas benchmark), Halmos symbolic checks, Slither (`--fail-high`, 0 High), and `protocol/sdk` (28/28 tests + TypeScript typecheck, including 0-outbound-call checks).

## Sepolia deployment

A full lifecycle completed on Sepolia on 31 December 2026. See the [Sepolia release note and transaction evidence](docs/sepolia-2026-12-31.md).

Vault: [Etherscan Sepolia](https://sepolia.etherscan.io/address/0x34fd14a4a5d675afe83b4fb92ce5fdcaf4354e53#code) · [Sourcify](https://repo.sourcify.dev/11155111/0x34FD14A4A5D675afe83B4fB92CE5FdcAF4354e53).

## What proofs and tests do not cover

- **Calldata privacy:** Policy parameters and spend accumulators are hidden from contract storage and getters, but opened in transaction calldata. Full calldata privacy requires replacing the plaintext opening with a ZK proof (not included here).
- **Stealth derivation binding:** The vault checks that the (`recipientMetaId`, `recipient`) pair is in the allowlist, so the payee address is fixed by the owner, and ASP membership of `recipientMetaId`. It does not verify on chain that `recipient` is a stealth address derived from `recipientMetaId`; for one-time stealth payees the owner lists each derived address.
- **ASP publisher trust:** Checks ASP root freshness and Merkle membership, not off-chain ASP set correctness.
- **Owner key and mempool races:** Owner key compromise exposes policy updates/withdrawals; a valid agent payment included before `revokeMandate`, `rotateKeystoreRoot` or `pauseMandate` still executes.
- **Scope and audits:** Native ETH only; no external audit, no Halmos symbolic run, and no mainnet deployment.

## License

[MIT](LICENSE)
