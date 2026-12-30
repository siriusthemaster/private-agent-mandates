// SDK kill-switch, cap and signer parity tests (local only).
// Author: Sirius (@siriusthemaster)
import { test } from "node:test";
import assert from "node:assert/strict";
import { secp256k1 } from "../vendor/curves/secp256k1.js";
import { bytesToHex, hexToBytes, keccakHex, utf8, type Hex } from "../src/bytes.ts";
import { buildAspTree, compilePolicy, keystoreRoot, metaAddressId, MerkleTree } from "../src/policy.ts";
import {
  type MandateContext,
  applyPayment,
  buildMandateWitness,
  checkPayment,
  paymentDigest,
  recoverSigner,
  signDigest,
} from "../src/mandateProver.ts";
import {
  SELECTORS,
  applyPolicyUpdate,
  applyUnpause,
  updatePolicyCommitmentCall,
  witnessIsCurrent,
} from "../src/killSwitch.ts";

const DAY = 86_400n;
const NOW = 1_800_000_000n;
const meta = (tag: string): string =>
  "st:eth:0x02" + keccakHex(utf8("spend" + tag)).slice(2) + "03" + keccakHex(utf8("view" + tag)).slice(2);
const META_A = meta("A");
const PAYEE = "0x000000000000000000000000000000000000beef" as Hex;
const agentKey = new Uint8Array(32).fill(9);
const agentAddr = ("0x" + keccakHex(secp256k1.getPublicKey(agentKey, false).slice(1)).slice(26)) as Hex;
const N = secp256k1.CURVE.n;

const base = {
  perTxCapWei: 10n ** 18n,
  dailyCapWei: 2n * 10n ** 18n,
  allowlist: [{ stealthMetaAddress: META_A, recipient: PAYEE }],
  expiry: NOW + 30n * DAY,
};

function setup(now: bigint = NOW): MandateContext {
  const aspTree = buildAspTree([metaAddressId(META_A)]);
  const bundle = compilePolicy({ ...base, epochCapWei: 10n * 10n ** 18n, aspRoot: aspTree.root }, ("0x" + "44".repeat(32)) as Hex);
  return {
    chainId: 31337n,
    vault: "0x0000000000000000000000000000000000001234",
    mandateId: keccakHex(utf8("e92")),
    bundle,
    allowlistTree: new MerkleTree(bundle.allowlistLeaves),
    aspTree,
    aspRootValid: true,
    keystore: { epoch: 1n, nonce: 0n, root: keystoreRoot(agentAddr, 1n, 0n, ("0x" + "55".repeat(32)) as Hex), revoked: false },
    spend: { epoch: 1n, day: now / DAY, spentToday: 0n, spentEpoch: 0n, salt: ("0x" + "66".repeat(32)) as Hex },
    balance: 100n * 10n ** 18n,
    usedNullifiers: new Set(),
  };
}

const req = (amount: bigint, nonce: string) => ({
  recipient: PAYEE,
  recipientMetaId: metaAddressId(META_A),
  amount,
  paymentNonce: keccakHex(utf8(nonce)),
});

test("unpause keeps the epoch, so spentEpoch carries over a pause and resume", () => {
  const ctx = setup();
  const b1 = buildMandateWitness(ctx, req(10n ** 18n, "a"), agentKey, NOW);
  applyPayment(ctx, b1);
  ctx.keystore = applyUnpause(ctx.keystore);
  assert.equal(witnessIsCurrent(ctx.keystore, b1.witness), false, "pre-resume witness is stale");
  const b2 = buildMandateWitness(ctx, req(10n ** 18n, "b"), agentKey, NOW + DAY);
  assert.equal(b2.nextSpend.spentEpoch, 2n * 10n ** 18n, "epoch spend is not reset by a resume");
});

test("a policy update bumps the nonce and keeps the epoch", () => {
  const ctx = setup();
  const b1 = buildMandateWitness(ctx, req(1n, "a"), agentKey, NOW);
  const next = applyPolicyUpdate(ctx.keystore);
  assert.equal(next.epoch, ctx.keystore.epoch);
  assert.equal(next.nonce, ctx.keystore.nonce + 1n);
  assert.equal(witnessIsCurrent(next, b1.witness), false);
  assert.throws(() => applyPolicyUpdate({ ...ctx.keystore, revoked: true }));
  const id = ("0x" + "ab".repeat(32)) as Hex;
  const pc = ("0x" + "cd".repeat(32)) as Hex;
  const call = updatePolicyCommitmentCall(ctx.vault, id, pc);
  assert.equal(SELECTORS.updatePolicyCommitment, bytesToHex(hexToBytes(keccakHex(utf8("updatePolicyCommitment(bytes32,bytes32)"))).slice(0, 4)));
  assert.equal(call.data, SELECTORS.updatePolicyCommitment + id.slice(2) + pc.slice(2));
});

test("the daily cap is a UTC calendar-day bucket; 2 x dailyCap fits across midnight", () => {
  const midnight = (NOW / DAY + 1n) * DAY;
  const ctx = setup(midnight - 1n);
  const big = 2n * 10n ** 18n - 10n ** 18n; // perTx cap
  applyPayment(ctx, buildMandateWitness(ctx, req(big, "1"), agentKey, midnight - 1n));
  applyPayment(ctx, buildMandateWitness(ctx, req(big, "2"), agentKey, midnight - 1n));
  assert.equal(checkPayment(ctx, req(1n, "3"), midnight - 1n), "OVER_DAILY_CAP");
  // one second later the bucket is new
  assert.equal(checkPayment(ctx, req(big, "3"), midnight), null);
  applyPayment(ctx, buildMandateWitness(ctx, req(big, "3"), agentKey, midnight));
  applyPayment(ctx, buildMandateWitness(ctx, req(big, "4"), agentKey, midnight));
  assert.equal(ctx.spend.spentEpoch, 4n * 10n ** 18n, "4 ETH in 2 seconds with a 2 ETH daily cap");
  assert.equal(checkPayment(ctx, req(1n, "5"), midnight), "OVER_DAILY_CAP");
});

test("recoverSigner mirrors the vault: high s and any v outside {27, 28} are rejected", () => {
  const ctx = setup();
  const built = buildMandateWitness(ctx, req(1n, "sig"), agentKey, NOW);
  const { agentSignature, ...unsigned } = built.witness;
  const digest = paymentDigest(ctx, unsigned, built.nullifier, built.nextAccumulator);
  const raw = hexToBytes(agentSignature);
  assert.equal(recoverSigner(digest, agentSignature, ctx.vault).toLowerCase(), agentAddr.toLowerCase());

  // v in {0, 1} is accepted, as by the vault
  const v01 = raw.slice();
  v01[64] = (raw[64] as number) - 27;
  assert.throws(() => recoverSigner(digest, bytesToHex(v01), ctx.vault), /bad signature v/);

  // malleated (r, n - s, v ^ 1) recovers the same key in plain ECDSA but the vault rejects it
  const s = BigInt(bytesToHex(raw.slice(32, 64)));
  const hi = raw.slice();
  hi.set(hexToBytes("0x" + (N - s).toString(16).padStart(64, "0")), 32);
  hi[64] = (raw[64] as number) === 27 ? 28 : 27;
  assert.throws(() => recoverSigner(digest, bytesToHex(hi), ctx.vault), /high-s/);

  for (const v of [2, 3, 26, 29, 30, 255]) {
    const bad = raw.slice();
    bad[64] = v;
    assert.throws(() => recoverSigner(digest, bytesToHex(bad), ctx.vault), /bad signature v/);
  }
  assert.throws(() => recoverSigner(digest, bytesToHex(raw.slice(0, 64)), ctx.vault), /length/);
  // the SDK signer itself always emits low-s, v in {27, 28}
  const own = hexToBytes(signDigest(agentKey, digest, ctx.vault));
  assert.ok(own[64] === 27 || own[64] === 28);
  assert.ok(BigInt(bytesToHex(own.slice(32, 64))) <= N >> 1n);
});

test("compilePolicy requires an explicit epoch cap and rejects 0 or below per-tx cap", () => {
  const aspRoot = buildAspTree([metaAddressId(META_A)]).root;
  assert.throws(() => compilePolicy({ ...base, aspRoot }), /epochCap/);
  assert.throws(() => compilePolicy({ ...base, epochCapWei: 0n, aspRoot }), /epoch cap must be positive/);
  assert.throws(() => compilePolicy({ ...base, epochCapWei: -1n, aspRoot }), /epochCap negative/);
  assert.throws(() => compilePolicy({ ...base, epochCapWei: 10n ** 18n - 1n, aspRoot }), /below the per-tx cap/);
  assert.throws(() => compilePolicy({ ...base, epochCapWei: 1n << 256n, aspRoot }), /uint256/);
  assert.equal(compilePolicy({ ...base, epochCapWei: 10n ** 18n, aspRoot }).policy.epochCap, 10n ** 18n);
});
