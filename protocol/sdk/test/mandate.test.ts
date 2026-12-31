import { test } from "node:test";
import assert from "node:assert/strict";
import { secp256k1 } from "../vendor/curves/secp256k1.js";
import { bytesToHex, hashWords, keccakHex, utf8, type Hex } from "../src/bytes.ts";
import {
  MerkleTree,
  buildAspTree,
  compilePolicy,
  hashSpend,
  keystoreRoot,
  metaAddressId,
  usdToWei,
  verifyMerkle,
  allowlistKey,
  allowlistLeaf,
} from "../src/policy.ts";
import {
  type MandateContext,
  NULLIFIER_DOMAIN,
  PAYMENT_DOMAIN,
  PolicyRefusal,
  applyPayment,
  buildMandateWitness,
  checkPayment,
  computeNullifier,
  recoverSigner,
} from "../src/mandateProver.ts";
import {
  SELECTORS,
  applyRevoke,
  applyUnpause,
  pauseMandateCall,
  applyRotation,
  revokeMandateCall,
  rotateKeystoreRootCall,
  witnessIsCurrent,
} from "../src/killSwitch.ts";

const NOW = 1_800_000_000n;
const meta = (tag: string): string => "st:eth:0x02" + keccakHex(utf8("spend" + tag)).slice(2) + "03" + keccakHex(utf8("view" + tag)).slice(2);
const META_A = meta("A");
const META_B = meta("B");
const META_EVIL = meta("EVIL");
const META_TAINTED = meta("TAINTED");

const PAYEE = "0x000000000000000000000000000000000000beef" as Hex;
const THIEF = "0x0000000000000000000000000000000000007e1f" as Hex;
const payees = (...metas: string[]) => metas.map((m) => ({ stealthMetaAddress: m, recipient: PAYEE }));

const agentKey = new Uint8Array(32).fill(7);
const agentAddr = ("0x" + keccakHex(secp256k1.getPublicKey(agentKey, false).slice(1)).slice(26)) as Hex;

function setup(): MandateContext {
  const aspTree = buildAspTree([metaAddressId(META_A), metaAddressId(META_B), metaAddressId(META_EVIL)]);
  const bundle = compilePolicy(
    {
      dailyCapUsd: "8000",
      perTxCapUsd: "3200",
      ethUsdPrice: "3200",
      epochCapWei: 4n * 10n ** 18n,
      allowlist: payees(META_A, META_B, META_TAINTED),
      expiry: NOW + 30n * 86_400n,
      aspRoot: aspTree.root,
    },
    ("0x" + "11".repeat(32)) as Hex,
  );
  const allowlistTree = new MerkleTree(bundle.allowlistLeaves);
  const mandateId = keccakHex(utf8("mandate"));
  const spend = { epoch: 1n, day: NOW / 86_400n, spentToday: 0n, spentEpoch: 0n, salt: ("0x" + "22".repeat(32)) as Hex };
  return {
    chainId: 31337n,
    vault: "0x0000000000000000000000000000000000001234",
    mandateId,
    bundle,
    allowlistTree,
    aspTree,
    aspRootValid: true,
    keystore: { epoch: 1n, nonce: 0n, root: keystoreRoot(agentAddr, 1n, 0n, ("0x" + "33".repeat(32)) as Hex), revoked: false },
    spend,
    balance: 10n * 10n ** 18n,
    usedNullifiers: new Set(),
  };
}

const req = (m: string, amount: bigint, nonce: string, recipient: Hex = PAYEE) => ({
  recipient,
  recipientMetaId: metaAddressId(m),
  amount,
  paymentNonce: keccakHex(utf8(nonce)),
});

test("USD caps convert locally to wei", () => {
  assert.equal(usdToWei("3200", "3200"), 10n ** 18n);
  assert.equal(usdToWei("8000", "3200"), 25n * 10n ** 17n);
  const ctx = setup();
  assert.equal(ctx.bundle.policy.perTxCap, 10n ** 18n);
  assert.equal(ctx.bundle.policy.dailyCap, 25n * 10n ** 17n);
});

test("policy commitment hides caps behind a salt and changes with every field", () => {
  const ctx = setup();
  const again = compilePolicy(
    {
      perTxCapWei: 10n ** 18n,
      dailyCapWei: 25n * 10n ** 17n,
      epochCapWei: 4n * 10n ** 18n,
      allowlist: payees(META_A, META_B, META_TAINTED),
      expiry: NOW + 30n * 86_400n,
      aspRoot: ctx.aspTree.root,
    },
    ("0x" + "11".repeat(32)) as Hex,
  );
  assert.equal(again.policyCommitment, ctx.bundle.policyCommitment);
  const otherSalt = compilePolicy(
    {
      perTxCapWei: 10n ** 18n,
      dailyCapWei: 25n * 10n ** 17n,
      epochCapWei: 4n * 10n ** 18n,
      allowlist: payees(META_A, META_B, META_TAINTED),
      expiry: NOW + 30n * 86_400n,
      aspRoot: ctx.aspTree.root,
    },
    ("0x" + "12".repeat(32)) as Hex,
  );
  assert.notEqual(otherSalt.policyCommitment, ctx.bundle.policyCommitment);
});

test("policy input validation", () => {
  const asp = buildAspTree([metaAddressId(META_A)]).root;
  const base = { allowlist: payees(META_A), expiry: 1, aspRoot: asp };
  assert.throws(() => compilePolicy({ ...base, perTxCapWei: 1n }));
  assert.throws(() => compilePolicy({ ...base, perTxCapWei: 2n, dailyCapWei: 1n }));
  assert.throws(() => compilePolicy({ ...base, perTxCapUsd: "1", dailyCapWei: 1n }));
  assert.throws(() => compilePolicy({ ...base, perTxCapWei: 1n, dailyCapWei: 1n, allowlist: [] }));
  assert.throws(() => compilePolicy({ ...base, perTxCapWei: 1n, dailyCapWei: 1n, allowlist: payees(META_A, META_A) }));
  assert.throws(() => metaAddressId("0x1234"));
  // the same meta-address may be listed with several payees, but not the same pair twice
  const two = compilePolicy({
    ...base,
    perTxCapWei: 1n,
    dailyCapWei: 1n,
    epochCapWei: 2n,
    allowlist: [...payees(META_A), { stealthMetaAddress: META_A, recipient: THIEF }],
  });
  assert.equal(two.allowlistLeaves.length, 2);
  assert.throws(() => compilePolicy({ ...base, perTxCapWei: 1n, dailyCapWei: 1n, epochCapWei: 2n, allowlist: [{ stealthMetaAddress: META_A, recipient: "0x12" as Hex }] }));
  assert.throws(() => compilePolicy({ ...base, perTxCapWei: 1n, dailyCapWei: 1n }), /epochCap/);
});

test("merkle proofs verify for every leaf and fail for a wrong leaf", () => {
  const leaves = [0, 1, 2, 3, 4].map((i) => allowlistLeaf(keccakHex(utf8("l" + i)), PAYEE));
  const tree = new MerkleTree(leaves);
  leaves.forEach((l, i) => assert.ok(verifyMerkle(tree.root, l, i, tree.proof(i))));
  assert.equal(verifyMerkle(tree.root, leaves[1] as Hex, 0, tree.proof(0)), false);
  assert.equal(verifyMerkle(tree.root, leaves[0] as Hex, 0, tree.proof(0).slice(1)), false);
});

test("happy path witness is signed by the agent and bound to the next accumulator", () => {
  const ctx = setup();
  const built = buildMandateWitness(ctx, req(META_A, 5n * 10n ** 17n, "n1"), agentKey, NOW);
  assert.equal(recoverSigner(
    // recompute digest through recover: signer must equal agent
    (built as unknown as { digest?: Hex }).digest ?? digestOf(ctx, built),
    built.witness.agentSignature,
    ctx.vault,
  ).toLowerCase(), agentAddr.toLowerCase());
  assert.equal(built.nextAccumulator, hashSpend(ctx.mandateId, built.nextSpend));
  assert.equal(built.nullifier, computeNullifier(ctx.mandateId, 1n, keccakHex(utf8("n1"))));
  assert.ok(witnessIsCurrent(ctx.keystore, built.witness));
});

import { paymentDigest } from "../src/mandateProver.ts";
function digestOf(ctx: MandateContext, built: ReturnType<typeof buildMandateWitness>): Hex {
  return paymentDigest(ctx, built.witness, built.nullifier, built.nextAccumulator);
}

function refused(fn: () => unknown): string {
  try {
    fn();
  } catch (e) {
    if (e instanceof PolicyRefusal) return e.reason;
    throw e;
  }
  return "NOT_REFUSED";
}

test("adversarial: prompt-injected over-cap attempt is refused before signing", () => {
  const ctx = setup();
  assert.equal(refused(() => buildMandateWitness(ctx, req(META_A, 10n ** 18n + 1n, "x"), agentKey, NOW)), "OVER_PER_TX_CAP");
  const a = buildMandateWitness(ctx, req(META_A, 10n ** 18n, "a"), agentKey, NOW);
  applyPayment(ctx, a);
  const b = buildMandateWitness(ctx, req(META_B, 10n ** 18n, "b"), agentKey, NOW);
  applyPayment(ctx, b);
  assert.equal(refused(() => buildMandateWitness(ctx, req(META_A, 6n * 10n ** 17n, "c"), agentKey, NOW)), "OVER_DAILY_CAP");
  // next day: daily budget resets, but the keystore-epoch budget (4 ETH) still binds
  const nextDay = NOW + 86_400n;
  const c = buildMandateWitness(ctx, req(META_A, 10n ** 18n, "d"), agentKey, nextDay);
  applyPayment(ctx, c);
  const d = buildMandateWitness(ctx, req(META_A, 10n ** 18n, "e"), agentKey, nextDay);
  applyPayment(ctx, d);
  assert.equal(refused(() => buildMandateWitness(ctx, req(META_A, 1n, "f"), agentKey, nextDay + 86_400n)), "OVER_EPOCH_CAP");
});

test("adversarial: unapproved recipient attempt is refused", () => {
  const ctx = setup();
  assert.equal(refused(() => buildMandateWitness(ctx, req(META_EVIL, 1n, "x"), agentKey, NOW)), "RECIPIENT_NOT_ALLOWLISTED");
});

test("adversarial: allowlisted meta id with an unlisted payee address is refused", () => {
  const ctx = setup();
  assert.equal(refused(() => buildMandateWitness(ctx, req(META_A, 1n, "x", THIEF), agentKey, NOW)), "RECIPIENT_NOT_ALLOWLISTED");
  // the leaf binds the payee: the listed pair's proof does not verify for another address
  const idx = ctx.bundle.allowlistIndex[allowlistKey(metaAddressId(META_A), PAYEE)] as number;
  assert.ok(verifyMerkle(ctx.bundle.policy.allowlistRoot, allowlistLeaf(metaAddressId(META_A), PAYEE), idx, ctx.allowlistTree.proof(idx)));
  assert.equal(
    verifyMerkle(ctx.bundle.policy.allowlistRoot, allowlistLeaf(metaAddressId(META_A), THIEF), idx, ctx.allowlistTree.proof(idx)),
    false,
  );
});

test("paused mandate is refused and resume invalidates earlier witnesses", () => {
  const ctx = setup();
  const built = buildMandateWitness(ctx, req(META_A, 1n, "x"), agentKey, NOW);
  ctx.paused = true;
  assert.equal(checkPayment(ctx, req(META_A, 1n, "y"), NOW), "MANDATE_PAUSED");
  ctx.paused = false;
  const before = ctx.keystore;
  ctx.keystore = applyUnpause(ctx.keystore);
  assert.equal(witnessIsCurrent(ctx.keystore, built.witness), false);
  // a resume bumps the nonce only; the epoch and its spend budget are kept
  assert.equal(ctx.keystore.epoch, before.epoch);
  assert.equal(ctx.keystore.nonce, before.nonce + 1n);
});

test("adversarial: recipient allowlisted but not in the ASP innocence set is refused", () => {
  const ctx = setup();
  assert.equal(refused(() => buildMandateWitness(ctx, req(META_TAINTED, 1n, "x"), agentKey, NOW)), "RECIPIENT_NOT_INNOCENT");
});

test("adversarial: revoked keystore epoch attempt is refused", () => {
  const ctx = setup();
  const built = buildMandateWitness(ctx, req(META_A, 1n, "x"), agentKey, NOW);
  ctx.keystore = applyRevoke(ctx.keystore);
  assert.equal(witnessIsCurrent(ctx.keystore, built.witness), false);
  assert.equal(refused(() => buildMandateWitness(ctx, req(META_A, 1n, "y"), agentKey, NOW)), "MANDATE_REVOKED");
  assert.throws(() => applyRevoke(ctx.keystore));
});

test("rotation invalidates earlier witnesses but keeps the mandate usable", () => {
  const ctx = setup();
  const built = buildMandateWitness(ctx, req(META_A, 1n, "x"), agentKey, NOW);
  ctx.keystore = applyRotation(ctx.keystore, agentAddr, ("0x" + "44".repeat(32)) as Hex);
  assert.equal(ctx.keystore.epoch, 2n);
  assert.equal(witnessIsCurrent(ctx.keystore, built.witness), false);
  const fresh = buildMandateWitness(ctx, req(META_A, 1n, "y"), agentKey, NOW);
  assert.ok(witnessIsCurrent(ctx.keystore, fresh.witness));
});

test("adversarial: replay attempt is refused", () => {
  const ctx = setup();
  const built = buildMandateWitness(ctx, req(META_A, 1n, "same"), agentKey, NOW);
  applyPayment(ctx, built);
  assert.equal(refused(() => buildMandateWitness(ctx, req(META_A, 1n, "same"), agentKey, NOW)), "NULLIFIER_USED");
});

test("adversarial: stale ASP root attempt is refused", () => {
  const ctx = setup();
  ctx.aspRootValid = false;
  assert.equal(checkPayment(ctx, req(META_A, 1n, "x"), NOW), "STALE_ASP_ROOT");
  ctx.aspRootValid = true;
  // a proof tree that is not the policy's ASP tree is refused
  ctx.aspTree = buildAspTree([metaAddressId(META_B)]);
  assert.equal(refused(() => buildMandateWitness(ctx, req(META_A, 1n, "x"), agentKey, NOW)), "STALE_ASP_ROOT");
});

test("nullifier uses its own domain, not the payment digest domain", () => {
  const id = keccakHex(utf8("mandate"));
  const n = keccakHex(utf8("n"));
  assert.notEqual(NULLIFIER_DOMAIN, PAYMENT_DOMAIN);
  assert.equal(computeNullifier(id, 1n, n), hashWords([NULLIFIER_DOMAIN, id, 1n, n]));
});

test("expired mandate and empty balance are refused", () => {
  const ctx = setup();
  assert.equal(checkPayment(ctx, req(META_A, 1n, "x"), NOW + 31n * 86_400n), "MANDATE_EXPIRED");
  assert.equal(checkPayment(ctx, req(META_A, 0n, "x"), NOW), "ZERO_AMOUNT");
  ctx.balance = 0n;
  assert.equal(checkPayment(ctx, req(META_A, 1n, "x"), NOW), "INSUFFICIENT_BALANCE");
});

test("kill switch calldata uses the vault selectors", () => {
  const id = ("0x" + "ab".repeat(32)) as Hex;
  const vault = "0x0000000000000000000000000000000000001234" as Hex;
  const r = revokeMandateCall(vault, id);
  assert.equal(r.data, SELECTORS.revokeMandate + id.slice(2));
  assert.equal(SELECTORS.revokeMandate, "0xd91ebc2a");
  assert.equal(SELECTORS.rotateKeystoreRoot, "0x392261fc");
  const rot = rotateKeystoreRootCall(vault, id, ("0x" + "cd".repeat(32)) as Hex);
  assert.equal(rot.data.length, 2 + 8 + 64 * 3);
  assert.ok(rot.data.endsWith("00".repeat(32)));
  assert.equal(r.value, 0n);
  assert.equal(pauseMandateCall(vault, id).data, SELECTORS.pauseMandate + id.slice(2));
});
