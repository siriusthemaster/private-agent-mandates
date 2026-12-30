// Builds signed mandate witnesses for PrivateAgentMandateVault and mirrors the vault's checks locally,
// so an agent host can refuse an out-of-policy payment before it is ever signed or broadcast.
import { secp256k1 } from "../vendor/curves/secp256k1.js";
import {
  type Hex,
  assertAddress,
  assertHex32,
  bytesToHex,
  concat,
  domain,
  hashWords,
  hexToBytes,
  keccak,
  randomSalt,
  utf8,
} from "./bytes.ts";
import {
  type CompiledPolicyBundle,
  type SpendState,
  DAY_SECONDS,
  MerkleTree,
  allowlistKey,
  allowlistLeaf,
  aspLeaf,
  hashPolicy,
  hashSpend,
  verifyMerkle,
} from "./policy.ts";

export const PAYMENT_DOMAIN = domain("private-agent-mandate/payment/v1");
export const NULLIFIER_DOMAIN = domain("private-agent-mandate/nullifier/v1");

export interface KeystoreState {
  epoch: bigint;
  nonce: bigint;
  root: Hex;
  revoked: boolean;
}

export interface MandateContext {
  chainId: bigint;
  vault: Hex;
  mandateId: Hex;
  bundle: CompiledPolicyBundle;
  allowlistTree: MerkleTree;
  aspTree: MerkleTree;
  /**
   * Whether the vault accepts the policy's ASP root, as read from `aspRootValid(policy.aspRoot)`:
   * published by the ASP publisher no more than ASP_ROOT_MAX_AGE ago. A later republish does not
   * invalidate it.
   */
  aspRootValid: boolean;
  /** True while the mandate is paused by the owner or guardian. */
  paused?: boolean;
  keystore: KeystoreState;
  spend: SpendState;
  balance: bigint;
  usedNullifiers: Set<string>;
}

export interface PaymentRequest {
  recipient: Hex;
  recipientMetaId: Hex;
  amount: bigint;
  paymentNonce: Hex;
}

export interface PaymentWitness {
  policy: CompiledPolicyBundle["policy"];
  previousSpend: SpendState;
  nextSpendSalt: Hex;
  recipientMetaId: Hex;
  allowlistProof: Hex[];
  allowlistIndex: number;
  aspProof: Hex[];
  aspIndex: number;
  recipient: Hex;
  amount: bigint;
  paymentNonce: Hex;
  keystoreEpoch: bigint;
  keystoreNonce: bigint;
  keystoreRoot: Hex;
  agentSignature: Hex;
}

export type RefusalReason =
  | "MANDATE_REVOKED"
  | "MANDATE_PAUSED"
  | "MANDATE_EXPIRED"
  | "ZERO_AMOUNT"
  | "OVER_PER_TX_CAP"
  | "OVER_DAILY_CAP"
  | "OVER_EPOCH_CAP"
  | "RECIPIENT_NOT_ALLOWLISTED"
  | "STALE_ASP_ROOT"
  | "RECIPIENT_NOT_INNOCENT"
  | "NULLIFIER_USED"
  | "INSUFFICIENT_BALANCE";

export function computeNullifier(mandateId: Hex, epoch: bigint, paymentNonce: Hex): Hex {
  return hashWords([NULLIFIER_DOMAIN, mandateId, epoch, paymentNonce]);
}

export function nextSpend(ctx: MandateContext, amount: bigint, now: bigint, salt: Hex): SpendState {
  const today = now / DAY_SECONDS;
  const prev = ctx.spend;
  const spentToday = prev.day === today ? prev.spentToday : 0n;
  const spentEpoch = prev.epoch === ctx.keystore.epoch ? prev.spentEpoch : 0n;
  return { epoch: ctx.keystore.epoch, day: today, spentToday: spentToday + amount, spentEpoch: spentEpoch + amount, salt };
}

/** Local policy check. Returns null when the payment is within the mandate, otherwise the refusal reason. */
export function checkPayment(ctx: MandateContext, req: PaymentRequest, now: bigint): RefusalReason | null {
  const p = ctx.bundle.policy;
  if (ctx.keystore.revoked) return "MANDATE_REVOKED";
  if (ctx.paused === true) return "MANDATE_PAUSED";
  if (now > p.expiry) return "MANDATE_EXPIRED";
  if (req.amount === 0n) return "ZERO_AMOUNT";
  if (req.amount > p.perTxCap) return "OVER_PER_TX_CAP";
  const today = now / DAY_SECONDS;
  const spentToday = ctx.spend.day === today ? ctx.spend.spentToday : 0n;
  const spentEpoch = ctx.spend.epoch === ctx.keystore.epoch ? ctx.spend.spentEpoch : 0n;
  if (spentToday + req.amount > p.dailyCap) return "OVER_DAILY_CAP";
  if (spentEpoch + req.amount > p.epochCap) return "OVER_EPOCH_CAP";
  const idx = ctx.bundle.allowlistIndex[allowlistKey(req.recipientMetaId, req.recipient)];
  if (idx === undefined) return "RECIPIENT_NOT_ALLOWLISTED";
  const leaf = allowlistLeaf(req.recipientMetaId, req.recipient);
  if (!verifyMerkle(p.allowlistRoot, leaf, idx, ctx.allowlistTree.proof(idx))) {
    return "RECIPIENT_NOT_ALLOWLISTED";
  }
  if (!ctx.aspRootValid || ctx.aspTree.root.toLowerCase() !== p.aspRoot.toLowerCase()) return "STALE_ASP_ROOT";
  const aspIdx = ctx.aspTree.leaves.findIndex((l) => l.toLowerCase() === aspLeaf(req.recipientMetaId).toLowerCase());
  if (aspIdx < 0) return "RECIPIENT_NOT_INNOCENT";
  const nullifier = computeNullifier(ctx.mandateId, ctx.keystore.epoch, req.paymentNonce);
  if (ctx.usedNullifiers.has(nullifier.toLowerCase())) return "NULLIFIER_USED";
  if (req.amount > ctx.balance) return "INSUFFICIENT_BALANCE";
  return null;
}

export function paymentDigest(
  ctx: MandateContext,
  w: Omit<PaymentWitness, "agentSignature">,
  nullifier: Hex,
  nextAcc: Hex,
): Hex {
  assertAddress(ctx.vault, "vault");
  return hashWords([
    PAYMENT_DOMAIN,
    ctx.chainId,
    ctx.vault,
    ctx.mandateId,
    w.recipient,
    w.recipientMetaId,
    w.amount,
    nullifier,
    nextAcc,
    w.keystoreEpoch,
    w.keystoreNonce,
    w.keystoreRoot,
  ]);
}

/**
 * Hash the agent key signs: EIP-191 version 0x00 ("data with intended validator"),
 * keccak256(0x19 || 0x00 || vault || digest). A generic personal_sign (0x45) or EIP-712 (0x01)
 * signature from the same key can never match it.
 */
export function signedPaymentHash(vault: Hex, digest: Hex): Uint8Array {
  assertAddress(vault, "vault");
  assertHex32(digest, "digest");
  return keccak(concat([new Uint8Array([0x19, 0x00]), hexToBytes(vault), hexToBytes(digest)]));
}

/** Legacy EIP-191 personal-message hash. Rejected by the vault; kept for negative tests. */
export function personalMessageHash(digest: Hex): Uint8Array {
  return keccak(concat([utf8("\x19Ethereum Signed Message:\n32"), hexToBytes(digest)]));
}

/** Signs a payment digest for `vault`; returns 65-byte r||s||v with low-s and v in {27, 28}. */
export function signDigest(privateKey: Uint8Array, digest: Hex, vault: Hex): Hex {
  const msg = signedPaymentHash(vault, digest);
  const sig = secp256k1.sign(msg, privateKey);
  const out = new Uint8Array(65);
  out.set(sig.toCompactRawBytes(), 0);
  out[64] = sig.recovery + 27;
  return bytesToHex(out);
}

const SECP256K1_HALF_N = secp256k1.CURVE.n >> 1n;

/**
 * Recovers the signer exactly as the vault's `_recover` does: 65 bytes, low s, v strictly 27 or 28,
 * over `signedPaymentHash(vault, digest)`. Throws on anything the vault rejects.
 */
export function recoverSigner(digest: Hex, signature: Hex, vault: Hex): Hex {
  const b = hexToBytes(signature);
  if (b.length !== 65) throw new Error("bad signature length");
  const v = b[64] as number;
  if (v !== 27 && v !== 28) throw new Error("bad signature v");
  const sig = secp256k1.Signature.fromCompact(b.slice(0, 64)).addRecoveryBit(v - 27);
  if (sig.s > SECP256K1_HALF_N) throw new Error("high-s signature (malleable)");
  const pub = sig.recoverPublicKey(signedPaymentHash(vault, digest)).toRawBytes(false);
  return ("0x" + bytesToHex(keccak(pub.slice(1))).slice(26)) as Hex;
}

export class PolicyRefusal extends Error {
  readonly reason: RefusalReason;
  constructor(reason: RefusalReason) {
    super(`mandate payment refused: ${reason}`);
    this.reason = reason;
  }
}

/**
 * Builds a signed mandate witness. Refuses (throws PolicyRefusal) when the request violates the policy,
 * which is the local guard against a prompt-injected agent asking to overspend or pay a stranger.
 */
export function buildMandateWitness(
  ctx: MandateContext,
  req: PaymentRequest,
  agentPrivateKey: Uint8Array,
  now: bigint,
  nextSpendSalt: Hex = randomSalt(),
): { witness: PaymentWitness; nullifier: Hex; nextAccumulator: Hex; nextSpend: SpendState } {
  assertAddress(req.recipient, "recipient");
  assertHex32(req.recipientMetaId, "recipientMetaId");
  assertHex32(req.paymentNonce, "paymentNonce");
  const refusal = checkPayment(ctx, req, now);
  if (refusal !== null) throw new PolicyRefusal(refusal);
  const allowIdx = ctx.bundle.allowlistIndex[allowlistKey(req.recipientMetaId, req.recipient)] as number;
  const aspIdx = ctx.aspTree.leaves.findIndex((l) => l.toLowerCase() === aspLeaf(req.recipientMetaId).toLowerCase());
  const ns = nextSpend(ctx, req.amount, now, nextSpendSalt);
  const nextAcc = hashSpend(ctx.mandateId, ns);
  const nullifier = computeNullifier(ctx.mandateId, ctx.keystore.epoch, req.paymentNonce);
  const unsigned: Omit<PaymentWitness, "agentSignature"> = {
    policy: ctx.bundle.policy,
    previousSpend: ctx.spend,
    nextSpendSalt,
    recipientMetaId: req.recipientMetaId,
    allowlistProof: ctx.allowlistTree.proof(allowIdx),
    allowlistIndex: allowIdx,
    aspProof: ctx.aspTree.proof(aspIdx),
    aspIndex: aspIdx,
    recipient: req.recipient,
    amount: req.amount,
    paymentNonce: req.paymentNonce,
    keystoreEpoch: ctx.keystore.epoch,
    keystoreNonce: ctx.keystore.nonce,
    keystoreRoot: ctx.keystore.root,
  };
  const digest = paymentDigest(ctx, unsigned, nullifier, nextAcc);
  const agentSignature = signDigest(agentPrivateKey, digest, ctx.vault);
  return { witness: { ...unsigned, agentSignature }, nullifier, nextAccumulator: nextAcc, nextSpend: ns };
}

/** Applies a successful payment to the local context (spend state, balance, nullifier set). */
export function applyPayment(
  ctx: MandateContext,
  built: { nullifier: Hex; nextSpend: SpendState; witness: PaymentWitness },
): void {
  ctx.spend = built.nextSpend;
  ctx.balance -= built.witness.amount;
  ctx.usedNullifiers.add(built.nullifier.toLowerCase());
}

/** Recomputes the policy commitment of a witness opening (used by tests and watchers). */
export function witnessPolicyCommitment(w: PaymentWitness): Hex {
  return hashPolicy(w.policy);
}
