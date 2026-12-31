// EIP-8571-style keystore kill switch helpers: instant revocation and keystore-root rotation.
// These only build calldata and local state transitions; they never sign or broadcast.
import { keccak_256 } from "../vendor/hashes/sha3.js";
import { type Hex, assertAddress, assertHex32, bytesToHex, hexToBytes, word } from "./bytes.ts";
import { keystoreRoot } from "./policy.ts";
import type { KeystoreState } from "./mandateProver.ts";

function selector(sig: string): Hex {
  return bytesToHex(keccak_256(new TextEncoder().encode(sig)).slice(0, 4));
}

/** Sentinel for `withdrawMandate`: withdraw whatever balance remains at execution time. */
export const WITHDRAW_ALL = (1n << 256n) - 1n;

export const SELECTORS = {
  revokeMandate: selector("revokeMandate(bytes32)"),
  rotateKeystoreRoot: selector("rotateKeystoreRoot(bytes32,bytes32,address)"),
  withdrawMandate: selector("withdrawMandate(bytes32,address,uint256)"),
  setGuardian: selector("setGuardian(bytes32,address)"),
  pauseMandate: selector("pauseMandate(bytes32)"),
  unpauseMandate: selector("unpauseMandate(bytes32)"),
  updatePolicyCommitment: selector("updatePolicyCommitment(bytes32,bytes32)"),
} as const;

function word32(hex: string): Uint8Array {
  const b = hexToBytes(hex);
  const out = new Uint8Array(32);
  out.set(b, 32 - b.length);
  return out;
}

export interface UnsignedCall {
  to: Hex;
  data: Hex;
  value: 0n;
  /** Human-readable explanation shown to the owner before signing. */
  description: string;
}

export function revokeMandateCall(vault: Hex, mandateId: Hex): UnsignedCall {
  assertHex32(mandateId, "mandateId");
  return {
    to: vault,
    data: (SELECTORS.revokeMandate + mandateId.slice(2)) as Hex,
    value: 0n,
    description: "Permanently revoke this agent mandate and bump its keystore epoch and nonce.",
  };
}

export function rotateKeystoreRootCall(vault: Hex, mandateId: Hex, newRoot: Hex, newAgent?: Hex): UnsignedCall {
  assertHex32(mandateId, "mandateId");
  assertHex32(newRoot, "newRoot");
  const agent = newAgent ?? "0x" + "00".repeat(20);
  return {
    to: vault,
    data: (SELECTORS.rotateKeystoreRoot +
      mandateId.slice(2) +
      newRoot.slice(2) +
      bytesToHex(word32(agent)).slice(2)) as Hex,
    value: 0n,
    description: "Rotate the keystore root: every mandate witness signed before this rotation becomes invalid.",
  };
}

/** Owner call: set (or clear with the zero address) the guardian that may only pause the mandate. */
export function setGuardianCall(vault: Hex, mandateId: Hex, guardian: Hex): UnsignedCall {
  assertHex32(mandateId, "mandateId");
  return {
    to: vault,
    data: (SELECTORS.setGuardian + mandateId.slice(2) + bytesToHex(word32(guardian)).slice(2)) as Hex,
    value: 0n,
    description: "Set the guardian key that can pause this mandate. It cannot resume, withdraw or revoke.",
  };
}

/** Owner or guardian call: pause payments. */
export function pauseMandateCall(vault: Hex, mandateId: Hex): UnsignedCall {
  assertHex32(mandateId, "mandateId");
  return {
    to: vault,
    data: (SELECTORS.pauseMandate + mandateId.slice(2)) as Hex,
    value: 0n,
    description: "Pause this agent mandate. Only the owner can resume it.",
  };
}

/** Owner call: resume a paused mandate; bumps the nonce so earlier witnesses stay invalid. */
export function unpauseMandateCall(vault: Hex, mandateId: Hex): UnsignedCall {
  assertHex32(mandateId, "mandateId");
  return {
    to: vault,
    data: (SELECTORS.unpauseMandate + mandateId.slice(2)) as Hex,
    value: 0n,
    description:
      "Resume this mandate. Every witness signed before the resume becomes invalid; the epoch spend budget is kept.",
  };
}

/** Owner call: withdraw funds from a mandate (defaults to `WITHDRAW_ALL` for a safe full exit). */
export function withdrawMandateCall(
  vault: Hex,
  mandateId: Hex,
  to: Hex,
  amount: bigint = WITHDRAW_ALL,
): UnsignedCall {
  assertAddress(vault, "vault");
  assertHex32(mandateId, "mandateId");
  assertAddress(to, "to");
  if (amount <= 0n || amount > WITHDRAW_ALL) throw new Error("invalid withdraw amount");
  return {
    to: vault,
    data: (SELECTORS.withdrawMandate +
      mandateId.slice(2) +
      bytesToHex(word32(to)).slice(2) +
      bytesToHex(word(amount)).slice(2)) as Hex,
    value: 0n,
    description:
      amount === WITHDRAW_ALL
        ? "Withdraw the full remaining balance of this mandate to the owner recipient."
        : "Withdraw the specified wei amount from this mandate.",
  };
}

/** Owner call: replace the policy commitment; bumps the nonce so earlier witnesses stay invalid. */
export function updatePolicyCommitmentCall(vault: Hex, mandateId: Hex, newPolicyCommitment: Hex): UnsignedCall {
  assertHex32(mandateId, "mandateId");
  assertHex32(newPolicyCommitment, "newPolicyCommitment");
  return {
    to: vault,
    data: (SELECTORS.updatePolicyCommitment + mandateId.slice(2) + newPolicyCommitment.slice(2)) as Hex,
    value: 0n,
    description: "Replace the private policy. Every witness signed before the update becomes invalid.",
  };
}

/**
 * Local mirror of unpauseMandate(): nonce + 1, same epoch and root. The epoch is kept so a pause and
 * resume cycle never refreshes the epoch spend budget of the same agent key.
 */
export function applyUnpause(s: KeystoreState): KeystoreState {
  if (s.revoked) throw new Error("mandate revoked");
  return { epoch: s.epoch, nonce: s.nonce + 1n, root: s.root, revoked: false };
}

/** Local mirror of updatePolicyCommitment(): nonce + 1, same epoch and root. */
export function applyPolicyUpdate(s: KeystoreState): KeystoreState {
  if (s.revoked) throw new Error("mandate revoked");
  return { epoch: s.epoch, nonce: s.nonce + 1n, root: s.root, revoked: false };
}

/** Local mirror of revokeMandate(): revoked, epoch + 1, nonce + 1. */
export function applyRevoke(s: KeystoreState): KeystoreState {
  if (s.revoked) throw new Error("mandate already revoked");
  return { epoch: s.epoch + 1n, nonce: s.nonce + 1n, root: s.root, revoked: true };
}

/** Local mirror of rotateKeystoreRoot(): new root, epoch + 1, nonce + 1. */
export function applyRotation(s: KeystoreState, agent: Hex, salt: Hex): KeystoreState {
  if (s.revoked) throw new Error("mandate revoked");
  const epoch = s.epoch + 1n;
  const nonce = s.nonce + 1n;
  return { epoch, nonce, root: keystoreRoot(agent, epoch, nonce, salt), revoked: false };
}

/** True when a witness was produced for the current, non-revoked keystore state. */
export function witnessIsCurrent(
  s: KeystoreState,
  w: { keystoreEpoch: bigint; keystoreNonce: bigint; keystoreRoot: Hex },
): boolean {
  return (
    !s.revoked &&
    w.keystoreEpoch === s.epoch &&
    w.keystoreNonce === s.nonce &&
    w.keystoreRoot.toLowerCase() === s.root.toLowerCase()
  );
}
