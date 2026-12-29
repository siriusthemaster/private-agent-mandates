// Pure gate: a stealth meta-address, receive address or commitment may be shown only when the
// chain id and the deployment (vault address plus code hash) match a pinned, locally supplied config.
// No I/O: the observed values are passed in by the caller, so this never makes an outbound call.
import type { Hex } from "./bytes.ts";

export interface PinnedDeployment {
  chainId: bigint;
  vault: Hex;
  /** keccak256 of the deployed runtime code, pinned at release time. */
  codeHash: Hex;
}

export interface ObservedDeployment {
  chainId: bigint | null;
  vault: Hex | null;
  codeHash: Hex | null;
}

export type ConfigIssue = "NO_PIN" | "CHAIN_UNVERIFIED" | "CHAIN_MISMATCH" | "VAULT_MISMATCH" | "CODEHASH_MISMATCH";

const lc = (x: string | null): string | null => (x === null ? null : x.toLowerCase());

export function verifyDeployment(pin: PinnedDeployment | null, seen: ObservedDeployment): ConfigIssue[] {
  if (pin === null) return ["NO_PIN"];
  const issues: ConfigIssue[] = [];
  if (seen.chainId === null) issues.push("CHAIN_UNVERIFIED");
  else if (seen.chainId !== pin.chainId) issues.push("CHAIN_MISMATCH");
  if (lc(seen.vault) !== lc(pin.vault)) issues.push("VAULT_MISMATCH");
  if (lc(seen.codeHash) !== lc(pin.codeHash)) issues.push("CODEHASH_MISMATCH");
  return issues;
}

/** Returns the value to display, or null (show nothing) unless the deployment config is fully verified. */
export function showIfVerified<T>(pin: PinnedDeployment | null, seen: ObservedDeployment, value: T): T | null {
  return verifyDeployment(pin, seen).length === 0 ? value : null;
}
