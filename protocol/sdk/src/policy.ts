// Compiles human-readable agent policies into private commitments and fixed-depth Merkle trees.
// Pure local computation: no network, storage or clipboard access.
import {
  type Hex,
  assertAddress,
  assertHex32,
  concat,
  domain,
  hashWords,
  hexToBytes,
  keccak,
  keccakHex,
  randomSalt,
} from "./bytes.ts";

export const TREE_DEPTH = 16;
export const POLICY_DOMAIN = domain("private-agent-mandate/policy/v1");
export const SPEND_DOMAIN = domain("private-agent-mandate/spend/v1");
export const ALLOWLIST_LEAF_DOMAIN = domain("private-agent-mandate/allowlist-leaf/v2");
export const ASP_LEAF_DOMAIN = domain("private-agent-mandate/asp-leaf/v1");
export const KEYSTORE_ROOT_DOMAIN = domain("private-agent-mandate/keystore-root/v1");
export const DAY_SECONDS = 86_400n;

/** Human-readable policy written by the institution or power user. */
export interface AgentPolicyInput {
  /** Per-transaction cap. Give exactly one of perTxCapWei / perTxCapUsd. */
  perTxCapWei?: bigint;
  perTxCapUsd?: string;
  /**
   * Daily cap per UTC calendar day (block.timestamp / 86400), not a rolling 24 hour window: up to
   * 2 x dailyCap can be spent within seconds across midnight. Give exactly one of dailyCapWei / dailyCapUsd.
   */
  dailyCapWei?: bigint;
  dailyCapUsd?: string;
  /** Optional cap per keystore epoch (between kill-switch rotations). Defaults to no extra limit (2^128-1). */
  epochCapWei?: bigint;
  /** ETH price in USD used only locally to convert USD caps, e.g. "3200.50". */
  ethUsdPrice?: string;
  /**
   * Allowlisted payees. Each entry pairs a recipient stealth meta-address (hex, e.g. ERC-5564
   * st:eth:0x... or raw 66-byte form) with the exact payee address the vault may pay for it. The vault
   * checks the pair, so the agent cannot pick the payee address. For stealth payments, list each
   * stealth address the owner derived for that meta-address (one entry per address).
   */
  allowlist: AllowlistEntry[];
  /** Unix seconds. */
  expiry: number | bigint;
  /** ASP Proof-of-Innocence root the policy is bound to. */
  aspRoot: Hex;
}

export interface AllowlistEntry {
  stealthMetaAddress: string;
  recipient: Hex;
}

export interface CompiledPolicy {
  perTxCap: bigint;
  dailyCap: bigint;
  epochCap: bigint;
  allowlistRoot: Hex;
  aspRoot: Hex;
  expiry: bigint;
  salt: Hex;
}

export interface CompiledPolicyBundle {
  policy: CompiledPolicy;
  policyCommitment: Hex;
  /** allowlistKey(meta-address id, payee) -> index in the allowlist tree */
  allowlistIndex: Record<string, number>;
  allowlistLeaves: Hex[];
}

const SCHEME_PREFIX = /^st:eth:/i;

/** Normalizes a stealth meta-address and returns its id = keccak256(raw bytes). */
export function metaAddressId(meta: string): Hex {
  let m = meta.trim();
  if (SCHEME_PREFIX.test(m)) m = m.slice(7);
  const b = hexToBytes(m);
  if (b.length !== 66 && b.length !== 67) {
    throw new Error("stealth meta-address must be 66 bytes (scheme 1) or 67 bytes (scheme 3)");
  }
  return keccakHex(b);
}

function parseDecimal(s: string, decimals: number): bigint {
  if (!/^\d+(\.\d+)?$/.test(s)) throw new Error(`bad decimal: ${s}`);
  const parts = s.split(".");
  const whole = parts[0] ?? "0";
  const fracRaw = parts[1] ?? "";
  if (fracRaw.length > decimals) throw new Error("too many decimal places");
  const frac = fracRaw.padEnd(decimals, "0");
  return BigInt(whole) * 10n ** BigInt(decimals) + BigInt(frac === "" ? "0" : frac);
}

/** Converts a USD amount to wei using a locally supplied ETH/USD price (8 decimals of price precision). */
export function usdToWei(usd: string, ethUsdPrice: string): bigint {
  const usd8 = parseDecimal(usd, 8);
  const price8 = parseDecimal(ethUsdPrice, 8);
  if (price8 === 0n) throw new Error("price must be positive");
  return (usd8 * 10n ** 18n) / price8;
}

function resolveCap(wei: bigint | undefined, usd: string | undefined, price: string | undefined, name: string): bigint {
  if ((wei === undefined) === (usd === undefined)) throw new Error(`${name}: give exactly one of wei or USD`);
  if (wei !== undefined) {
    if (wei < 0n) throw new Error(`${name} negative`);
    return wei;
  }
  if (price === undefined) throw new Error(`${name}: USD cap needs ethUsdPrice`);
  return usdToWei(usd as string, price);
}

// ---------------------------------------------------------------- Merkle tree (depth 16, zero-padded)
const ZERO_LEAF = new Uint8Array(32);

function zeros(): Uint8Array[] {
  const z: Uint8Array[] = [ZERO_LEAF];
  for (let i = 0; i < TREE_DEPTH; i++) z.push(keccak(concat([z[i] as Uint8Array, z[i] as Uint8Array])));
  return z;
}

export class MerkleTree {
  readonly leaves: Hex[];
  private levels: Uint8Array[][];

  constructor(leaves: Hex[]) {
    if (leaves.length > 1 << TREE_DEPTH) throw new Error("too many leaves");
    this.leaves = leaves.slice();
    const z = zeros();
    const levels: Uint8Array[][] = [leaves.map((l) => hexToBytes(l))];
    for (let level = 0; level < TREE_DEPTH; level++) {
      const prev = levels[level] as Uint8Array[];
      const next: Uint8Array[] = [];
      for (let i = 0; i < Math.ceil(prev.length / 2); i++) {
        const l = prev[2 * i] as Uint8Array;
        const r = prev[2 * i + 1] ?? (z[level] as Uint8Array);
        next.push(keccak(concat([l, r])));
      }
      levels.push(next);
    }
    this.levels = levels;
  }

  get root(): Hex {
    const top = this.levels[TREE_DEPTH] as Uint8Array[];
    if (top.length === 0) {
      const z = zeros();
      return ("0x" + Array.from(z[TREE_DEPTH] as Uint8Array, (x) => x.toString(16).padStart(2, "0")).join("")) as Hex;
    }
    const t = top[0] as Uint8Array;
    return ("0x" + Array.from(t, (x) => x.toString(16).padStart(2, "0")).join("")) as Hex;
  }

  proof(index: number): Hex[] {
    if (index < 0 || index >= 1 << TREE_DEPTH) throw new Error("index out of range");
    const z = zeros();
    const out: Hex[] = [];
    let idx = index;
    for (let level = 0; level < TREE_DEPTH; level++) {
      const sib = idx ^ 1;
      const lv = this.levels[level] as Uint8Array[];
      const node = sib < lv.length ? (lv[sib] as Uint8Array) : (z[level] as Uint8Array);
      out.push(("0x" + Array.from(node, (x) => x.toString(16).padStart(2, "0")).join("")) as Hex);
      idx >>= 1;
    }
    return out;
  }
}

export function verifyMerkle(root: Hex, leaf: Hex, index: number, proof: Hex[]): boolean {
  if (proof.length !== TREE_DEPTH || index < 0 || index >= 1 << TREE_DEPTH) return false;
  let computed = hexToBytes(leaf);
  for (let i = 0; i < TREE_DEPTH; i++) {
    const sib = hexToBytes(proof[i] as string);
    computed = (index >> i) & 1 ? keccak(concat([sib, computed])) : keccak(concat([computed, sib]));
  }
  return ("0x" + Array.from(computed, (x) => x.toString(16).padStart(2, "0")).join("")) === root.toLowerCase();
}

export function allowlistLeaf(metaId: Hex, recipient: Hex): Hex {
  assertAddress(recipient, "recipient");
  return hashWords([ALLOWLIST_LEAF_DOMAIN, metaId, recipient]);
}

/** Lookup key for CompiledPolicyBundle.allowlistIndex. */
export function allowlistKey(metaId: Hex, recipient: Hex): string {
  return metaId.toLowerCase() + ":" + recipient.toLowerCase();
}

export function aspLeaf(metaId: Hex): Hex {
  return hashWords([ASP_LEAF_DOMAIN, metaId]);
}

export function hashPolicy(p: CompiledPolicy): Hex {
  return hashWords([POLICY_DOMAIN, p.perTxCap, p.dailyCap, p.epochCap, p.allowlistRoot, p.aspRoot, p.expiry, p.salt]);
}

export interface SpendState {
  epoch: bigint;
  day: bigint;
  spentToday: bigint;
  spentEpoch: bigint;
  salt: Hex;
}

export function hashSpend(mandateId: Hex, s: SpendState): Hex {
  return hashWords([SPEND_DOMAIN, mandateId, s.epoch, s.day, s.spentToday, s.spentEpoch, s.salt]);
}

export function keystoreRoot(agent: string, epoch: bigint, nonce: bigint, salt: Hex): Hex {
  return hashWords([KEYSTORE_ROOT_DOMAIN, agent, epoch, nonce, salt]);
}

/** Compiles a human-readable policy into a private commitment. The salt keeps the commitment hiding. */
export function compilePolicy(input: AgentPolicyInput, salt: Hex = randomSalt()): CompiledPolicyBundle {
  assertHex32(input.aspRoot, "aspRoot");
  assertHex32(salt, "salt");
  const perTxCap = resolveCap(input.perTxCapWei, input.perTxCapUsd, input.ethUsdPrice, "perTxCap");
  const dailyCap = resolveCap(input.dailyCapWei, input.dailyCapUsd, input.ethUsdPrice, "dailyCap");
  const epochCap = input.epochCapWei ?? (1n << 128n) - 1n;
  if (perTxCap === 0n || dailyCap === 0n) throw new Error("caps must be positive");
  if (perTxCap > dailyCap) throw new Error("per-tx cap exceeds daily cap");
  // an epoch cap of 0 (or below the per-tx cap) silently yields a mandate that cannot pay
  if (epochCap <= 0n) throw new Error("epoch cap must be positive");
  if (epochCap < perTxCap) throw new Error("epoch cap is below the per-tx cap");
  if (dailyCap >= 1n << 256n || epochCap >= 1n << 256n) throw new Error("cap exceeds uint256");
  if (input.allowlist.length === 0) throw new Error("allowlist is empty");
  const pairs = input.allowlist.map((e) => {
    assertAddress(e.recipient, "allowlist recipient");
    return { id: metaAddressId(e.stealthMetaAddress), recipient: e.recipient };
  });
  const keys = pairs.map((x) => allowlistKey(x.id, x.recipient));
  if (new Set(keys).size !== keys.length) throw new Error("duplicate allowlist entry");
  const leaves = pairs.map((x) => allowlistLeaf(x.id, x.recipient));
  const tree = new MerkleTree(leaves);
  const allowlistIndex: Record<string, number> = {};
  keys.forEach((k, i) => {
    allowlistIndex[k] = i;
  });
  const policy: CompiledPolicy = {
    perTxCap,
    dailyCap,
    epochCap,
    allowlistRoot: tree.root,
    aspRoot: input.aspRoot.toLowerCase() as Hex,
    expiry: BigInt(input.expiry),
    salt,
  };
  return { policy, policyCommitment: hashPolicy(policy), allowlistIndex, allowlistLeaves: leaves };
}

/** Builds the ASP association-set tree from the meta-address ids the ASP considers innocent. */
export function buildAspTree(innocentMetaIds: Hex[]): MerkleTree {
  return new MerkleTree(innocentMetaIds.map(aspLeaf));
}
