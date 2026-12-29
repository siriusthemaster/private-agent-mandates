// Persistence model for mandate state, written against an injected store so tests can prove exactly
// what is read and written. Rules: revocation is monotonic (a snapshot can never un-revoke or move the
// epoch or nonce backward) and pending rows never outlive their resolution (no phantom pending rows).
import type { Hex } from "./bytes.ts";

export interface PendingRow {
  nullifier: Hex;
  amount: string;
  state: "pending";
}

export interface MandateSnapshot {
  v: 1;
  mandateId: Hex;
  epoch: string;
  nonce: string;
  revoked: boolean;
  /** Nullifiers whose payment was applied. */
  applied: Hex[];
  pending: PendingRow[];
}

export interface KeyValueStore {
  get(key: string): string | null;
  set(key: string, value: string): void;
}

const key = (id: Hex) => "pam/mandate/" + id.toLowerCase();

/** Drops pending rows that are applied, duplicated, or belong to a revoked mandate. */
export function normalize(s: MandateSnapshot): MandateSnapshot {
  const applied = [...new Set(s.applied.map((x) => x.toLowerCase() as Hex))];
  const seen = new Set<string>(applied);
  const pending: PendingRow[] = [];
  if (!s.revoked) {
    for (const p of s.pending) {
      const n = p.nullifier.toLowerCase();
      if (seen.has(n)) continue;
      seen.add(n);
      pending.push({ ...p, nullifier: n as Hex });
    }
  }
  return { ...s, applied, pending };
}

/** Merge two views of one mandate: revoked sticks, epoch and nonce only grow. */
export function mergeMonotonic(a: MandateSnapshot, b: MandateSnapshot): MandateSnapshot {
  if (a.mandateId.toLowerCase() !== b.mandateId.toLowerCase()) throw new Error("mandate id mismatch");
  const big = (x: string, y: string) => (BigInt(x) >= BigInt(y) ? x : y);
  return normalize({
    v: 1,
    mandateId: a.mandateId,
    epoch: big(a.epoch, b.epoch),
    nonce: big(a.nonce, b.nonce),
    revoked: a.revoked || b.revoked,
    applied: [...a.applied, ...b.applied],
    pending: [...a.pending, ...b.pending],
  });
}

export function save(store: KeyValueStore, s: MandateSnapshot): MandateSnapshot {
  const prev = load(store, s.mandateId);
  const next = prev ? mergeMonotonic(prev, s) : normalize(s);
  store.set(key(s.mandateId), JSON.stringify(next));
  return next;
}

export function load(store: KeyValueStore, mandateId: Hex): MandateSnapshot | null {
  const raw = store.get(key(mandateId));
  if (raw === null) return null;
  const s = JSON.parse(raw) as MandateSnapshot;
  if (s.v !== 1) throw new Error("unsupported snapshot version");
  return normalize(s);
}

/** A spend is allowed only if the stored mandate exists, is not revoked, and the nullifier is fresh. */
export function spendAllowed(store: KeyValueStore, mandateId: Hex, nullifier: Hex): "OK" | "MANDATE_REVOKED" | "NO_MANDATE" | "NULLIFIER_USED" {
  const s = load(store, mandateId);
  if (s === null) return "NO_MANDATE";
  if (s.revoked) return "MANDATE_REVOKED";
  if (s.applied.includes(nullifier.toLowerCase() as Hex)) return "NULLIFIER_USED";
  return "OK";
}
