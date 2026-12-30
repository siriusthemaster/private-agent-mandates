import { test } from "node:test";
import assert from "node:assert/strict";
import { keccakHex, utf8, type Hex } from "../src/bytes.ts";
import { MerkleTree, buildAspTree, compilePolicy, hashPolicy, metaAddressId } from "../src/policy.ts";
import { type PinnedDeployment, showIfVerified, verifyDeployment } from "../src/addressGate.ts";
import { type KeyValueStore, load, save, spendAllowed } from "../src/mandateStore.ts";

type Spy = { calls: string[]; restore: () => void };

function installSpies(): Spy {
  const calls: string[] = [];
  const g = globalThis as Record<string, unknown>;
  const saved = new Map<string, PropertyDescriptor | undefined>();
  const spy = (name: string, value: unknown) => {
    saved.set(name, Object.getOwnPropertyDescriptor(g, name));
    Object.defineProperty(g, name, { value, configurable: true, writable: true });
  };
  spy("fetch", async (...a: unknown[]) => { calls.push("fetch:" + String(a[0])); throw new Error("blocked"); });
  spy("XMLHttpRequest", class { constructor() { calls.push("xhr"); } });
  spy("WebSocket", class { constructor() { calls.push("websocket"); } });
  spy("indexedDB", { open: () => { calls.push("indexedDB.open"); return {}; } });
  const storage = () => ({
    getItem: (k: string) => { calls.push("storage.get:" + k); return null; },
    setItem: (k: string) => { calls.push("storage.set:" + k); },
    removeItem: (k: string) => { calls.push("storage.remove:" + k); },
    clear: () => { calls.push("storage.clear"); },
  });
  spy("localStorage", storage());
  spy("sessionStorage", storage());
  spy("navigator", {
    clipboard: { writeText: async () => { calls.push("clipboard.write"); }, readText: async () => { calls.push("clipboard.read"); return ""; } },
    sendBeacon: () => { calls.push("beacon"); return true; },
  });
  return { calls, restore: () => { for (const [k, d] of saved) { if (d) Object.defineProperty(g, k, d); else delete g[k]; } } };
}

const meta = (t: string) => "st:eth:0x02" + keccakHex(utf8("spend" + t)).slice(2) + "03" + keccakHex(utf8("view" + t)).slice(2);
const PIN: PinnedDeployment = { chainId: 31337n, vault: "0x0000000000000000000000000000000000001234", codeHash: keccakHex(utf8("code")) };
const GOOD = { chainId: 31337n, vault: PIN.vault, codeHash: PIN.codeHash };
const mid = keccakHex(utf8("mandate-1"));
const memStore = (): KeyValueStore & { writes: number } => {
  const m = new Map<string, string>();
  return { writes: 0, get: (k) => m.get(k) ?? null, set(k, v) { this.writes++; m.set(k, v); } };
};

test("deriving a meta-address id, policy commitment and gated display makes 0 outbound calls and 0 global writes", () => {
  const spies = installSpies();
  let shown: string | null = null;
  try {
    const A = meta("A");
    const id = metaAddressId(A);
    const asp = buildAspTree([id]);
    const bundle = compilePolicy({ dailyCapUsd: "10", perTxCapUsd: "5", epochCapUsd: "50", ethUsdPrice: "3200", allowlist: [{ stealthMetaAddress: A, recipient: "0x00000000000000000000000000000000000000a1" }], expiry: 1_900_000_000n, aspRoot: asp.root });
    const commitment = hashPolicy(bundle.policy);
    new MerkleTree(bundle.allowlistLeaves);
    shown = showIfVerified(PIN, GOOD, A);
    assert.match(commitment, /^0x[0-9a-f]{64}$/);
  } finally {
    spies.restore();
  }
  assert.equal(shown, meta("A"));
  assert.deepEqual(spies.calls, []);
});

test("snapshot save and load use only the injected store: 0 global I/O", () => {
  const spies = installSpies();
  try {
    const s = memStore();
    save(s, { v: 1, mandateId: mid, epoch: "1", nonce: "0", revoked: false, applied: [], pending: [] });
    assert.equal(load(s, mid)?.epoch, "1");
  } finally {
    spies.restore();
  }
  assert.deepEqual(spies.calls, []);
});

test("unverified config shows nothing: no pin, missing chain, wrong chain, wrong vault, wrong code hash", () => {
  const A = meta("A");
  const cases: [string, PinnedDeployment | null, Parameters<typeof verifyDeployment>[1], string][] = [
    ["no pin", null, GOOD, "NO_PIN"],
    ["chain not read", PIN, { ...GOOD, chainId: null }, "CHAIN_UNVERIFIED"],
    ["wrong chain", PIN, { ...GOOD, chainId: 1n }, "CHAIN_MISMATCH"],
    ["wrong vault", PIN, { ...GOOD, vault: "0x00000000000000000000000000000000000000ff" as Hex }, "VAULT_MISMATCH"],
    ["vault missing", PIN, { ...GOOD, vault: null }, "VAULT_MISMATCH"],
    ["wrong code hash", PIN, { ...GOOD, codeHash: keccakHex(utf8("evil")) }, "CODEHASH_MISMATCH"],
    ["code hash missing", PIN, { ...GOOD, codeHash: null }, "CODEHASH_MISMATCH"],
  ];
  for (const [name, pin, seen, issue] of cases) {
    assert.ok(verifyDeployment(pin, seen).includes(issue as never), name);
    assert.equal(showIfVerified(pin, seen, A), null, name + ": must show nothing");
  }
  assert.deepEqual(verifyDeployment(PIN, { ...GOOD, vault: PIN.vault.toUpperCase().replace("0X", "0x") as Hex }), []);
  assert.equal(showIfVerified(PIN, GOOD, A), A);
});

test("kill switch: after revoke every spend attempt is rejected, a stale snapshot cannot un-revoke or move epoch back", () => {
  const s = memStore();
  const n = (i: number) => keccakHex(utf8("n" + i));
  save(s, { v: 1, mandateId: mid, epoch: "2", nonce: "5", revoked: false, applied: [], pending: [] });
  assert.equal(spendAllowed(s, mid, n(0)), "OK");
  save(s, { v: 1, mandateId: mid, epoch: "3", nonce: "6", revoked: true, applied: [], pending: [] });
  for (let i = 0; i < 50; i++) assert.equal(spendAllowed(s, mid, n(i)), "MANDATE_REVOKED");
  // an older tab or restored backup writes a pre-revoke snapshot
  const merged = save(s, { v: 1, mandateId: mid, epoch: "1", nonce: "0", revoked: false, applied: [], pending: [] });
  assert.equal(merged.revoked, true);
  assert.equal(merged.epoch, "3");
  assert.equal(merged.nonce, "6");
  assert.equal(spendAllowed(s, mid, n(99)), "MANDATE_REVOKED");
  assert.equal(spendAllowed(s, keccakHex(utf8("other")), n(1)), "NO_MANDATE");
});

test("reload persistence: revoked state survives a fresh load and leaves no phantom pending rows", () => {
  const s = memStore();
  const n1 = keccakHex(utf8("a")), n2 = keccakHex(utf8("b")), n3 = keccakHex(utf8("c"));
  save(s, { v: 1, mandateId: mid, epoch: "1", nonce: "0", revoked: false, applied: [], pending: [{ nullifier: n1, amount: "5", state: "pending" }, { nullifier: n2, amount: "6", state: "pending" }] });
  // n1 resolves as applied: it must leave pending
  const afterApply = save(s, { v: 1, mandateId: mid, epoch: "1", nonce: "0", revoked: false, applied: [n1], pending: [] });
  assert.deepEqual(afterApply.pending.map((p) => p.nullifier), [n2]);
  assert.equal(spendAllowed(s, mid, n1), "NULLIFIER_USED");
  // duplicate pending write for an applied nullifier does not resurrect it
  const dup = save(s, { v: 1, mandateId: mid, epoch: "1", nonce: "0", revoked: false, applied: [], pending: [{ nullifier: n1, amount: "5", state: "pending" }] });
  assert.deepEqual(dup.pending.map((p) => p.nullifier), [n2]);
  // revoke: pending rows are cleared and stay cleared across reload, even if a stale tab re-adds one
  save(s, { v: 1, mandateId: mid, epoch: "2", nonce: "1", revoked: true, applied: [], pending: [] });
  save(s, { v: 1, mandateId: mid, epoch: "1", nonce: "0", revoked: false, applied: [], pending: [{ nullifier: n3, amount: "9", state: "pending" }] });
  const reloaded = load(s, mid);
  assert.equal(reloaded?.revoked, true);
  assert.deepEqual(reloaded?.pending, []);
  assert.deepEqual(reloaded?.applied, [n1.toLowerCase()]);
});
