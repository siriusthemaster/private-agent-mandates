import { test } from "node:test";
import assert from "node:assert/strict";
import { secp256k1 } from "../vendor/curves/secp256k1.js";
import { keccakHex, utf8, type Hex } from "../src/bytes.ts";
import { MerkleTree, buildAspTree, compilePolicy, keystoreRoot, metaAddressId } from "../src/policy.ts";
import { type MandateContext, buildMandateWitness } from "../src/mandateProver.ts";
import { applyRevoke, applyRotation, revokeMandateCall, rotateKeystoreRootCall } from "../src/killSwitch.ts";

// Rule adopted from z0r0z/tacit PR #494: code that derives or shows a stealth meta-address or a
// mandate commitment needs a unit test that fetch, storage, IndexedDB, WebSocket and clipboard see
// 0 outbound calls and 0 writes.

type Spy = { calls: string[]; restore: () => void };

function installSpies(): Spy {
  const calls: string[] = [];
  const g = globalThis as Record<string, unknown>;
  const saved = new Map<string, PropertyDescriptor | undefined>();
  const spy = (name: string, value: unknown) => {
    saved.set(name, Object.getOwnPropertyDescriptor(g, name));
    Object.defineProperty(g, name, { value, configurable: true, writable: true });
  };
  spy("fetch", async (...a: unknown[]) => {
    calls.push("fetch:" + String(a[0]));
    throw new Error("fetch blocked");
  });
  spy("XMLHttpRequest", class { constructor() { calls.push("xhr"); } });
  spy("WebSocket", class { constructor() { calls.push("websocket"); } });
  spy("indexedDB", {
    open: () => { calls.push("indexedDB.open"); return {}; },
    deleteDatabase: () => { calls.push("indexedDB.delete"); return {}; },
  });
  const storage = () => ({
    getItem: (k: string) => { calls.push("storage.get:" + k); return null; },
    setItem: (k: string) => { calls.push("storage.set:" + k); },
    removeItem: (k: string) => { calls.push("storage.remove:" + k); },
    clear: () => { calls.push("storage.clear"); },
  });
  spy("localStorage", storage());
  spy("sessionStorage", storage());
  spy("navigator", {
    clipboard: {
      writeText: async () => { calls.push("clipboard.write"); },
      readText: async () => { calls.push("clipboard.read"); return ""; },
    },
    sendBeacon: () => { calls.push("beacon"); return true; },
  });
  return {
    calls,
    restore: () => {
      for (const [k, d] of saved) {
        if (d) Object.defineProperty(g, k, d);
        else delete g[k];
      }
    },
  };
}

const meta = (tag: string): string =>
  "st:eth:0x02" + keccakHex(utf8("spend" + tag)).slice(2) + "03" + keccakHex(utf8("view" + tag)).slice(2);

test("policy compilation, witness building and kill-switch calldata make 0 outbound calls and 0 writes", () => {
  const NOW = 1_800_000_000n;
  const agentKey = new Uint8Array(32).fill(7);
  const agentAddr = ("0x" + keccakHex(secp256k1.getPublicKey(agentKey, false).slice(1)).slice(26)) as Hex;
  const spies = installSpies();
  try {
    const aspTree = buildAspTree([metaAddressId(meta("A")), metaAddressId(meta("B"))]);
    const bundle = compilePolicy({
      dailyCapUsd: "8000",
      perTxCapUsd: "3200",
      ethUsdPrice: "3200",
      allowlist: [
        { stealthMetaAddress: meta("A"), recipient: "0x000000000000000000000000000000000000beef" },
        { stealthMetaAddress: meta("B"), recipient: "0x000000000000000000000000000000000000cafe" },
      ],
      expiry: NOW + 86_400n,
      epochCapUsd: "16000",
      aspRoot: aspTree.root,
    });
    const ctx: MandateContext = {
      chainId: 1n,
      vault: "0x0000000000000000000000000000000000001234",
      mandateId: keccakHex(utf8("m")),
      bundle,
      allowlistTree: new MerkleTree(bundle.allowlistLeaves),
      aspTree,
      aspRootValid: true,
      keystore: { epoch: 1n, nonce: 0n, root: keystoreRoot(agentAddr, 1n, 0n, keccakHex(utf8("s"))), revoked: false },
      spend: { epoch: 1n, day: NOW / 86_400n, spentToday: 0n, spentEpoch: 0n, salt: keccakHex(utf8("z")) },
      balance: 10n ** 18n,
      usedNullifiers: new Set(),
    };
    const built = buildMandateWitness(
      ctx,
      { recipient: "0x000000000000000000000000000000000000beef", recipientMetaId: metaAddressId(meta("A")), amount: 1n, paymentNonce: keccakHex(utf8("n")) },
      agentKey,
      NOW,
    );
    assert.equal(built.witness.allowlistProof.length, 16);
    revokeMandateCall(ctx.vault, ctx.mandateId);
    rotateKeystoreRootCall(ctx.vault, ctx.mandateId, keccakHex(utf8("root2")));
    applyRotation(ctx.keystore, agentAddr, keccakHex(utf8("s2")));
    applyRevoke(ctx.keystore);
  } finally {
    spies.restore();
  }
  assert.deepEqual(spies.calls, []);
});
