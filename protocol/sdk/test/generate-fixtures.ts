// Writes cross-language fixtures so the Foundry suite can check that the TypeScript SDK and the
// Solidity vault compute identical commitments, Merkle roots, nullifiers and signatures.
import { writeFileSync, mkdirSync } from "node:fs";
import { secp256k1 } from "../vendor/curves/secp256k1.js";
import { keccakHex, utf8, type Hex } from "../src/bytes.ts";
import { MerkleTree, buildAspTree, compilePolicy, hashSpend, keystoreRoot, metaAddressId } from "../src/policy.ts";
import { type MandateContext, buildMandateWitness, paymentDigest } from "../src/mandateProver.ts";

const NOW = 1_800_000_000n;
const meta = (tag: string): string =>
  "st:eth:0x02" + keccakHex(utf8("spend" + tag)).slice(2) + "03" + keccakHex(utf8("view" + tag)).slice(2);
const agentKey = new Uint8Array(32).fill(7);
const agentAddr = ("0x" + keccakHex(secp256k1.getPublicKey(agentKey, false).slice(1)).slice(26)) as Hex;
const ids = ["A", "B", "C"].map((t) => metaAddressId(meta(t)));
const aspTree = buildAspTree(ids);
const bundle = compilePolicy(
  {
    perTxCapWei: 10n ** 18n,
    dailyCapWei: 25n * 10n ** 17n,
    epochCapWei: 4n * 10n ** 18n,
    allowlist: [
      { stealthMetaAddress: meta("A"), recipient: "0x000000000000000000000000000000000000cafe" as Hex },
      { stealthMetaAddress: meta("B"), recipient: "0x000000000000000000000000000000000000beef" as Hex },
    ],
    expiry: NOW + 30n * 86_400n,
    aspRoot: aspTree.root,
  },
  ("0x" + "11".repeat(32)) as Hex,
);
const vault = (process.env.VAULT_ADDRESS ?? "0x0000000000000000000000000000000000001234") as Hex;
const mandateId = (process.env.MANDATE_ID ?? keccakHex(utf8("mandate"))) as Hex;
const spendSalt = ("0x" + "22".repeat(32)) as Hex;
const spend = { epoch: 1n, day: NOW / 86_400n, spentToday: 0n, spentEpoch: 0n, salt: spendSalt };
const ksRoot = ("0x" + "55".repeat(32)) as Hex;
const ctx: MandateContext = {
  chainId: BigInt(process.env.CHAIN_ID ?? "31337"),
  vault,
  mandateId,
  bundle,
  allowlistTree: new MerkleTree(bundle.allowlistLeaves),
  aspTree,
  aspRootValid: true,
  keystore: { epoch: 1n, nonce: 0n, root: ksRoot, revoked: false },
  spend,
  balance: 10n * 10n ** 18n,
  usedNullifiers: new Set(),
};
const recipient = "0x000000000000000000000000000000000000beef" as Hex;
const built = buildMandateWitness(
  ctx,
  { recipient, recipientMetaId: ids[1] as Hex, amount: 5n * 10n ** 17n, paymentNonce: keccakHex(utf8("fixture-1")) },
  agentKey,
  NOW,
  ("0x" + "66".repeat(32)) as Hex,
);
const out = {
  agent: agentAddr,
  now: NOW.toString(),
  metaIds: ids,
  policyCommitment: bundle.policyCommitment,
  allowlistRoot: bundle.policy.allowlistRoot,
  aspRoot: aspTree.root,
  initialSpendAccumulator: hashSpend(mandateId, spend),
  keystoreRoot: ksRoot,
  derivedKeystoreRoot: keystoreRoot(agentAddr, 1n, 0n, ("0x" + "33".repeat(32)) as Hex),
  recipient,
  amount: built.witness.amount.toString(),
  paymentNonce: built.witness.paymentNonce,
  nullifier: built.nullifier,
  nextAccumulator: built.nextAccumulator,
  digest: paymentDigest(ctx, built.witness, built.nullifier, built.nextAccumulator),
  signature: built.witness.agentSignature,
  allowlistProof: built.witness.allowlistProof,
  allowlistIndex: built.witness.allowlistIndex,
  aspProof: built.witness.aspProof,
  aspIndex: built.witness.aspIndex,
  expiry: bundle.policy.expiry.toString(),
};
mkdirSync("test/fixtures", { recursive: true });
writeFileSync("test/fixtures/sdk-vectors.json", JSON.stringify(out, null, 2) + "\n");
console.log("wrote test/fixtures/sdk-vectors.json");
