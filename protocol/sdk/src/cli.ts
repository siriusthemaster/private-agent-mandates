// Minimal zero-dependency CLI for PrivateAgentMandateVault.
// Builds unsigned owner/guardian calldata, inspects on-chain state via JSON-RPC,
// and runs a full testnet lifecycle (deploy, ASP publish, register+fund, guardian,
// pay, pause, unpause, revoke, ASP expiry, withdraw-all) with strict chain-ID checks.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { secp256k1 } from "../vendor/curves/secp256k1.js";
import {
  type Hex,
  assertAddress,
  assertHex32,
  domain,
  hashWords,
  hexToBytes,
  keccakHex,
  randomSalt,
  utf8,
} from "./bytes.ts";
import {
  MerkleTree,
  allowlistLeaf,
  buildAspTree,
  compilePolicy,
  hashPolicy,
  hashSpend,
  metaAddressId,
} from "./policy.ts";
import {
  type MandateContext,
  computeNullifier,
  nextSpend,
  paymentDigest,
  signDigest,
} from "./mandateProver.ts";
import {
  WITHDRAW_ALL,
  pauseMandateCall,
  revokeMandateCall,
  rotateKeystoreRootCall,
  setGuardianCall,
  unpauseMandateCall,
  withdrawMandateCall,
} from "./killSwitch.ts";

const MANDATE_ID_DOMAIN = domain("private-agent-mandate/id/v1");
const WITNESS_TUPLE =
  "((uint256,uint256,uint256,bytes32,bytes32,uint64,bytes32),(uint64,uint64,uint256,uint256,bytes32),bytes32,bytes32,bytes32[],uint256,bytes32[],uint256,address,uint256,bytes32,uint64,uint64,bytes32,bytes)";

function parseFlags(argv: string[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i] as string;
    if (!a.startsWith("--")) continue;
    const k = a.slice(2);
    const next = argv[i + 1];
    if (next === undefined || next.startsWith("--")) {
      out[k] = "true";
    } else {
      out[k] = next;
      i++;
    }
  }
  return out;
}

function reqFlag(flags: Record<string, string>, name: string): string {
  const v = flags[name];
  if (!v || v === "true") throw new Error("missing required flag --" + name);
  return v;
}

async function rpc(url: string, method: string, params: unknown[] = []): Promise<unknown> {
  const res = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  const d = (await res.json()) as { result?: unknown; error?: { message?: string; data?: string } };
  if (d.error) throw new Error(d.error.message ?? JSON.stringify(d.error));
  return d.result;
}

function cast(args: string[]): string {
  return execFileSync("cast", args, { encoding: "utf8" }).trim();
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

function tup(items: unknown[]): string {
  return "(" + items.map((x) => (Array.isArray(x) ? "[" + x.join(",") + "]" : String(x))).join(",") + ")";
}

function printUsage(): void {
  console.log(`Usage: node src/cli.ts <command> [flags]

Commands:
  status     --rpc <url> --vault <addr> --mandate <bytes32>
  pause      --vault <addr> --mandate <bytes32>
  unpause    --vault <addr> --mandate <bytes32>
  revoke     --vault <addr> --mandate <bytes32>
  rotate     --vault <addr> --mandate <bytes32> --root <bytes32> [--agent <addr>]
  guardian   --vault <addr> --mandate <bytes32> --guardian <addr>
  withdraw   --vault <addr> --mandate <bytes32> --to <addr> [--amount <wei> | --all]
  create     --per-tx <wei> --daily <wei> --epoch <wei> --allow <meta:addr,...> --asp-root <bytes32> --expiry <unix> --owner <addr> --index <n> --agent <addr> --keystore-root <bytes32>
  cycle      --rpc <url> --expected-chain <id> [--account <keystore> | --private-key-env <ENV>] [--asp-max-age <sec>] [--fund-wei <wei>] [--anvil-warp]
`);
}

async function cmdStatus(flags: Record<string, string>): Promise<void> {
  const url = reqFlag(flags, "rpc");
  const vault = reqFlag(flags, "vault") as Hex;
  const mandateId = reqFlag(flags, "mandate") as Hex;
  assertAddress(vault, "vault");
  assertHex32(mandateId, "mandateId");
  const chainId = BigInt((await rpc(url, "eth_chainId")) as string);
  const balHex = (await rpc(url, "eth_call", [
    { to: vault, data: "0x" + keccakHex(utf8("mandateBalance(bytes32)")).slice(2, 10) + mandateId.slice(2) },
    "latest",
  ])) as string;
  const aspHex = (await rpc(url, "eth_call", [
    { to: vault, data: "0x" + keccakHex(utf8("currentAspRoot()")).slice(2, 10) },
    "latest",
  ])) as string;
  console.log(
    JSON.stringify(
      {
        chainId: chainId.toString(),
        vault,
        mandateId,
        mandateBalanceWei: BigInt(balHex).toString(),
        currentAspRoot: aspHex,
      },
      null,
      2,
    ),
  );
}

function cmdCreate(flags: Record<string, string>): void {
  const owner = reqFlag(flags, "owner") as Hex;
  const agent = reqFlag(flags, "agent") as Hex;
  const aspRoot = reqFlag(flags, "asp-root") as Hex;
  const ksRoot = reqFlag(flags, "keystore-root") as Hex;
  const expectedIndex = BigInt(reqFlag(flags, "index"));
  assertAddress(owner, "owner");
  assertAddress(agent, "agent");
  assertHex32(aspRoot, "asp-root");
  assertHex32(ksRoot, "keystore-root");

  const allow = reqFlag(flags, "allow")
    .split(",")
    .map((entry) => {
      const idx = entry.lastIndexOf(":");
      if (idx <= 0) throw new Error("allow entry must be <stealthMetaAddress>:<recipientAddress>");
      return { stealthMetaAddress: entry.slice(0, idx), recipient: entry.slice(idx + 1) as Hex };
    });

  const bundle = compilePolicy({
    perTxCapWei: BigInt(reqFlag(flags, "per-tx")),
    dailyCapWei: BigInt(reqFlag(flags, "daily")),
    epochCapWei: BigInt(reqFlag(flags, "epoch")),
    allowlist: allow,
    aspRoot,
    expiry: BigInt(reqFlag(flags, "expiry")),
  });

  const mandateId = hashWords([MANDATE_ID_DOMAIN, owner, expectedIndex]);
  const initialSpend = { epoch: 1n, day: 0n, spentToday: 0n, spentEpoch: 0n, salt: randomSalt() };
  const initialSpendAccumulator = hashSpend(mandateId, initialSpend);

  console.log(
    JSON.stringify(
      {
        mandateId,
        expectedIndex: expectedIndex.toString(),
        agent,
        policyCommitment: bundle.policyCommitment,
        initialSpendAccumulator,
        keystoreRoot: ksRoot,
        policy: {
          ...bundle.policy,
          perTxCap: bundle.policy.perTxCap.toString(),
          dailyCap: bundle.policy.dailyCap.toString(),
          epochCap: bundle.policy.epochCap.toString(),
          expiry: bundle.policy.expiry.toString(),
        },
        initialSpend: {
          ...initialSpend,
          epoch: initialSpend.epoch.toString(),
          day: initialSpend.day.toString(),
          spentToday: initialSpend.spentToday.toString(),
          spentEpoch: initialSpend.spentEpoch.toString(),
        },
      },
      null,
      2,
    ),
  );
}

async function cmdCycle(flags: Record<string, string>): Promise<void> {
  const url = reqFlag(flags, "rpc");
  const expectedChain = BigInt(reqFlag(flags, "expected-chain"));
  if (expectedChain === 1n) throw new Error("cycle refuses Ethereum mainnet (chain id 1)");

  const actualChain = BigInt((await rpc(url, "eth_chainId")) as string);
  if (actualChain !== expectedChain) {
    throw new Error(`chain id mismatch: expected ${expectedChain}, got ${actualChain}`);
  }
  if (actualChain === 1n) throw new Error("cycle refuses Ethereum mainnet (chain id 1)");

  const account = flags["account"];
  const pkEnv = flags["private-key-env"];
  if (!account && !pkEnv) {
    throw new Error("provide --account <foundry-keystore> or --private-key-env <ENV_VAR>");
  }
  const signerArgs = account
    ? ["--account", account]
    : ["--private-key", process.env[pkEnv as string] ?? ""];
  if (pkEnv && !process.env[pkEnv]) throw new Error("env var " + pkEnv + " is empty");

  const aspMaxAge = BigInt(flags["asp-max-age"] ?? "45");
  const fundWei = BigInt(flags["fund-wei"] ?? "300000000000000"); // 0.0003 ETH
  const payWei = fundWei / 3n;
  const anvilWarp = flags["anvil-warp"] === "true";

  const sender = cast(["wallet", "address", ...signerArgs]) as Hex;
  const artifactPath = resolve(import.meta.dirname, "../../out/PrivateAgentMandateVault.sol/PrivateAgentMandateVault.json");
  const artifact = JSON.parse(readFileSync(artifactPath, "utf8")) as { bytecode: { object: string } };
  const ctorArgs = cast(["abi-encode", "constructor(address,uint256)", sender, aspMaxAge.toString()]);
  const creationCode = artifact.bytecode.object + ctorArgs.slice(2);

  const sendTx = (to: string | null, data: string, valueWei = 0n): { txHash: string; contractAddress?: string; gasUsed: string } => {
    const args = ["send", "--rpc-url", url, "--json", ...signerArgs];
    if (valueWei > 0n) args.push("--value", valueWei.toString());
    if (to === null) {
      args.push("--create", data);
    } else {
      args.push(to, data);
    }
    const out = JSON.parse(cast(args)) as { transactionHash: string; contractAddress?: string; gasUsed: string; status: string };
    if (out.status !== "0x1") throw new Error("transaction reverted: " + out.transactionHash);
    return { txHash: out.transactionHash, contractAddress: out.contractAddress, gasUsed: BigInt(out.gasUsed).toString() };
  };

  const txs: Record<string, string> = {};
  const dep = sendTx(null, creationCode);
  const vault = dep.contractAddress as Hex;
  if (!vault) throw new Error("deploy returned no contractAddress");
  txs.deploy = dep.txHash;

  // Fresh disposable agent key (never holds ETH; only signs off-chain witnesses)
  const agentKeyHex = randomSalt();
  const agentKey = hexToBytes(agentKeyHex);
  const agentAddr = ("0x" + keccakHex(secp256k1.getPublicKey(agentKey, false).slice(1)).slice(26)) as Hex;
  const payee = sender; // pay back to our own test address so no test ETH is lost
  const metaStr = "st:eth:0x02" + "11".repeat(32) + "03" + "22".repeat(32);
  const metaId = metaAddressId(metaStr);

  const allowTree = new MerkleTree([allowlistLeaf(metaId, payee)]);
  const aspTree = buildAspTree([metaId]);

  txs.setAspRoot = sendTx(vault, cast(["calldata", "setAspRoot(bytes32)", aspTree.root])).txHash;

  const latest = (await rpc(url, "eth_getBlockByNumber", ["latest", false])) as { timestamp: string };
  const now = BigInt(latest.timestamp);
  const policy = {
    perTxCap: payWei,
    dailyCap: payWei * 2n,
    epochCap: fundWei,
    allowlistRoot: allowTree.root,
    aspRoot: aspTree.root,
    expiry: now + 3600n,
    salt: randomSalt(),
  };

  const mandateId = hashWords([MANDATE_ID_DOMAIN, sender, 0n]);
  let spend = { epoch: 1n, day: 0n, spentToday: 0n, spentEpoch: 0n, salt: randomSalt() };
  const ksRoot = randomSalt();

  txs.registerAndFund = sendTx(
    vault,
    cast([
      "calldata",
      "registerMandate(address,bytes32,bytes32,bytes32,uint256)",
      agentAddr,
      hashPolicy(policy),
      hashSpend(mandateId, spend),
      ksRoot,
      "0",
    ]),
    fundWei,
  ).txHash;

  txs.setGuardian = sendTx(vault, setGuardianCall(vault, mandateId, sender).data).txHash;

  const buildPayCalldata = (mId: Hex, sp: typeof spend, epoch: bigint, nonce: bigint, ts: bigint) => {
    const w = {
      policy,
      previousSpend: sp,
      nextSpendSalt: randomSalt(),
      recipientMetaId: metaId,
      allowlistProof: allowTree.proof(0),
      allowlistIndex: 0,
      aspProof: aspTree.proof(0),
      aspIndex: 0,
      recipient: payee,
      amount: payWei,
      paymentNonce: randomSalt(),
      keystoreEpoch: epoch,
      keystoreNonce: nonce,
      keystoreRoot: ksRoot,
    };
    const ctx = {
      chainId: actualChain,
      vault,
      mandateId: mId,
      bundle: { policy },
      spend: sp,
      keystore: { epoch, nonce, root: ksRoot, revoked: false },
    } as unknown as MandateContext;
    const next = nextSpend(ctx, payWei, ts, w.nextSpendSalt);
    const nul = computeNullifier(mId, epoch, w.paymentNonce);
    const dig = paymentDigest(ctx, w, nul, hashSpend(mId, next));
    const sig = signDigest(agentKey, dig, vault);
    const calldata = cast([
      "calldata",
      "executeMandatePayment(bytes32," + WITNESS_TUPLE + ")",
      mId,
      tup([
        tup([policy.perTxCap, policy.dailyCap, policy.epochCap, policy.allowlistRoot, policy.aspRoot, policy.expiry, policy.salt]),
        tup([sp.epoch, sp.day, sp.spentToday, sp.spentEpoch, sp.salt]),
        w.nextSpendSalt,
        metaId,
        w.allowlistProof,
        0,
        w.aspProof,
        0,
        payee,
        payWei,
        w.paymentNonce,
        epoch,
        nonce,
        ksRoot,
        sig,
      ]),
    ]);
    return { calldata, next };
  };

  const p1 = buildPayCalldata(mandateId, spend, 1n, 0n, now);
  txs.payment = sendTx(vault, p1.calldata).txHash;
  spend = p1.next;

  // Pause and verify payment is blocked
  txs.pause = sendTx(vault, pauseMandateCall(vault, mandateId).data).txHash;
  const pausedAttempt = buildPayCalldata(mandateId, spend, 1n, 0n, now);
  let pausedBlocked = false;
  try {
    await rpc(url, "eth_call", [{ from: sender, to: vault, data: pausedAttempt.calldata }, "latest"]);
  } catch {
    pausedBlocked = true;
  }
  if (!pausedBlocked) throw new Error("expected payment while paused to revert");

  // Unpause (bumps nonce to 1, keeps epoch 1)
  txs.unpause = sendTx(vault, unpauseMandateCall(vault, mandateId).data).txHash;

  // Revoke and verify payment is blocked
  txs.revoke = sendTx(vault, revokeMandateCall(vault, mandateId).data).txHash;
  const revokedAttempt = buildPayCalldata(mandateId, spend, 2n, 2n, now);
  let revokedBlocked = false;
  try {
    await rpc(url, "eth_call", [{ from: sender, to: vault, data: revokedAttempt.calldata }, "latest"]);
  } catch {
    revokedBlocked = true;
  }
  if (!revokedBlocked) throw new Error("expected payment after revoke to revert");

  // Register mandate #1 to test ASP expiry
  const mandateId2 = hashWords([MANDATE_ID_DOMAIN, sender, 1n]);
  const spend2 = { epoch: 1n, day: 0n, spentToday: 0n, spentEpoch: 0n, salt: randomSalt() };
  txs.registerSecondForAspExpiry = sendTx(
    vault,
    cast([
      "calldata",
      "registerMandate(address,bytes32,bytes32,bytes32,uint256)",
      agentAddr,
      hashPolicy(policy),
      hashSpend(mandateId2, spend2),
      ksRoot,
      "1",
    ]),
    payWei,
  ).txHash;

  if (anvilWarp) {
    await rpc(url, "evm_increaseTime", [Number(aspMaxAge) + 5]);
    await rpc(url, "evm_mine", []);
  } else {
    await sleep((Number(aspMaxAge) + 5) * 1000);
  }
  const latestAfter = (await rpc(url, "eth_getBlockByNumber", ["latest", false])) as { timestamp: string };
  const expiredAttempt = buildPayCalldata(mandateId2, spend2, 1n, 0n, BigInt(latestAfter.timestamp));
  let aspExpiryBlocked = false;
  try {
    await rpc(url, "eth_call", [{ from: sender, to: vault, data: expiredAttempt.calldata }, "latest"]);
  } catch {
    aspExpiryBlocked = true;
  }
  if (!aspExpiryBlocked) throw new Error("expected payment after ASP expiry to revert");

  // Withdraw all remaining funds from both mandates
  txs.withdrawMandate0 = sendTx(vault, withdrawMandateCall(vault, mandateId, sender, WITHDRAW_ALL).data).txHash;
  txs.withdrawMandate1 = sendTx(vault, withdrawMandateCall(vault, mandateId2, sender, WITHDRAW_ALL).data).txHash;

  console.log(
    JSON.stringify(
      {
        chainId: actualChain.toString(),
        vault,
        sender,
        agent: agentAddr,
        mandateId0: mandateId,
        mandateId1: mandateId2,
        checks: { pausedBlocked, revokedBlocked, aspExpiryBlocked },
        txs,
      },
      null,
      2,
    ),
  );
}

async function main(): Promise<void> {
  const [cmd, ...rest] = process.argv.slice(2);
  if (!cmd || cmd === "help" || cmd === "--help") {
    printUsage();
    return;
  }
  const flags = parseFlags(rest);
  const serialize = (u: { to: Hex; data: Hex; value: bigint; description: string }) =>
    console.log(JSON.stringify({ ...u, value: u.value.toString() }, null, 2));

  switch (cmd) {
    case "status":
      await cmdStatus(flags);
      break;
    case "create":
      cmdCreate(flags);
      break;
    case "pause":
      serialize(pauseMandateCall(reqFlag(flags, "vault") as Hex, reqFlag(flags, "mandate") as Hex));
      break;
    case "unpause":
      serialize(unpauseMandateCall(reqFlag(flags, "vault") as Hex, reqFlag(flags, "mandate") as Hex));
      break;
    case "revoke":
      serialize(revokeMandateCall(reqFlag(flags, "vault") as Hex, reqFlag(flags, "mandate") as Hex));
      break;
    case "rotate":
      serialize(
        rotateKeystoreRootCall(
          reqFlag(flags, "vault") as Hex,
          reqFlag(flags, "mandate") as Hex,
          reqFlag(flags, "root") as Hex,
          flags["agent"] as Hex | undefined,
        ),
      );
      break;
    case "guardian":
      serialize(
        setGuardianCall(
          reqFlag(flags, "vault") as Hex,
          reqFlag(flags, "mandate") as Hex,
          reqFlag(flags, "guardian") as Hex,
        ),
      );
      break;
    case "withdraw": {
      const amt = flags["all"] === "true" || !flags["amount"] ? WITHDRAW_ALL : BigInt(flags["amount"]);
      serialize(
        withdrawMandateCall(
          reqFlag(flags, "vault") as Hex,
          reqFlag(flags, "mandate") as Hex,
          reqFlag(flags, "to") as Hex,
          amt,
        ),
      );
      break;
    }
    case "cycle":
      await cmdCycle(flags);
      break;
    default:
      throw new Error("unknown command: " + cmd);
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
