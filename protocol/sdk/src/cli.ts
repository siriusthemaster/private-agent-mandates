// Minimal zero-dependency CLI for PrivateAgentMandateVault.
// Builds unsigned owner/guardian calldata, inspects on-chain state via JSON-RPC,
// and runs a full testnet lifecycle (deploy, ASP publish, register+fund, guardian,
// pay, pause, unpause, revoke, ASP expiry, withdraw-all) with strict chain-ID checks.
import { execFileSync } from "node:child_process";
import { readFileSync, mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { createCipheriv, randomBytes, randomUUID, scryptSync } from "node:crypto";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { secp256k1 } from "../vendor/curves/secp256k1.js";
import {
  type Hex,
  assertAddress,
  concat,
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
  if (d.error) {
    const message = d.error.message ?? JSON.stringify(d.error);
    throw new Error(d.error.data ? message + " (" + JSON.stringify(d.error.data) + ")" : message);
  }
  return d.result;
}

const secretValues = new Set<string>();
let signerDir: string | undefined;
let signerPassword: string | undefined;
let cyclePkEnv: string | undefined;
let activeVault: Hex | undefined;
let failedCall: { url: string; from: string; to: string | null; data: string; valueWei: bigint } | undefined;

const ARTIFACT_PATH = resolve(import.meta.dirname, "../../out/PrivateAgentMandateVault.sol/PrivateAgentMandateVault.json");

function rememberSecret(value: string | undefined): void {
  if (value) secretValues.add(value);
}

function redact(text: string): string {
  const values = new Set<string>();
  for (const value of secretValues) {
    values.add(value);
    const bare = value.replace(/^0x/i, "");
    if (bare) values.add(bare);
  }
  let out = text;
  for (const value of [...values].sort((a, b) => b.length - a.length)) {
    const escaped = value.replace(/[.*+?^$|()\[\]{}\\]/g, "\\$&");
    out = out.replace(new RegExp(escaped, "gi"), "[REDACTED]");
  }
  return out;
}

function cleanupSigner(): void {
  if (signerDir) {
    rmSync(signerDir, { recursive: true, force: true });
    signerDir = undefined;
  }
}

process.once("exit", cleanupSigner);
for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"] as const) {
  process.once(signal, () => {
    cleanupSigner();
    process.exit(1);
  });
}

// Foundry 1.9/1.10 do not read ETH_PRIVATE_KEY. Use an encrypted, private
// temporary keystore so the raw key never appears in a child process argument.
function createTemporarySigner(privateKey: string): string[] {
  if (!/^(0x)?[0-9a-fA-F]{64}$/.test(privateKey)) {
    throw new Error("private key environment variable must contain a 32-byte hex key");
  }
  const key = Buffer.from(privateKey.replace(/^0x/i, ""), "hex");
  try {
    const scalar = BigInt("0x" + key.toString("hex"));
    const order = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
    if (scalar === 0n || scalar >= order) throw new Error("private key environment variable contains an invalid key");
    signerDir = mkdtempSync(join(tmpdir(), "mandates-signer-"));
    signerPassword = randomBytes(32).toString("hex");
    rememberSecret(signerPassword);
    const salt = randomBytes(32);
    const iv = randomBytes(16);
    const n = 16384, r = 8, p = 1;
    const derived = scryptSync(signerPassword, salt, 32, { N: n, r, p });
    const cipher = createCipheriv("aes-128-ctr", derived.subarray(0, 16), iv);
    const ciphertext = Buffer.concat([cipher.update(key), cipher.final()]);
    const mac = keccakHex(concat([derived.subarray(16), ciphertext])).slice(2);
    derived.fill(0);
    const path = join(signerDir, "keystore.json");
    const passwordPath = join(signerDir, "password");
    writeFileSync(path, JSON.stringify({
      version: 3,
      id: randomUUID(),
      crypto: {
        ciphertext: ciphertext.toString("hex"),
        cipherparams: { iv: iv.toString("hex") },
        cipher: "aes-128-ctr",
        kdf: "scrypt",
        kdfparams: { dklen: 32, salt: salt.toString("hex"), n, r, p },
        mac,
      },
    }), { mode: 0o600, flag: "wx" });
    writeFileSync(passwordPath, signerPassword, { mode: 0o600, flag: "wx" });
    return ["--keystore", path, "--password-file", passwordPath];
  } finally {
    key.fill(0);
  }
}

type AbiParam = { name?: string; type: string; components?: AbiParam[] };
type AbiEntry = { type: string; name?: string; inputs?: AbiParam[] };

function abiType(param: AbiParam): string {
  if (param.type.startsWith("tuple")) {
    return "(" + (param.components ?? []).map(abiType).join(",") + ")" + param.type.slice(5);
  }
  return param.type;
}

function decodeRevert(text: string): string[] {
  const names = new Map<string, string>();
  try {
    const artifact = JSON.parse(readFileSync(ARTIFACT_PATH, "utf8")) as { abi: AbiEntry[] };
    for (const entry of artifact.abi ?? []) {
      if (entry.type !== "error" || !entry.name) continue;
      const sig = entry.name + "(" + (entry.inputs ?? []).map(abiType).join(",") + ")";
      names.set(keccakHex(utf8(sig)).slice(0, 10), sig);
    }
  } catch {
    // Diagnostics must still be printed if the artifact is unavailable.
  }
  const found = new Set<string>();
  for (const match of text.matchAll(/0x([0-9a-fA-F]{8})([0-9a-fA-F]*)/g)) {
    const selector = "0x" + (match[1] as string).toLowerCase();
    const rest = match[2] as string;
    const name = names.get(selector);
    if (name) found.add(name);
    try {
      if (selector === "0x08c379a0" && rest.length >= 128) {
        const offset = Number(BigInt("0x" + rest.slice(0, 64))) * 2;
        const len = Number(BigInt("0x" + rest.slice(offset, offset + 64)));
        const bytes = rest.slice(offset + 64, offset + 64 + len * 2);
        found.add("Error(" + Buffer.from(bytes, "hex").toString("utf8") + ")");
      } else if (selector === "0x4e487b71" && rest.length >= 64) {
        found.add("Panic(0x" + BigInt("0x" + rest.slice(0, 64)).toString(16) + ")");
      }
    } catch {
      // Ignore malformed revert data.
    }
  }
  return [...found];
}

function cast(args: string[]): string {
  const env = { ...process.env };
  rememberSecret(process.env["ETH_PRIVATE_KEY"]);
  if (cyclePkEnv) delete env[cyclePkEnv];
  delete env["ETH_PRIVATE_KEY"];
  try {
    return execFileSync("cast", args, {
      encoding: "utf8",
      env,
      stdio: ["pipe", "pipe", "pipe"],
    }).trim();
  } catch (error) {
    const e = error as NodeJS.ErrnoException & {
      stderr?: string | Buffer;
      stdout?: string | Buffer;
      status?: number | null;
      signal?: string | null;
    };
    const shown = args.map((raw) => redact(raw)).map((arg) => (arg.length > 256 ? arg.slice(0, 10) + "...[" + arg.length + " chars]" : arg));
    const lines = ["Command failed: cast " + shown.join(" ")];
    if (e.code) lines.push("Error: " + e.code);
    else if (e.signal) lines.push("Signal: " + e.signal);
    else if (e.status !== undefined && e.status !== null) lines.push("Exit code: " + e.status);
    const stderr = (e.stderr ?? "").toString().trim();
    let stdout = (e.stdout ?? "").toString().trim();
    // cast --json reports some failures on stdout rather than stderr.
    try {
      const parsed = JSON.parse(stdout) as { errors?: { message?: string }[] };
      if (Array.isArray(parsed.errors)) {
        const messages = [...new Set(parsed.errors.map((x) => x.message ?? "").filter(Boolean))];
        if (messages.length) stdout = messages.join("\n");
      }
    } catch {
      // Keep non-JSON output as returned.
    }
    if (stderr) lines.push("cast stderr:\n" + stderr);
    if (stdout && stdout !== stderr) lines.push("cast stdout:\n" + stdout);
    if (!stderr && !stdout) lines.push("cast returned no error output");
    const decoded = decodeRevert(stderr + "\n" + stdout);
    if (decoded.length) lines.push("Decoded revert: " + decoded.join(", "));
    throw new Error(redact(lines.join("\n")));
  }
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
  if (pkEnv && !process.env[pkEnv]) throw new Error("env var " + pkEnv + " is empty");
  if (pkEnv) {
    cyclePkEnv = pkEnv;
    rememberSecret(process.env[pkEnv]);
  }
  const signerArgs = account
    ? ["--account", account]
    : createTemporarySigner(process.env[pkEnv as string] as string);

  const aspMaxAge = BigInt(flags["asp-max-age"] ?? "45");
  const fundWei = BigInt(flags["fund-wei"] ?? "300000000000000"); // 0.0003 ETH
  const payWei = fundWei / 3n;
  const anvilWarp = flags["anvil-warp"] === "true";

  const sender = cast(["wallet", "address", ...signerArgs]) as Hex;
  const artifactPath = ARTIFACT_PATH;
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
    let raw: string;
    try {
      raw = cast(args);
    } catch (error) {
      failedCall = { url, from: sender, to, data, valueWei };
      throw error;
    }
    const out = JSON.parse(raw) as { transactionHash: string; contractAddress?: string; gasUsed: string; status: string };
    if (out.status !== "0x1") throw new Error("transaction reverted: " + out.transactionHash);
    return { txHash: out.transactionHash, contractAddress: out.contractAddress, gasUsed: BigInt(out.gasUsed).toString() };
  };

  const txs: Record<string, string> = {};
  const dep = sendTx(null, creationCode);
  const vault = dep.contractAddress as Hex;
  activeVault = vault;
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

main().catch(async (err) => {
  cleanupSigner();
  let message = err instanceof Error ? err.message : String(err);
  if (failedCall) {
    // Read-only simulation: never resend a transaction after an uncertain failure.
    try {
      const f = failedCall;
      const call: Record<string, string> = { from: f.from, data: f.data, value: "0x" + f.valueWei.toString(16) };
      if (f.to !== null) call["to"] = f.to;
      const res = await fetch(f.url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_call", params: [call, "latest"] }),
        signal: AbortSignal.timeout(10000),
      });
      const d = await res.json() as { error?: { message?: string; data?: unknown } };
      if (d.error) {
        const detail = JSON.stringify(d.error);
        message += "\nRead-only eth_call: " + detail;
        const decoded = decodeRevert(detail);
        if (decoded.length) message += "\nDecoded revert: " + decoded.join(", ");
      } else {
        message += "\nRead-only eth_call now succeeds; check the cast error above.";
      }
    } catch (simError) {
      message += "\nRead-only eth_call unavailable: " + (simError instanceof Error ? simError.message : String(simError));
    }
  }
  if (activeVault) message += "\nVault deployed by this cycle: " + activeVault;
  console.error(redact(message));
  process.exit(1);
}).finally(cleanupSigner);
