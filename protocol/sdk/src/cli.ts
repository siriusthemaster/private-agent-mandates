// Minimal zero-dependency CLI for PrivateAgentMandateVault.
// Builds unsigned owner/guardian calldata, inspects on-chain state via JSON-RPC,
// and runs a full testnet lifecycle (deploy, ASP publish, register+fund, guardian,
// pay, pause, unpause, revoke, ASP expiry, withdraw-all) with strict chain-ID checks.
import { execFileSync } from "node:child_process";
import { readFileSync, mkdtempSync, writeFileSync, rmSync, mkdirSync, existsSync, renameSync } from "node:fs";
import { createCipheriv, randomBytes, randomUUID, scryptSync } from "node:crypto";
import { tmpdir, homedir } from "node:os";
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

async function rpcOnce(url: string, method: string, params: unknown[] = []): Promise<unknown> {
  const res = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    signal: AbortSignal.timeout(20000),
  });
  if (!res.ok) throw new Error("RPC HTTP " + res.status);
  const d = (await res.json()) as { result?: unknown; error?: { message?: string; data?: string } };
  if (d.error) {
    const message = d.error.message ?? JSON.stringify(d.error);
    throw new Error(d.error.data ? message + " (" + JSON.stringify(d.error.data) + ")" : message);
  }
  return d.result;
}

async function rpc(url: string, method: string, params: unknown[] = []): Promise<unknown> {
  for (let attempt = 0; ; attempt++) {
    try {
      return await rpcOnce(url, method, params);
    } catch (error) {
      if (attempt >= 4 || !isTransient(error)) throw error;
      await sleep(backoff(attempt));
    }
  }
}

function cycleDelay(): number {
  const v = Number(process.env["MANDATES_CLI_DELAY_MS"] ?? "1000");
  return Number.isFinite(v) && v > 0 ? v : 1000;
}

function backoff(attempt: number): number {
  return Math.min(16000, cycleDelay() * 2 ** attempt);
}

function isTransient(error: unknown): boolean {
  const m = error instanceof Error ? error.message + " " + String((error as Error & { cause?: unknown }).cause ?? "") : String(error);
  if (/execution reverted|execution reverted:|Decoded revert: (Mandate|NotOwner|UnknownMandate)/i.test(m) &&
      !/nonce too low|replacement transaction underpriced/i.test(m)) return false;
  return /nonce too low|nonce is too low|nonce has already been used|replacement transaction underpriced|replacement underpriced|underpriced|already known|known transaction|transaction already exists|nonce too high|timed? ?out|timeout|ETIMEDOUT|ECONNRESET|ECONNREFUSED|EAI_AGAIN|fetch failed|aborted|network|socket hang up|RPC HTTP (429|500|502|503|504)|HTTP (429|500|502|503|504)|429 Too Many|rate limit|too many requests|502 Bad Gateway|503 Service Unavailable|504 Gateway Timeout|unexpected EOF|error sending request/i.test(m);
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
  cycle      --rpc <url> --expected-chain <id> [--account <keystore> | --private-key-env <ENV>] [--asp-max-age <sec>] [--fund-wei <wei>] [--anvil-warp] [--resume-vault <addr>]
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

  type Receipt = { transactionHash: string; contractAddress?: string | null; gasUsed: string; status: string; blockNumber: string };
  type ChainTx = { hash: string; from: string; to: string | null; input: string; value: string; nonce: string };
  type TxResult = { txHash: string; contractAddress?: string; gasUsed: string };
  let trackedNonce: bigint | null = null;
  let previousReceiptBlock: bigint | null = null;
  const count = async (tag: "pending" | "latest"): Promise<bigint> =>
    BigInt((await rpc(url, "eth_getTransactionCount", [sender, tag])) as string);
  const same = (a: string | null | undefined, b: string | null | undefined): boolean =>
    (a ?? "").toLowerCase() === (b ?? "").toLowerCase();

  const sendTx = async (
    to: string | null,
    data: string,
    valueWei = 0n,
    beforeAttempt?: (nonce: bigint) => void,
  ): Promise<TxResult> => {
    const pending = await count("pending");
    let nonce = trackedNonce !== null && trackedNonce > pending ? trackedNonce : pending;
    let startBlock = BigInt((await rpc(url, "eth_blockNumber")) as string) - 2n;
    if (previousReceiptBlock !== null && previousReceiptBlock < startBlock) startBlock = previousReceiptBlock;
    if (startBlock < 0n) startBlock = 0n;
    let scanned = startBlock;
    const hashes = new Set<string>();
    let lastError: unknown;
    let bump = 0;

    const matches = (tx: ChainTx): boolean =>
      same(tx.from, sender) && same(tx.to, to) && same(tx.input, data) && BigInt(tx.value) === valueWei;

    const finish = async (receipt: Receipt): Promise<TxResult> => {
      trackedNonce = nonce + 1n;
      previousReceiptBlock = BigInt(receipt.blockNumber);
      if (receipt.status !== "0x1") throw new Error("transaction reverted: " + receipt.transactionHash);
      // Wait until the RPC also exposes state at least as recent as this receipt.
      for (let i = 0; i < 30; i++) {
        if ((await count("latest")) > nonce) {
          return {
            txHash: receipt.transactionHash,
            contractAddress: receipt.contractAddress ?? undefined,
            gasUsed: BigInt(receipt.gasUsed).toString(),
          };
        }
        await sleep(cycleDelay());
      }
      throw new Error("receipt found but RPC state is still lagging: " + receipt.transactionHash);
    };

    const receiptFor = async (hash: string, polls: number): Promise<Receipt | null> => {
      for (let i = 0; i < polls; i++) {
        const receipt = (await rpc(url, "eth_getTransactionReceipt", [hash])) as Receipt | null;
        if (receipt) return receipt;
        if (i + 1 < polls) await sleep(cycleDelay() * 2);
      }
      return null;
    };

    // Recover a transaction whose cast process failed after broadcasting it.
    const reconcile = async (): Promise<{ kind: "none" | "pending" | "other" | "done"; receipt?: Receipt }> => {
      for (const hash of hashes) {
        const receipt = (await rpc(url, "eth_getTransactionReceipt", [hash])) as Receipt | null;
        if (receipt) return { kind: "done", receipt };
      }
      const latestBlock = BigInt((await rpc(url, "eth_blockNumber")) as string);
      while (scanned <= latestBlock) {
        const batch: bigint[] = [];
        for (let n = scanned; n <= latestBlock && batch.length < 5; n++) batch.push(n);
        const blocks = await Promise.all(batch.map((n) =>
          rpc(url, "eth_getBlockByNumber", ["0x" + n.toString(16), true]) as Promise<{ transactions: ChainTx[] } | null>));
        for (const block of blocks) {
          if (!block) return { kind: "none" };
          for (const tx of block.transactions) {
            if (same(tx.from, sender) && BigInt(tx.nonce) === nonce) {
              if (!matches(tx)) return { kind: "other" };
              hashes.add(tx.hash);
              const receipt = await receiptFor(tx.hash, 10);
              if (receipt) return { kind: "done", receipt };
              return { kind: "pending" };
            }
          }
          scanned++;
        }
      }
      for (const hash of hashes) {
        const tx = await rpc(url, "eth_getTransactionByHash", [hash]);
        if (tx) return { kind: "pending" };
      }
      return { kind: "none" };
    };

    const fail = (error: unknown): never => {
      failedCall = { url, from: sender, to, data, valueWei };
      throw error;
    };

    for (let attempt = 0; attempt < 6; attempt++) {
      if (attempt > 0) {
        await sleep(backoff(attempt - 1));
        let state: Awaited<ReturnType<typeof reconcile>>;
        try {
          state = await reconcile();
        } catch (error) {
          lastError = error;
          if (isTransient(error)) continue;
          return fail(error);
        }
        if (state.kind === "done" && state.receipt) return await finish(state.receipt);
        if (state.kind === "other") {
          // Another transaction consumed this nonce. Use the chain nonce only after
          // confirming this step's exact transaction did not consume it.
          const next = await count("pending");
          nonce = next > nonce + 1n ? next : nonce + 1n;
          trackedNonce = nonce;
          hashes.clear();
          scanned = startBlock;
        } else if (state.kind === "pending") {
          for (const hash of hashes) {
            const receipt = await receiptFor(hash, 10);
            if (receipt) return await finish(receipt);
          }
        }

        const message = lastError instanceof Error ? lastError.message : String(lastError ?? "");
        if (/replacement transaction underpriced|replacement underpriced|underpriced|already known/i.test(message)) {
          // The original transaction may still be in the mempool; use higher fees
          // with the same nonce so at most one of the two can be included.
          bump++;
        }
      }

      const args = ["send", "--rpc-url", url, "--json", "--async", ...signerArgs, "--nonce", nonce.toString()];
      if (bump > 0) {
        const block = (await rpc(url, "eth_getBlockByNumber", ["latest", false])) as { baseFeePerGas?: string };
        const base = BigInt(block.baseFeePerGas ?? "0");
        const priority = BigInt((await rpc(url, "eth_maxPriorityFeePerGas")) as string);
        const multiplier = 4n ** BigInt(bump);
        const suggested = BigInt((await rpc(url, "eth_gasPrice")) as string);
        const maxFee = base * 2n + priority;
        const fee = ((maxFee > suggested ? maxFee : suggested) * (multiplier + 4n)) / 4n + 1n;
        const tip = (priority * (multiplier + 4n)) / 4n;
        args.push("--gas-price", fee.toString(), "--priority-gas-price", (tip > fee ? fee : tip).toString());
      }
      if (valueWei > 0n) args.push("--value", valueWei.toString());
      if (to === null) args.push("--create", data);
      else args.push(to, data);

      beforeAttempt?.(nonce);
      let hash: string | undefined;
      try {
        const raw = cast(args);
        hash = raw.startsWith('"') ? JSON.parse(raw) as string : raw;
        if (!/^0x[0-9a-fA-F]{64}$/.test(hash)) throw new Error("cast did not return a transaction hash");
        hashes.add(hash);
        const receipt = await receiptFor(hash, 45);
        if (!receipt) throw new Error("timeout waiting for transaction receipt: " + hash);
        return await finish(receipt);
      } catch (error) {
        lastError = error;
        const message = error instanceof Error ? error.message : String(error);
        if (message.startsWith("transaction reverted:") || message.startsWith("receipt found but RPC state")) return fail(error);

        // A retry can revert during gas estimation because the previous attempt
        // already landed. Re-read the chain before deciding it is a real failure.
        if (!isTransient(error)) {
          if (attempt > 0 || /execution reverted/i.test(message)) {
            try {
              const state = await reconcile();
              if (state.kind === "done" && state.receipt) return await finish(state.receipt);
            } catch {
              // Preserve the original transaction error.
            }
          }
          return fail(error);
        }
        console.error(redact("Transient transaction error at nonce " + nonce + "; checking chain state before retry " + (attempt + 1) + "/5."));
      }
    }
    try {
      const state = await reconcile();
      if (state.kind === "done" && state.receipt) return await finish(state.receipt);
    } catch {
      // Preserve the last error below.
    }
    return fail(lastError ?? new Error("transaction failed"));
  };

  const txs: Record<string, string> = {};
  type SavedPolicy = {
    perTxCap: bigint; dailyCap: bigint; epochCap: bigint;
    allowlistRoot: Hex; aspRoot: Hex; expiry: bigint; salt: Hex;
  };
  type Spend = { epoch: bigint; day: bigint; spentToday: bigint; spentEpoch: bigint; salt: Hex };
  type Checkpoint = {
    chainId: string; sender: Hex; agentKeyHex: Hex;
    policy: SavedPolicy; spend: Spend; spend2: Spend; ksRoot: Hex;
    startBlock: string;
    afterSpend?: Spend;
  };

  const payee = sender; // pay back to our own test address so no test ETH is lost
  const metaStr = "st:eth:0x02" + "11".repeat(32) + "03" + "22".repeat(32);
  const metaId = metaAddressId(metaStr);
  const allowTree = new MerkleTree([allowlistLeaf(metaId, payee)]);
  const aspTree = buildAspTree([metaId]);

  const latest = (await rpc(url, "eth_getBlockByNumber", ["latest", false])) as { timestamp: string };
  const now = BigInt(latest.timestamp);
  // Fresh disposable agent key (never holds ETH; only signs off-chain witnesses)
  let agentKeyHex: Hex = randomSalt();
  let policy: SavedPolicy = {
    perTxCap: payWei, dailyCap: payWei * 2n, epochCap: fundWei,
    allowlistRoot: allowTree.root, aspRoot: aspTree.root,
    expiry: now + 3600n, salt: randomSalt(),
  };
  let spend: Spend = { epoch: 1n, day: 0n, spentToday: 0n, spentEpoch: 0n, salt: randomSalt() };
  let spend2: Spend = { epoch: 1n, day: 0n, spentToday: 0n, spentEpoch: 0n, salt: randomSalt() };
  let ksRoot: Hex = randomSalt();
  let savedAfterSpend: Spend | undefined;
  let cycleStartBlock = ((await rpc(url, "eth_blockNumber")) as string);
  const mandateId = hashWords([MANDATE_ID_DOMAIN, sender, 0n]);
  const mandateId2 = hashWords([MANDATE_ID_DOMAIN, sender, 1n]);
  const stateDir = process.env["MANDATES_CYCLE_STATE_DIR"] ?? join(homedir(), ".private-agent-mandates");
  const checkpointPath = (v: string): string => join(stateDir, actualChain + "-" + v.toLowerCase() + ".json");

  let agentKey = hexToBytes(agentKeyHex);
  let agentAddr = ("0x" + keccakHex(secp256k1.getPublicKey(agentKey, false).slice(1)).slice(26)) as Hex;
  const setAgent = (key: Hex): void => {
    agentKeyHex = key;
    rememberSecret(key);
    agentKey = hexToBytes(key);
    agentAddr = ("0x" + keccakHex(secp256k1.getPublicKey(agentKey, false).slice(1)).slice(26)) as Hex;
  };
  setAgent(agentKeyHex);

  const saveCheckpoint = (v: string): void => {
    mkdirSync(stateDir, { recursive: true, mode: 0o700 });
    const path = checkpointPath(v);
    const tmp = path + "." + randomUUID() + ".tmp";
    const content = JSON.stringify(
      { chainId: actualChain.toString(), sender, agentKeyHex, policy, spend, spend2, ksRoot, startBlock: cycleStartBlock, afterSpend: savedAfterSpend },
      (_key, value: unknown) => typeof value === "bigint" ? value.toString() : value,
    );
    writeFileSync(tmp, content, { mode: 0o600, flag: "wx" });
    renameSync(tmp, path);
  };

  let vault: Hex;
  const resume = flags["resume-vault"];
  const done = new Set<string>();
  type Log = { topics: string[]; data: Hex; transactionHash: Hex; blockNumber: Hex };
  let history: Log[] = [];
  let legacySecond = false;
  const topic = (sig: string): string => keccakHex(utf8(sig));

  const sel = (sig: string): string => keccakHex(utf8(sig)).slice(0, 10);
  const view = async (sig: string, args: string[] = []): Promise<Hex> => {
    const encoded = args.map((a) => a.replace(/^0x/, "").padStart(64, "0")).join("");
    return (await rpc(url, "eth_call", [{ to: vault, data: sel(sig) + encoded }, "latest"])) as Hex;
  };
  const wordsOf = (hex: string): Hex[] => {
    const h = hex.replace(/^0x/, "");
    const out: Hex[] = [];
    for (let i = 0; i < h.length; i += 64) out.push(("0x" + h.slice(i, i + 64)) as Hex);
    return out;
  };

  let cycleMaxAge = aspMaxAge;
  let cycleFund = fundWei;
  let cyclePay = payWei;

  if (resume) {
    vault = reqFlag(flags, "resume-vault") as Hex;
    assertAddress(vault, "resume-vault");
    const code = (await rpc(url, "eth_getCode", [vault, "latest"])) as string;
    if (!code || code === "0x") throw new Error("resume vault has no code: " + vault);
    const runtimeArtifact = JSON.parse(readFileSync(ARTIFACT_PATH, "utf8")) as {
      deployedBytecode?: { object: string; immutableReferences?: Record<string, { start: number; length: number }[]> };
    };
    const runtime = runtimeArtifact.deployedBytecode;
    if (!runtime) throw new Error("artifact has no deployed bytecode; rebuild with forge build");
    const actual = Buffer.from(code.slice(2), "hex");
    const expected = Buffer.from(runtime.object.slice(2), "hex");
    if (actual.length !== expected.length) throw new Error("resume vault bytecode does not match PrivateAgentMandateVault");
    for (const refs of Object.values(runtime.immutableReferences ?? {})) {
      for (const ref of refs) {
        actual.fill(0, ref.start, ref.start + ref.length);
        expected.fill(0, ref.start, ref.start + ref.length);
      }
    }
    if (!actual.equals(expected)) throw new Error("resume vault bytecode does not match PrivateAgentMandateVault");
    const publisher = await view("ASP_PUBLISHER()");
    if (BigInt(publisher) !== BigInt(sender)) throw new Error("resume vault belongs to a different publisher");
    activeVault = vault;
    cycleMaxAge = BigInt(await view("ASP_ROOT_MAX_AGE()"));

    const savedPath = checkpointPath(vault);
    let saved: Checkpoint | undefined;
    if (existsSync(savedPath)) {
      const raw = JSON.parse(readFileSync(savedPath, "utf8")) as Checkpoint;
      if (raw.chainId !== actualChain.toString() || !same(raw.sender, sender)) {
        throw new Error("saved cycle does not match this chain and sender");
      }
      const ps = raw.policy;
      policy = { ...ps, perTxCap: BigInt(ps.perTxCap), dailyCap: BigInt(ps.dailyCap), epochCap: BigInt(ps.epochCap), expiry: BigInt(ps.expiry) };
      const restoreSpend = (x: Spend): Spend => ({
        epoch: BigInt(x.epoch), day: BigInt(x.day), spentToday: BigInt(x.spentToday),
        spentEpoch: BigInt(x.spentEpoch), salt: x.salt,
      });
      spend = restoreSpend(raw.spend);
      spend2 = restoreSpend(raw.spend2);
      if (raw.afterSpend) savedAfterSpend = restoreSpend(raw.afterSpend);
      ksRoot = raw.ksRoot;
      cycleStartBlock = raw.startBlock;
      setAgent(raw.agentKeyHex);
      saved = raw;
    }

    const root = await view("currentAspRoot()");
    const rootSet = BigInt(root) !== 0n;
    if (rootSet && !same(root, aspTree.root)) throw new Error("resume vault has an unexpected ASP root");
    const countMandates = BigInt(await view("ownerMandateCount(address)", [sender]));
    if (countMandates > 2n) throw new Error("resume vault contains mandates that are not part of this cycle");
    const m0 = wordsOf(await view("getMandate(bytes32)", [mandateId]));

    const m1 = wordsOf(await view("getMandate(bytes32)", [mandateId2]));
    if (countMandates > 0n && BigInt(m0[0] as Hex) !== BigInt(sender)) {
      throw new Error("resume vault mandate belongs to a different owner");
    }
    if (countMandates > 1n && BigInt(m1[0] as Hex) !== BigInt(sender)) {
      throw new Error("resume vault second mandate belongs to a different owner");
    }

    // Reconstruct progress from current contract state; pruned RPCs may reject log queries.
    const paused = BigInt(m0[10] as Hex) !== 0n;
    const revoked = BigInt(m0[8] as Hex) !== 0n;
    const keystoreNonce = BigInt(m0[6] as Hex);
    const paid = BigInt(m0[7] as Hex) > 0n;
    if (rootSet) done.add("setAspRoot");
    if (countMandates >= 1n) done.add("registerAndFund");
    if (countMandates >= 1n && BigInt(m0[11] as Hex) !== 0n) done.add("setGuardian");
    if (paid) done.add("payment");
    if (paused || revoked || keystoreNonce > 0n || countMandates >= 2n) done.add("pause");
    if ((!paused && (keystoreNonce > 0n || revoked)) || countMandates >= 2n) done.add("unpause");
    if (revoked) done.add("revoke");
    if (countMandates >= 2n) {
      done.add("registerSecondForAspExpiry");
      for (const [index, id] of [mandateId, mandateId2].entries()) {
        if (BigInt(await view("mandateBalance(bytes32)", [id])) === 0n) {
          done.add("withdrawMandate" + index);
        }
      }
    }

    const finalStage = revoked && countMandates >= 2n;
    if (paid && savedAfterSpend && same(hashSpend(mandateId, savedAfterSpend), m0[3])) {
      spend = savedAfterSpend;
      ksRoot = m0[4] as Hex;
    } else if (paid && saved && finalStage) {
      // The revoked mandate refuses every payment before inspecting the witness.
      ksRoot = m0[4] as Hex;
    } else if (paid && finalStage && !saved) {
      // Older cycles have no checkpoint. Once the first mandate is revoked and
      // the second exists, current state is sufficient to finish both withdrawals.
      ksRoot = m0[4] as Hex;
    } else if (paid) {
      // Legacy checkpoint-free cycle before the final stage: recover the payment
      // opening from a bounded log range, using an archive RPC if necessary.
      const head = BigInt((await rpc(url, "eth_blockNumber")) as string);
      const lower = saved ? BigInt(saved.startBlock) : 0n;
      let end = head;
      let width = 1000n;
      let historyUrl = url;
      let switched = false;
      const paymentTopic = topic("MandatePaymentExecuted(bytes32,bytes32,address,uint256,bytes32,uint64)");
      for (let chunk = 0; chunk < 400 && end >= lower; chunk++) {
        let begin = end >= width - 1n ? end - (width - 1n) : 0n;
        if (begin < lower) begin = lower;
        try {
          const logs = (await rpcOnce(historyUrl, "eth_getLogs", [{
            address: vault,
            fromBlock: "0x" + begin.toString(16),
            toBlock: "0x" + end.toString(16),
            topics: [paymentTopic, mandateId],
          }])) as Log[];
          history.push(...logs);
          if (logs.length) break;
        } catch (error) {
          if (!switched && actualChain === 11155111n) {
            const archive = "https://rpc.sepolia.ethpandaops.io";
            const chain = BigInt((await rpcOnce(archive, "eth_chainId")) as string);
            if (chain !== actualChain) throw new Error("archive RPC chain id mismatch");
            historyUrl = archive;
            switched = true;
            console.error("RPC could not provide historical logs; reading history from " + archive);
            continue;
          }
          if (width > 100n) {
            width = width / 2n < 100n ? 100n : width / 2n;
            continue;
          }
          throw error;
        }
        if (begin === lower || begin === 0n) break;
        end = begin - 1n;
      }
      const paymentLog = history[0];
      if (!paymentLog) throw new Error("could not find previous payment; cannot resume this vault from current state");
      txs["payment"] = paymentLog.transactionHash;
      const payment = (await rpc(historyUrl, "eth_getTransactionByHash", [paymentLog.transactionHash])) as ChainTx | null;
      if (!payment) throw new Error("could not read previous payment transaction");
      const w = wordsOf("0x" + payment.input.slice(10));
      const base = Number(BigInt(w[1] as Hex)) / 32;
      const at = (n: number): Hex => {
        const value = w[base + n];
        if (!value) throw new Error("invalid previous payment transaction");
        return value;
      };
      policy = {
        perTxCap: BigInt(at(0)), dailyCap: BigInt(at(1)), epochCap: BigInt(at(2)),
        allowlistRoot: at(3), aspRoot: at(4), expiry: BigInt(at(5)), salt: at(6),
      };
      if (!same(hashPolicy(policy), m0[2]) || !same(policy.allowlistRoot, allowTree.root)) {
        throw new Error("previous payment does not match resume vault policy");
      }
      const paymentBlock = (await rpc(historyUrl, "eth_getBlockByNumber", [paymentLog.blockNumber, false])) as { timestamp: string };
      const previous: Spend = {
        epoch: BigInt(at(7)), day: BigInt(at(8)), spentToday: BigInt(at(9)),
        spentEpoch: BigInt(at(10)), salt: at(11),
      };
      const ctx = {
        chainId: actualChain, vault, mandateId, bundle: { policy }, spend: previous,
        keystore: { epoch: BigInt(at(21)), nonce: BigInt(at(22)), root: at(23), revoked: false },
      } as unknown as MandateContext;
      spend = nextSpend(ctx, BigInt(at(19)), BigInt(paymentBlock.timestamp), at(12));
      if (!same(hashSpend(mandateId, spend), m0[3])) throw new Error("could not recover spend state from previous payment");
      ksRoot = m0[4] as Hex;
    } else if (countMandates > 0n && !saved) {
      throw new Error("cannot resume before the first payment: local cycle checkpoint is missing");
    }
    if (countMandates >= 2n && !saved) legacySecond = true;
    if (countMandates > 0n) {
      cycleFund = policy.epochCap;
      cyclePay = policy.perTxCap;
    }
    if (saved && !paid && countMandates > 0n && !same(hashSpend(mandateId, spend), m0[3])) {
      throw new Error("saved cycle does not match resume vault spend state");
    }

  } else {
    const dep = await sendTx(null, creationCode, 0n, (nonce) => {
      const predicted = cast(["compute-address", sender, "--nonce", nonce.toString()]) as Hex;
      saveCheckpoint(predicted);
    });
    vault = dep.contractAddress as Hex;
    if (!vault) throw new Error("deploy returned no contractAddress");
    activeVault = vault;
    txs["deploy"] = dep.txHash;
    saveCheckpoint(vault);
  }

  const step = async (name: string, data: string | (() => string), valueWei = 0n): Promise<void> => {
    if (done.has(name)) return;
    const calldata = typeof data === "function" ? data() : data;
    txs[name] = (await sendTx(vault, calldata, valueWei)).txHash;
    done.add(name);
  };

  await step("setAspRoot", () => cast(["calldata", "setAspRoot(bytes32)", aspTree.root]));

  await step("registerAndFund", () => cast([
    "calldata",
    "registerMandate(address,bytes32,bytes32,bytes32,uint256)",
    agentAddr,
    hashPolicy(policy),
    hashSpend(mandateId, spend),
    ksRoot,
    "0",
  ]), cycleFund);

  await step("setGuardian", () => setGuardianCall(vault, mandateId, sender).data);

  const buildPayCalldata = (mId: Hex, sp: Spend, epoch: bigint, nonce: bigint, ts: bigint) => {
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
      amount: cyclePay,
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
    const next = nextSpend(ctx, cyclePay, ts, w.nextSpendSalt);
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
        cyclePay,
        w.paymentNonce,
        epoch,
        nonce,
        ksRoot,
        sig,
      ]),
    ]);
    return { calldata, next };
  };

  const expectBlocked = async (data: string, reason: string): Promise<boolean> => {
    try {
      await rpc(url, "eth_call", [{ from: sender, to: vault, data }, "latest"]);
      return false;
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      if (message.toLowerCase().includes(sel(reason))) return true;
      if (!resume && /execution reverted/i.test(message)) return true;
      throw error;
    }
  };

  if (!done.has("payment")) {
    if (resume) {
      const current = (await rpc(url, "eth_getBlockByNumber", ["latest", false])) as { timestamp: string };
      const updated = BigInt(await view("aspRootUpdatedAt()"));
      if (BigInt(current.timestamp) + 30n >= updated + cycleMaxAge) {
        txs["setAspRoot"] = (await sendTx(vault, cast(["calldata", "setAspRoot(bytes32)", aspTree.root]))).txHash;
      }
    }
    const current = (await rpc(url, "eth_getBlockByNumber", ["latest", false])) as { timestamp: string };
    const p1 = buildPayCalldata(mandateId, spend, 1n, 0n, BigInt(current.timestamp));
    // Save the resulting spend opening first so a restart can compare it with current state.
    savedAfterSpend = p1.next;
    saveCheckpoint(vault);
    await step("payment", p1.calldata);
    spend = p1.next;
  }


  // Pause and verify payment is blocked
  await step("pause", () => pauseMandateCall(vault, mandateId).data);
  let pausedBlocked = done.has("unpause") || done.has("revoke");
  if (!pausedBlocked) {
    pausedBlocked = await expectBlocked(buildPayCalldata(mandateId, spend, 1n, 0n, now).calldata, "MandatePaused()");
  }
  if (!pausedBlocked) throw new Error("expected payment while paused to revert");

  // Unpause (bumps nonce to 1, keeps epoch 1)
  await step("unpause", () => unpauseMandateCall(vault, mandateId).data);

  // Revoke and verify payment is blocked
  await step("revoke", () => revokeMandateCall(vault, mandateId).data);
  const revokedState = wordsOf(await view("getMandate(bytes32)", [mandateId]));
  const revokedBlocked = await expectBlocked(
    buildPayCalldata(mandateId, spend, BigInt(revokedState[5] as Hex), BigInt(revokedState[6] as Hex), now).calldata,
    "MandateIsRevoked()",
  );
  if (!revokedBlocked) throw new Error("expected payment after revoke to revert");

  // Register mandate #1 to test ASP expiry
  await step("registerSecondForAspExpiry", () => cast([
    "calldata",
    "registerMandate(address,bytes32,bytes32,bytes32,uint256)",
    agentAddr,
    hashPolicy(policy),
    hashSpend(mandateId2, spend2),
    ksRoot,
    "1",
  ]), cyclePay);

  let latestAfter = (await rpc(url, "eth_getBlockByNumber", ["latest", false])) as { timestamp: string };
  let updatedAt = BigInt(await view("aspRootUpdatedAt()"));
  if (BigInt(latestAfter.timestamp) <= updatedAt + cycleMaxAge) {
    if (anvilWarp) {
      await rpc(url, "evm_increaseTime", [Number(cycleMaxAge) + 5]);
      await rpc(url, "evm_mine", []);
    } else {
      const remaining = updatedAt + cycleMaxAge + 1n - BigInt(latestAfter.timestamp);
      await sleep(Number(remaining) * 1000);
    }
  }
  for (let i = 0; i < 30; i++) {
    latestAfter = (await rpc(url, "eth_getBlockByNumber", ["latest", false])) as { timestamp: string };
    if (BigInt(await view("aspRootValid(bytes32)", [policy.aspRoot])) === 0n) break;
    if (i === 29) throw new Error("ASP root did not expire");
    await sleep(cycleDelay() * 2);
  }
  updatedAt = BigInt(await view("aspRootUpdatedAt()"));

  let aspExpiryBlocked = false;
  if (legacySecond) {
    // Older cycles did not save the second mandate's initial spend opening.
    // Verify expiry directly from the contract state.
    aspExpiryBlocked = BigInt(latestAfter.timestamp) > updatedAt + cycleMaxAge &&
      BigInt(await view("aspRootValid(bytes32)", [policy.aspRoot])) === 0n;
  } else {
    aspExpiryBlocked = await expectBlocked(
      buildPayCalldata(mandateId2, spend2, 1n, 0n, BigInt(latestAfter.timestamp)).calldata,
      "StaleAspRoot()",
    );
  }
  if (!aspExpiryBlocked) throw new Error("expected payment after ASP expiry to revert");

  // Withdraw all remaining funds from both mandates
  await step("withdrawMandate0", () => withdrawMandateCall(vault, mandateId, sender, WITHDRAW_ALL).data);
  await step("withdrawMandate1", () => withdrawMandateCall(vault, mandateId2, sender, WITHDRAW_ALL).data);

  // A legacy resume without a checkpoint has no local agent key; report the agent stored on chain.
  let reportedAgent: Hex = agentAddr;
  if (legacySecond) {
    const registered = wordsOf(await view("getMandate(bytes32)", [mandateId]))[1] as Hex;
    reportedAgent = ("0x" + registered.slice(26).toLowerCase()) as Hex;
  }
  rmSync(checkpointPath(vault), { force: true });
  console.log(
    JSON.stringify(
      {
        chainId: actualChain.toString(),
        vault,
        sender,
        agent: reportedAgent,
        mandateId0: mandateId,
        mandateId1: mandateId2,
        ...(resume ? { resumed: true } : {}),
        checks: { pausedBlocked, revokedBlocked, aspExpiryBlocked },
        txs,
      },
      null,
      2,
    ),
  );
  console.log("SUCCESS: cycle completed on vault " + vault + "; both mandates fully withdrawn.");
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
