import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { createServer, type Server } from "node:http";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join, resolve } from "node:path";
import { type Hex, domain, hashWords, keccakHex, utf8 } from "../src/bytes.ts";

const KEY = "0xabcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"; // local test key only
const SENDER = "0x639d6caadB5617d324c1Ad0BEcB16262fc58Ce5F";
const CLI = resolve(import.meta.dirname, "../src/cli.ts");
const ARTIFACT = resolve(import.meta.dirname, "../../out/PrivateAgentMandateVault.sol/PrivateAgentMandateVault.json");

function locate(name: string): string | undefined {
  for (const d of (process.env["PATH"] ?? "").split(delimiter)) {
    const p = join(d, name);
    if (existsSync(p)) return p;
  }
  return undefined;
}
const CAST = locate("cast");
const ANVIL = locate("anvil");
const skip = !CAST || !ANVIL || !existsSync(ARTIFACT) ? "requires Foundry and a compiled vault artifact" : false;

let root = "";
let anvil: ChildProcess | undefined;
let server: Server | undefined;
let direct = "";
let proxy = "";
let runNo = 0;
let lag = false;
let lagReads = 0;
let pruned = false;
let historicalRequests = 0;

async function call(method: string, params: unknown[] = []): Promise<any> {
  const res = await fetch(direct, {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  const d = await res.json() as { result: any; error?: unknown };
  if (d.error) throw new Error(JSON.stringify(d.error));
  return d.result;
}

before(async () => {
  if (skip) return;
  root = mkdtempSync(join(tmpdir(), "mandates-cycle-test-"));
  const probe = createServer();
  await new Promise<void>((r) => probe.listen(0, "127.0.0.1", r));
  const a = probe.address();
  assert(a && typeof a !== "string");
  const port = a.port;
  await new Promise<void>((r) => probe.close(() => r()));
  anvil = spawn(ANVIL as string, ["--port", String(port), "--chain-id", "11155111", "--silent"]);
  direct = "http://127.0.0.1:" + port;
  for (let i = 0; ; i++) {
    try {
      if (anvil.exitCode !== null) throw new Error("anvil exited");
      await call("eth_chainId");
      break;
    } catch (e) {
      if (i > 100) throw e;
      await new Promise((r) => setTimeout(r, 100));
    }
  }
  await call("anvil_setBalance", [SENDER, "0xde0b6b3a7640000"]);

  // Simulate a lagging RPC backend for pending nonce reads.
  server = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => { body += c; });
    req.on("end", async () => {
      try {
        const d = JSON.parse(body) as { id: number; method: string; params: unknown[] };
        let response: string;
        if (pruned && (d.method === "eth_getLogs" || d.method === "eth_getTransactionByHash" ||
            (d.method === "eth_getBlockByNumber" && d.params[0] !== "latest"))) {
          historicalRequests++;
          response = JSON.stringify({ jsonrpc: "2.0", id: d.id, error: { code: -32000, message: "pruned history unavailable" } });
        } else         if (d.method === "eth_getTransactionCount" && d.params[1] === "pending" && lag && lagReads++ > 0) {
          const n = BigInt(await call(d.method, d.params));
          response = JSON.stringify({ jsonrpc: "2.0", id: d.id, result: "0x" + (n > 0n ? n - 1n : 0n).toString(16) });
        } else {
          response = await (await fetch(direct, { method: "POST", headers: { "content-type": "application/json" }, body })).text();
        }
        res.setHeader("content-type", "application/json");
        res.end(response);
      } catch (e) {
        res.statusCode = 500;
        res.end(String(e));
      }
    });
  });
  await new Promise<void>((r) => (server as Server).listen(0, "127.0.0.1", r));
  const p = server.address();
  assert(p && typeof p !== "string");
  proxy = "http://127.0.0.1:" + p.port;

  mkdirSync(join(root, "bin"));
  const wrapper = join(root, "bin", "cast");
  writeFileSync(wrapper, "#!" + process.execPath + "\n" + "const fs = require(\"fs\");\nconst cp = require(\"child_process\");\nconst args = process.argv.slice(2);\nconst real = process.env.REAL_CAST;\nif (args[0] !== \"send\") {\n  const r = cp.spawnSync(real, args, { encoding: \"utf8\", stdio: \"inherit\" });\n  process.exit(r.status === null ? 1 : r.status);\n}\nconst faultsPath = process.env.FAULTS;\nconst faults = fs.existsSync(faultsPath) ? JSON.parse(fs.readFileSync(faultsPath, \"utf8\")) : [];\nconst idx = faults.findIndex(f => args.some(a => a.startsWith(f.selector)) || (f.selector === \"deploy\" && args.includes(\"--create\")));\nconst fault = idx >= 0 ? faults.splice(idx, 1)[0] : null;\nfs.writeFileSync(faultsPath, JSON.stringify(faults));\nfs.appendFileSync(process.env.SEND_LOG, JSON.stringify(args) + \"\\n\");\nfunction fail(message) { console.error(message); process.exit(1); }\nif (fault && fault.kind === \"nonce\") fail(\"server returned an error response: error code -32000: nonce too low\");\nif (fault && fault.kind === \"stop\") fail(\"permanent test interruption\");\nif (fault && fault.kind === \"underpriced\") fail(\"replacement transaction underpriced\");\nconst r = cp.spawnSync(real, args, { encoding: \"utf8\" });\nif (fault && fault.kind === \"timeout-after-send\") {\n  if (r.status !== 0) fail(r.stderr || r.stdout);\n  fail(\"error: request timed out\");\n}\nprocess.stdout.write(r.stdout || \"\");\nprocess.stderr.write(r.stderr || \"\");\nprocess.exit(r.status === null ? 1 : r.status);\n");
  chmodSync(wrapper, 0o755);
});

after(async () => {
  if (server) await new Promise<void>((r) => (server as Server).close(() => r()));
  if (anvil && anvil.exitCode === null) {
    const closed = new Promise<void>((r) => (anvil as ChildProcess).once("exit", () => r()));
    anvil.kill();
    await closed;
  }
  if (root) rmSync(root, { recursive: true, force: true });
});

const selector = (sig: string): string => keccakHex(utf8(sig)).slice(0, 10);
type Fault = { selector: string; kind: "nonce" | "stop" | "underpriced" | "timeout-after-send" };

async function run(dir: string, extra: string[] = [], faults: Fault[] = []) {
  const n = ++runNo;
  const faultPath = join(dir, "faults-" + n + ".json");
  const log = join(dir, "send-" + n + ".jsonl");
  writeFileSync(faultPath, JSON.stringify(faults));
  writeFileSync(log, "");
  const child = spawn(process.execPath, [
    CLI, "cycle", "--rpc", proxy, "--expected-chain", "11155111",
    "--private-key-env", "SEPOLIA_PK", "--asp-max-age", "60",
    "--fund-wei", "300000000000000", "--anvil-warp", ...extra,
  ], {
    env: {
      PATH: join(root, "bin") + delimiter + (process.env["PATH"] ?? ""),
      HOME: dir,
      TMPDIR: dir,
      REAL_CAST: CAST,
      FAULTS: faultPath,
      SEND_LOG: log,
      SEPOLIA_PK: KEY,
      MANDATES_CYCLE_STATE_DIR: join(dir, "state"),
      MANDATES_CLI_DELAY_MS: "10",
    },
  });
  let stdout = "", stderr = "";
  child.stdout.on("data", (c) => { stdout += c; });
  child.stderr.on("data", (c) => { stderr += c; });
  const code = await new Promise<number | null>((r, reject) => {
    child.on("error", reject);
    child.on("close", r);
  });
  const sends = readFileSync(log, "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l) as string[]);
  assert.equal((stdout + stderr).toLowerCase().includes(KEY.slice(2)), false);
  return { code, stdout, stderr, sends };
}

function nonce(args: string[]): number {
  const i = args.indexOf("--nonce");
  assert(i >= 0, "every send must specify --nonce");
  return Number(args[i + 1]);
}
const txCount = async (): Promise<number> => Number(BigInt(await call("eth_getTransactionCount", [SENDER, "latest"])));

function parseOutput(stdout: string): any {
  const lines = stdout.trimEnd().split(String.fromCharCode(10));
  const last = lines.pop() as string;
  assert.match(last, /^SUCCESS: cycle completed on vault 0x[0-9a-fA-F]{40}; both mandates fully withdrawn\.$/);
  return JSON.parse(lines.join(String.fromCharCode(10)));
}

function vaultFromError(stderr: string): string {
  const m = stderr.match(/Vault deployed by this cycle: (0x[0-9a-fA-F]{40})/);
  assert(m, stderr);
  return m[1] as string;
}

test("CLI retries transient errors without duplicating transactions and preserves explicit nonces", { skip, timeout: 120000 }, async () => {
  const dir = mkdtempSync(join(root, "retry-"));
  lag = false;
  const initial = await txCount();
  const faults: Fault[] = [
    { selector: "deploy", kind: "timeout-after-send" },
    { selector: selector("registerMandate(address,bytes32,bytes32,bytes32,uint256)"), kind: "timeout-after-send" },
    { selector: selector("setGuardian(bytes32,address)"), kind: "nonce" },
    { selector: selector("pauseMandate(bytes32)"), kind: "underpriced" },
  ];
  const r = await run(dir, [], faults);
  assert.equal(r.code, 0, r.stderr);
  const out = parseOutput(r.stdout) as { vault: string; checks: Record<string, boolean>; txs: Record<string, string> };
  assert.equal(Object.keys(out.txs).length, 11);
  assert.deepEqual(out.checks, { pausedBlocked: true, revokedBlocked: true, aspExpiryBlocked: true });
  assert.equal(await txCount(), initial + 11);
  assert.equal(BigInt(await call("eth_getBalance", [out.vault])), 0n);
  const nums = r.sends.map(nonce);
  assert.equal(nums[0], initial);
  assert.equal(Math.max(...nums), initial + 10);
  const pauseAttempts = r.sends.filter((a) => a.some((x) => x.startsWith(selector("pauseMandate(bytes32)"))));
  assert.equal(pauseAttempts.length, 2);
  assert.equal(nonce(pauseAttempts[0] as string[]), nonce(pauseAttempts[1] as string[]));
  assert((pauseAttempts[1] as string[]).includes("--gas-price"));
});

test("lagging pending nonce does not move a later transaction backwards", { skip, timeout: 120000 }, async () => {
  const dir = mkdtempSync(join(root, "lag-"));
  lag = false;
  try {
    const initial = await txCount();
    const firstStop = await run(dir, [], [{ selector: selector("setAspRoot(bytes32)"), kind: "stop" }]);
    assert.equal(firstStop.code, 1, firstStop.stderr);
    const vault = vaultFromError(firstStop.stderr);
    lagReads = 0;
    lag = true;
    const resumed = await run(dir, ["--resume-vault", vault], [
      { selector: selector("withdrawMandate(bytes32,address,uint256)"), kind: "stop" },
    ]);
    assert.equal(resumed.code, 1, resumed.stderr);
    const nums = resumed.sends.map(nonce);
    for (let i = 0; i < nums.length; i++) assert.equal(nums[i], initial + 1 + i);
    assert.equal(await txCount(), initial + 9);
  } finally {
    lag = false;
  }
});

for (const legacy of [false, true]) {
  test("resume completes an interrupted cycle on the same vault" + (legacy ? " without a checkpoint" : " with a checkpoint"), { skip, timeout: 120000 }, async () => {
    const dir = mkdtempSync(join(root, "resume-"));
    lag = false;
    const stopSelector = legacy
      ? selector("pauseMandate(bytes32)")
      : selector("setGuardian(bytes32,address)");
    const first = await run(dir, [], [{ selector: stopSelector, kind: "stop" }]);
    assert.equal(first.code, 1, first.stderr);
    const vault = vaultFromError(first.stderr);
    if (legacy) rmSync(join(dir, "state"), { recursive: true, force: true });

    const before = await txCount();
    const resumed = await run(dir, ["--resume-vault", vault]);
    assert.equal(resumed.code, 0, resumed.stderr);
    const out = parseOutput(resumed.stdout) as { vault: string; resumed: boolean; checks: Record<string, boolean> };
    assert.equal(out.vault.toLowerCase(), vault.toLowerCase());
    assert.equal(out.resumed, true);
    assert.deepEqual(out.checks, { pausedBlocked: true, revokedBlocked: true, aspExpiryBlocked: true });
    assert.equal(resumed.sends.some((a) => a.includes("--create")), false);
    const completedBefore = legacy ? 5 : 3;
    assert.equal(await txCount() - before, 11 - completedBefore);
    assert.equal(BigInt(await call("eth_getBalance", [vault])), 0n);

    const again = await run(dir, ["--resume-vault", vault]);
    assert.equal(again.code, 0, again.stderr);
    assert.equal(again.sends.length, 0);
  });
}

test("resume finishes the last withdrawal without historical RPC data or a checkpoint", { skip, timeout: 120000 }, async () => {
  const dir = mkdtempSync(join(root, "pruned-"));
  lag = false;
  const second = hashWords([domain("private-agent-mandate/id/v1"), SENDER as Hex, 1n]);
  const withdraw = selector("withdrawMandate(bytes32,address,uint256)") + second.slice(2);
  const first = await run(dir, [], [{ selector: withdraw, kind: "stop" }]);
  assert.equal(first.code, 1, first.stderr);
  const vault = vaultFromError(first.stderr);
  rmSync(join(dir, "state"), { recursive: true, force: true });
  assert.equal(BigInt(await call("eth_getBalance", [vault])), 100000000000000n);

  pruned = true;
  historicalRequests = 0;
  try {
    const before = await txCount();
    const resumed = await run(dir, ["--resume-vault", vault]);
    assert.equal(resumed.code, 0, resumed.stderr);
    const out = parseOutput(resumed.stdout) as { vault: string; agent: string };
    assert.equal(out.vault.toLowerCase(), vault.toLowerCase());
    const firstMandate = hashWords([domain("private-agent-mandate/id/v1"), SENDER as Hex, 0n]);
    const stored = await call("eth_call", [{ to: vault, data: selector("getMandate(bytes32)") + firstMandate.slice(2) }, "latest"]) as string;
    assert.equal(out.agent.toLowerCase(), ("0x" + stored.slice(2 + 64 + 24, 2 + 128)).toLowerCase());
    assert.equal(resumed.sends.length, 1);
    assert.equal(await txCount(), before + 1);
    assert.equal(BigInt(await call("eth_getBalance", [vault])), 0n);

    const again = await run(dir, ["--resume-vault", vault]);
    assert.equal(again.code, 0, again.stderr);
    parseOutput(again.stdout);
    assert.equal(again.sends.length, 0);
    assert.equal(historicalRequests, 0);
  } finally {
    pruned = false;
  }
});

test("checkpoint resumes after payment without historical RPC data", { skip, timeout: 120000 }, async () => {
  const dir = mkdtempSync(join(root, "pruned-checkpoint-"));
  lag = false;
  const first = await run(dir, [], [{ selector: selector("pauseMandate(bytes32)"), kind: "stop" }]);
  assert.equal(first.code, 1, first.stderr);
  const vault = vaultFromError(first.stderr);
  pruned = true;
  historicalRequests = 0;
  try {
    const resumed = await run(dir, ["--resume-vault", vault]);
    assert.equal(resumed.code, 0, resumed.stderr);
    parseOutput(resumed.stdout);
    assert.equal(historicalRequests, 0);
    assert.equal(BigInt(await call("eth_getBalance", [vault])), 0n);
  } finally {
    pruned = false;
  }
});
