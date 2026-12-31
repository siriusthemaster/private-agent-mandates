import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createServer, type Server } from "node:http";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync, chmodSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join, resolve } from "node:path";
import { keccakHex, utf8 } from "../src/bytes.ts";

const FAKE_CAST = "const fs = require(\"fs\");\nconst args = process.argv.slice(2);\nconst key = \"abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789\";\nconst ksIndex = args.indexOf(\"--keystore\");\nconst pfIndex = args.indexOf(\"--password-file\");\nconst record = { args, env: process.env };\nif (ksIndex >= 0) {\n  record.keystore = fs.readFileSync(args[ksIndex + 1], \"utf8\");\n  record.fileMode = fs.statSync(args[ksIndex + 1]).mode & 0o777;\n  record.dirMode = fs.statSync(require(\"path\").dirname(args[ksIndex + 1])).mode & 0o777;\n  record.passwordMode = fs.statSync(args[pfIndex + 1]).mode & 0o777;\n}\nfs.appendFileSync(process.env.FAKE_LOG, JSON.stringify(record) + \"\\n\");\nconst mode = process.env.FAKE_MODE;\nfunction fail() {\n  if (mode === \"empty\") process.exit(1);\n  if (mode !== \"json\" && mode !== \"deploy\") {\n    console.error(\"Error: execution reverted, data: 0x2c49223e\");\n    console.error(\"leaked 0x\" + key + \" \" + key.toUpperCase());\n  }\n  if (mode === \"json\") {\n    console.log(JSON.stringify({ errors: [{ message: \"execution reverted, data: 0x2c49223e 0x\" + key }] }));\n  }\n  process.exit(1);\n}\nif (args[0] === \"wallet\") {\n  if (mode === \"address\") fail();\n  console.log(\"0x1111111111111111111111111111111111111111\");\n} else if (args[0] === \"compute-address\") {\n  console.log(\"0x2222222222222222222222222222222222222222\");\n} else if (args[0] === \"abi-encode\" || args[0] === \"calldata\") {\n  console.log(\"0x12345678\");\n} else if (args[0] === \"send\") {\n  if (args.includes(\"--create\") && mode !== \"deploy\") {\n    console.log(\"0x\" + \"11\".repeat(32));\n  } else fail();\n} else process.exit(2);\n";

// Public, deterministic test-only key. Never used on a public network.
const BARE = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
const KEY = "0x" + BARE;
let root: string;
let server: Server;
let url: string;
let simulationReverts = true;
let deployedNonce = false;

before(async () => {
  root = mkdtempSync(join(tmpdir(), "mandates-cli-test-"));
  const sdk = resolve(import.meta.dirname, "..");
  mkdirSync(join(root, "protocol", "sdk"), { recursive: true });
  cpSync(join(sdk, "src"), join(root, "protocol", "sdk", "src"), { recursive: true });
  cpSync(join(sdk, "vendor"), join(root, "protocol", "sdk", "vendor"), { recursive: true });
  cpSync(join(sdk, "package.json"), join(root, "protocol", "sdk", "package.json"));
  mkdirSync(join(root, "protocol", "out", "PrivateAgentMandateVault.sol"), { recursive: true });
  writeFileSync(join(root, "protocol", "out", "PrivateAgentMandateVault.sol", "PrivateAgentMandateVault.json"),
    JSON.stringify({ bytecode: { object: "0x6000" }, abi: [{ type: "error", name: "NotOwnerOrGuardian", inputs: [] }] }));
  mkdirSync(join(root, "bin"));
  const fake = join(root, "bin", "cast");
  writeFileSync(fake, "#!" + process.execPath + "\n" + FAKE_CAST);
  chmodSync(fake, 0o755);
  server = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => { body += c; });
    req.on("end", () => {
      const d = JSON.parse(body) as { id: number; method: string };
      let out: unknown = { jsonrpc: "2.0", id: d.id, result: "0xaa36a7" };
      const ok = (result: unknown) => ({ jsonrpc: "2.0", id: d.id, result });
      if (d.method === "eth_getTransactionCount") out = ok(deployedNonce ? "0x1" : "0x0");
      if (d.method === "eth_blockNumber") out = ok("0x1");
      if (d.method === "eth_getBlockByNumber") out = ok({ timestamp: "0x1", transactions: [] });
      if (d.method === "eth_getTransactionReceipt") {
        deployedNonce = true;
        out = ok({ transactionHash: "0x" + "11".repeat(32), contractAddress: "0x2222222222222222222222222222222222222222", gasUsed: "0x1", status: "0x1", blockNumber: "0x1" });
      }
      if (d.method === "eth_call") {
        out = simulationReverts
          ? { jsonrpc: "2.0", id: d.id, error: { code: 3, message: "execution reverted " + KEY, data: keccakHex(utf8("NotOwnerOrGuardian()")).slice(0, 10) } }
          : { jsonrpc: "2.0", id: d.id, result: "0x" };
      }
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify(out));
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const addr = server.address();
  assert(addr && typeof addr !== "string");
  url = "http://127.0.0.1:" + addr.port;
});

after(async () => {
  if (server) await new Promise<void>((r) => server.close(() => r()));
  if (root) rmSync(root, { recursive: true, force: true });
});

type Recorded = { args: string[]; env: Record<string, string>; keystore?: string; fileMode?: number; dirMode?: number; passwordMode?: number };

async function run(mode: string, signer = ["--private-key-env", "SEPOLIA_PK"], key = KEY) {
  deployedNonce = false;
  const dir = mkdtempSync(join(root, "run-"));
  const log = join(dir, "log.jsonl");
  const child = spawn(process.execPath, [
    join(root, "protocol", "sdk", "src", "cli.ts"), "cycle",
    "--rpc", url, "--expected-chain", "11155111", ...signer,
  ], {
    env: {
      PATH: join(root, "bin") + delimiter + (process.env["PATH"] ?? ""),
      TMPDIR: dir,
      HOME: dir,
      MANDATES_CYCLE_STATE_DIR: join(dir, "cycle-state"),
      MANDATES_CLI_DELAY_MS: "5",
      FAKE_LOG: log,
      FAKE_MODE: mode,
      SEPOLIA_PK: key,
      ETH_PRIVATE_KEY: key,
    },
  });
  let stdout = "", stderr = "";
  child.stdout.on("data", (c) => { stdout += c; });
  child.stderr.on("data", (c) => { stderr += c; });
  const code = await new Promise<number | null>((r, reject) => {
    child.on("error", reject);
    child.on("close", r);
  });
  const calls: Recorded[] = existsSync(log)
    ? readFileSync(log, "utf8").trim().split("\n").map((l) => JSON.parse(l) as Recorded)
    : [];
  return { code, stdout, stderr, calls, remaining: readdirSync(dir).filter((x) => x.startsWith("mandates-signer-")) };
}

for (const mode of ["stderr", "json", "deploy", "address", "empty"]) {
  test("CLI keeps private key out of argv, child environment and error output: " + mode, async () => {
    simulationReverts = mode !== "empty";
    const r = await run(mode);
    assert.equal(r.code, 1, r.stderr);
    assert.match(r.stderr, /Command failed: cast/);
    assert.equal((r.stdout + r.stderr).toLowerCase().includes(BARE), false);
    assert(r.calls.length > 0);
    for (const c of r.calls) {
      assert.equal(JSON.stringify(c.args).toLowerCase().includes(BARE), false);
      assert.equal(c.args.includes("--private-key"), false);
      assert.equal(Object.values(c.env).some((v) => v.toLowerCase().includes(BARE)), false);
      if (c.keystore) assert.equal(c.keystore.toLowerCase().includes(BARE), false);
    }
    const signed = r.calls.filter((c) => c.args[0] === "send" || c.args[0] === "wallet");
    assert(signed.length > 0);
    for (const c of signed) {
      assert(c.args.includes("--keystore"));
      assert.equal(c.fileMode, 0o600);
      assert.equal(c.passwordMode, 0o600);
      assert.equal(c.dirMode, 0o700);
    }
    assert.deepEqual(r.remaining, []);
    if (mode === "stderr") {
      assert.match(r.stderr, /cast stderr:/);
      assert.match(r.stderr, /\[REDACTED\]/);
      assert.match(r.stderr, /Decoded revert: NotOwnerOrGuardian\(\)/);
    } else if (mode === "json") {
      assert.match(r.stderr, /cast stdout:/);
      assert.match(r.stderr, /Decoded revert: NotOwnerOrGuardian\(\)/);
    } else if (mode === "empty") {
      assert.match(r.stderr, /cast returned no error output/);
      assert.match(r.stderr, /Read-only eth_call now succeeds/);
    }
  });
}

test("CLI rejects an invalid private key without printing it", async () => {
  const bad = "invalid-secret-value";
  const r = await run("stderr", ["--private-key-env", "SEPOLIA_PK"], bad);
  assert.equal(r.code, 1);
  assert.match(r.stderr, /must contain a 32-byte hex key/);
  assert.equal(r.stderr.includes(bad), false);
  assert.deepEqual(r.calls, []);
  assert.deepEqual(r.remaining, []);
});

test("CLI preserves named keystore account mode", async () => {
  const r = await run("stderr", ["--account", "mandates-sepolia"]);
  assert.equal(r.code, 1);
  const signed = r.calls.filter((c) => c.args[0] === "send" || c.args[0] === "wallet");
  assert(signed.length > 0);
  for (const c of signed) {
    const i = c.args.indexOf("--account");
    assert.equal(c.args[i + 1], "mandates-sepolia");
  }
  assert.equal((r.stdout + r.stderr).toLowerCase().includes(BARE), false);
});
