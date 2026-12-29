// Local headless-browser check for agent-mandate-demo.html. Offline: no network, no external RPC.
// Usage: node demo/check-headless.mjs   (needs a local Chrome/Chromium; set CHROME to override)
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const chrome = process.env.CHROME ?? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const page = fileURLToPath(new URL("./agent-mandate-demo.html", import.meta.url));
const dir = mkdtempSync(join(tmpdir(), "mandate-demo-"));
const port = 9300 + Math.floor(Math.random() * 500);
const proc = spawn(chrome, ["--headless=new", `--remote-debugging-port=${port}`, `--user-data-dir=${dir}`, "--no-first-run", "--disable-gpu", "about:blank"], { stdio: "ignore" });

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let failures = 0;
const ok = (c, msg) => { console.log((c ? "PASS " : "FAIL ") + msg); if (!c) failures++; };

async function main() {
  let targets;
  for (let i = 0; i < 50; i++) { try { targets = await (await fetch(`http://127.0.0.1:${port}/json`)).json(); break; } catch { await sleep(200); } }
  const t = targets.find((x) => x.type === "page");
  const ws = new WebSocket(t.webSocketDebuggerUrl);
  await new Promise((r) => (ws.onopen = r));
  let id = 0; const pending = new Map(); const problems = []; const requests = [];
  ws.onmessage = (e) => {
    const m = JSON.parse(e.data);
    if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); return; }
    if (m.method === "Runtime.consoleAPICalled") problems.push("console." + m.params.type);
    if (m.method === "Runtime.exceptionThrown") problems.push("exception " + m.params.exceptionDetails.text);
    if (m.method === "Log.entryAdded" && ["error", "warning"].includes(m.params.entry.level)) problems.push("log " + m.params.entry.text);
    if (m.method === "Network.requestWillBeSent") requests.push(m.params.request.url);
  };
  const send = (method, params = {}) => new Promise((r) => { const i = ++id; pending.set(i, r); ws.send(JSON.stringify({ id: i, method, params })); });
  const ev = async (expr) => (await send("Runtime.evaluate", { expression: expr, returnByValue: true })).result.result.value;
  for (const d of ["Runtime", "Log", "Network", "Page"]) await send(d + ".enable");
  await send("Network.emulateNetworkConditions", { offline: true, latency: 0, downloadThroughput: 0, uploadThroughput: 0 });
  await send("Page.navigate", { url: "file://" + page });
  await sleep(800);

  const cspMeta = await ev(`document.querySelector('meta[http-equiv="Content-Security-Policy"]').content`);
  ok(/script-src 'sha256-/.test(cspMeta) && !/unsafe-/.test(cspMeta) && /connect-src 'none'/.test(cspMeta), "CSP is hash-pinned, no unsafe-*, connect-src none");
  const st = () => ev(`document.getElementById('status').textContent`);
  const dis = (id) => ev(`(()=>{const b=document.getElementById('${id}');return b.disabled?document.getElementById('${id.replace("b-", "w-")}').textContent:''})()`);
  const click = (id) => ev(`document.getElementById('${id}').click()`);
  const setv = (id, v) => ev(`(()=>{const e=document.getElementById('${id}');e.value='${v}';e.dispatchEvent(new Event('input'))})()`);
  const lastLog = () => ev(`document.querySelector('#log li:last-child')?.textContent ?? ''`);

  ok((await st()) === "Status: no mandate yet", "initial status");
  for (const b of ["b-pay", "b-day", "b-kill"]) ok((await dis(b)).startsWith("Disabled: "), `${b} disabled with reason before mandate: ${await dis(b)}`);
  await setv("cap", "0");
  ok((await dis("b-create")).includes("cap must be"), "create disabled for bad cap: " + (await dis("b-create")));
  await setv("cap", "100");
  await click("b-create");
  ok((await st()) === "Status: mandate active", "mandate active");
  ok((await dis("b-create")).includes("already created"), "create disabled after creation");
  await setv("amt", "30"); await ev(`(()=>{const e=document.getElementById('to');e.value='0';e.dispatchEvent(new Event('input'))})()`);
  await click("b-pay");
  ok((await lastLog()).includes("ALLOWED 30 to Vendor A"), "allowed spend: " + (await lastLog()));
  ok((await st()) === "Status: agent spending under policy", "status moved to spending");
  await ev(`(()=>{const e=document.getElementById('to');e.value='3';e.dispatchEvent(new Event('input'))})()`);
  await click("b-pay");
  ok((await lastLog()).includes("recipient not allowed"), "rejected unlisted recipient: " + (await lastLog()));
  await ev(`(()=>{const e=document.getElementById('to');e.value='1';e.dispatchEvent(new Event('input'))})()`);
  await setv("amt", "71"); await click("b-pay");
  ok((await lastLog()).includes("cap exceeded"), "rejected over cap: " + (await lastLog()));
  ok((await st()) === "Status: agent spending under policy", "rejections do not move status");
  await setv("amt", "70"); await click("b-pay");
  ok((await lastLog()).includes("ALLOWED 70"), "spend to exact cap allowed");
  await click("b-day");
  await setv("amt", "100"); await click("b-pay");
  ok((await lastLog()).includes("ALLOWED 100"), "cap resets next period");
  await click("b-kill");
  ok((await st()) === "Status: mandate revoked, spends blocked", "revoked status");
  for (const b of ["b-pay", "b-kill", "b-create"]) ok((await dis(b)).startsWith("Disabled: "), `${b} disabled after revoke: ${await dis(b)}`);
  await click("b-pay");
  ok(!(await lastLog()).includes("ALLOWED") || (await lastLog()).includes("KILL"), "forced click on disabled pay does nothing");
  await click("b-day"); await click("b-day"); await click("b-day");
  ok((await st()) === "Status: mandate revoked, spends blocked", "status does not move backward after expiry passes");

  // expiry path on fresh load
  await send("Page.navigate", { url: "file://" + page }); await sleep(600);
  await setv("expiry", "1"); await click("b-create"); await click("b-day");
  ok((await st()) === "Status: mandate expired, spends blocked", "expired status");
  ok((await dis("b-pay")).includes("mandate expired"), "pay disabled: " + (await dis("b-pay")));

  ok(requests.filter((u) => !u.startsWith("file://")).length === 0, "0 non-file network requests (" + requests.length + " total)");
  ok(problems.length === 0, "0 console/CSP/exception problems " + JSON.stringify(problems));
  ws.close();
}
try { await main(); } catch (e) { console.error(e); failures++; }
proc.kill(); await sleep(300); rmSync(dir, { recursive: true, force: true });
console.log(failures === 0 ? "ALL PASS" : failures + " FAILED");
process.exit(failures ? 1 : 0);
