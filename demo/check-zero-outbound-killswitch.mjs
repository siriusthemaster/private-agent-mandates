// Local headless-browser check: 0 outbound calls and 0 writes across fetch, XHR, WebSocket, storage,
// IndexedDB, clipboard and beacon while the demo derives and shows its digest and addresses; kill-switch
// monotonicity; reload behaviour. Offline, local Chrome only. Usage: node demo/check-zero-outbound-killswitch.mjs
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const chrome = process.env.CHROME ?? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const page = fileURLToPath(new URL("./agent-mandate-demo.html", import.meta.url));
const dir = mkdtempSync(join(tmpdir(), "mandate-demo-zo-"));
const port = 9800 + Math.floor(Math.random() * 500);
const proc = spawn(chrome, ["--headless=new", `--remote-debugging-port=${port}`, `--user-data-dir=${dir}`, "--no-first-run", "--disable-gpu", "about:blank"], { stdio: "ignore" });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let failures = 0;
const ok = (c, msg) => { console.log((c ? "PASS " : "FAIL ") + msg); if (!c) failures++; };

// Installed before any page script runs. Every sink records into window.__sinks and keeps working only as a recorder.
const SPY = `(() => {
  const s = (window.__sinks = []);
  const rec = (n) => s.push(n);
  window.fetch = function () { rec("fetch"); return Promise.reject(new Error("blocked")); };
  window.XMLHttpRequest = function () { rec("xhr"); };
  window.WebSocket = function () { rec("websocket"); };
  window.EventSource = function () { rec("eventsource"); };
  const st = (n) => ({ getItem() { rec(n + ".get"); return null; }, setItem() { rec(n + ".set"); }, removeItem() { rec(n + ".remove"); }, clear() { rec(n + ".clear"); }, key() { rec(n + ".key"); return null; }, length: 0 });
  for (const n of ["localStorage", "sessionStorage"]) Object.defineProperty(window, n, { value: st(n), configurable: true });
  Object.defineProperty(window, "indexedDB", { value: { open() { rec("indexedDB.open"); return {}; }, deleteDatabase() { rec("indexedDB.delete"); return {}; } }, configurable: true });
  Object.defineProperty(navigator, "clipboard", { value: { writeText() { rec("clipboard.write"); return Promise.resolve(); }, readText() { rec("clipboard.read"); return Promise.resolve(""); }, write() { rec("clipboard.write"); return Promise.resolve(); } }, configurable: true });
  navigator.sendBeacon = function () { rec("beacon"); return true; };
  const dc = Object.getOwnPropertyDescriptor(Document.prototype, "cookie");
  Object.defineProperty(document, "cookie", { get() { rec("cookie.get"); return ""; }, set() { rec("cookie.set"); }, configurable: true });
  const ex = document.execCommand; document.execCommand = function (c) { if (c === "copy" || c === "cut") rec("clipboard.exec"); return false; };
  window.open = function () { rec("window.open"); return null; };
})();`;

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
  await send("Page.addScriptToEvaluateOnNewDocument", { source: SPY });
  const load = async () => { await send("Page.navigate", { url: "file://" + page }); await sleep(700); };

  const st = () => ev(`document.getElementById('status').textContent`);
  const stage = () => ev(`Number(document.getElementById('status').dataset.stage)`);
  const dis = (b) => ev(`document.getElementById('${b}').disabled`);
  const click = (b) => ev(`document.getElementById('${b}').click()`);
  const setv = (i, v) => ev(`(()=>{const e=document.getElementById('${i}');e.value='${v}';e.dispatchEvent(new Event('input'))})()`);
  const logs = () => ev(`[...document.querySelectorAll('#log li')].map(l=>l.textContent)`);
  const sinks = () => ev(`window.__sinks.slice()`);
  const text = () => ev(`document.body.innerText`);

  await load();
  ok((await ev(`Array.isArray(window.__sinks)`)) === true, "spies installed before page script");

  // Derive + show: create mandate shows a policy digest; page lists addresses. None of it may touch any sink.
  await setv("cap", "100"); await click("b-create");
  const body = await text();
  const addrs = body.match(/0x[0-9a-fA-F]+/g) ?? [];
  const allowedAddrs = new Set(["0x000000000000000000000000000000000000a001", "0x000000000000000000000000000000000000a002", "0x000000000000000000000000000000000000a003", "0x000000000000000000000000000000000000dead"]);
  const digestText = await ev(`document.getElementById('s-dig').textContent`);
  ok(/^0x[0-9a-f]{8}$/.test(digestText), "policy digest shown is the 8-hex demo digest: " + digestText);
  const others = addrs.filter((a) => !allowedAddrs.has(a.toLowerCase()) && a !== digestText);
  ok(others.length === 0, "only fixed demo labels and the demo digest are shown; no derived stealth, receive or on-chain address: " + JSON.stringify(others));
  ok(!/st:eth:|meta-address|stealth/i.test(body), "no stealth meta-address string is rendered");
  ok(!(await ev(`!!document.querySelector('[data-chain-id],[data-vault],[data-deployment]')`)), "demo exposes no chain or deployment config, so shows no config-gated address");

  // Drive every action, including rejected ones.
  await click("b-pay");                                                  // allowed
  await ev(`(()=>{const e=document.getElementById('to');e.value='3';e.dispatchEvent(new Event('input'))})()`);
  await click("b-pay");                                                  // not allowed
  await setv("amt", "99999"); await click("b-pay");                      // over cap (disabled by range)
  await click("b-day");
  ok((await sinks()).length === 0, "0 outbound calls and 0 writes after create, pay, reject and clock advance: " + JSON.stringify(await sinks()));

  // Kill switch: status sampled after every action, never decreases.
  await load();
  await setv("expiry", "2"); await click("b-create");
  let last = await stage(); let monotone = true;
  const step = async (fn) => { await fn(); const s = await stage(); if (s < last) monotone = false; last = s; };
  await ev(`(()=>{const e=document.getElementById('to');e.value='0';e.dispatchEvent(new Event('input'))})()`);
  await step(() => click("b-pay"));
  await step(() => click("b-kill"));
  ok((await stage()) === 4, "revoked stage reached");
  const before = await logs();
  const rejectedBefore = before.filter((l) => l.includes("REJECTED")).length;
  for (let i = 0; i < 20; i++) {
    await step(() => click("b-pay"));                                    // programmatic click on disabled button
    await step(() => ev(`document.getElementById('b-pay').dispatchEvent(new MouseEvent('click',{bubbles:true}))`));
    await step(() => ev(`document.getElementById('b-pay').dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true}))`));
    await step(() => click("b-create"));                                 // cannot re-create
    await step(() => click("b-kill"));
    await step(() => click("b-day"));
    await step(() => setv("amt", String(1 + i)));
  }
  const after = await logs();
  ok(!after.slice(before.length).some((l) => l.includes("ALLOWED")), "no ALLOWED entry after revoke over 20 rounds of forced attempts");
  ok(after.length === before.length + 20, "only clock-advance log entries were added after revoke (" + (after.length - before.length) + ")");
  ok(after.filter((l) => l.includes("REJECTED")).length === rejectedBefore, "no phantom decision rows after revoke");
  ok(monotone, "status stage never moved backward across forced attempts, expiry passing and re-clicks");
  ok((await st()) === "Status: mandate revoked, spends blocked", "final status stays revoked after expiry passed");
  ok(await dis("b-pay") && await dis("b-create") && await dis("b-kill"), "pay, create and kill remain disabled");
  ok(await ev(`document.getElementById('s-exp').textContent.includes('revoked')`), "expiry row says revoked, not expired");
  ok((await sinks()).length === 0, "0 outbound calls and 0 writes through the kill-switch run: " + JSON.stringify(await sinks()));

  // Reload: demo is in-memory by design. It must come back clean: no stored state, no phantom rows, no writes.
  await load();
  ok((await logs()).length === 0, "after reload the decision log is empty: 0 phantom rows");
  ok((await st()) === "Status: no mandate yet", "after reload status is the initial stage (no persisted state)");
  ok((await sinks()).length === 0, "reload read and wrote nothing from storage, IndexedDB or cookies: " + JSON.stringify(await sinks()));
  ok(requests.filter((u) => !u.startsWith("file://")).length === 0, "0 non-file network requests (" + requests.length + " total)");
  ok(problems.length === 0, "0 console/CSP/exception problems " + JSON.stringify(problems));
  ws.close();
}
try { await main(); } catch (e) { console.error(e); failures++; }
proc.kill(); await sleep(300); rmSync(dir, { recursive: true, force: true });
console.log(failures === 0 ? "ALL PASS" : failures + " FAILED");
process.exit(failures ? 1 : 0);
