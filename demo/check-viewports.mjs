// Local headless viewport check for agent-mandate-demo.html at desktop (1440) and mobile (390), device scale factor 3.
// Offline: no network, no external RPC. Usage: node demo/check-viewports.mjs [--shots DIR]
// Asserts: 0 console/CSP/exception problems, 0 non-file requests, no horizontal overflow, every disabled
// button shows a non-empty "Disabled: <reason>" that is visible, wired by aria-describedby and not clipped,
// and on mobile every enabled or disabled button is at least 44 CSS px tall.
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const chrome = process.env.CHROME ?? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const page = fileURLToPath(new URL("./agent-mandate-demo.html", import.meta.url));
const si = process.argv.indexOf("--shots");
const shots = si > 0 ? process.argv[si + 1] : null;
if (shots) mkdirSync(shots, { recursive: true });
const dir = mkdtempSync(join(tmpdir(), "mandate-vp-"));
const port = 9800 + Math.floor(Math.random() * 500);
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
  let id = 0; const pending = new Map(); let problems = []; let requests = [];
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

  const click = (i) => ev(`document.getElementById('${i}').click()`);
  const audit = (name, mobile) => ev(`(()=>{
    const out = { overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth, bad: [] };
    for (const b of document.querySelectorAll('button')) {
      const r = b.getBoundingClientRect();
      if (${mobile} && r.height < 43.5) out.bad.push(b.id + ' height ' + r.height);
      if (r.right > innerWidth + 0.5 || r.left < -0.5) out.bad.push(b.id + ' outside viewport');
      const w = document.getElementById(b.id.replace('b-', 'w-'));
      if (b.disabled) {
        const wr = w.getBoundingClientRect();
        if (!/^Disabled: \\S/.test(w.textContent)) out.bad.push(b.id + ' disabled without reason');
        if (b.getAttribute('aria-describedby') !== w.id) out.bad.push(b.id + ' reason not linked');
        if (wr.height < 1 || wr.right > innerWidth + 0.5 || w.scrollWidth > w.clientWidth + 1) out.bad.push(b.id + ' reason hidden or clipped');
      } else if (w.textContent !== '') out.bad.push(b.id + ' enabled but shows reason');
    }
    return out; })()`);
  const shot = async (n) => {
    if (!shots) return;
    const r = await send("Page.captureScreenshot", { format: "png", captureBeyondViewport: true });
    writeFileSync(join(shots, n + ".png"), Buffer.from(r.result.data, "base64"));
  };

  for (const vp of [{ name: "desktop-1440", w: 1440, h: 900, mobile: false }, { name: "mobile-390", w: 390, h: 844, mobile: true }]) {
    problems = []; requests = [];
    await send("Emulation.setDeviceMetricsOverride", { width: vp.w, height: vp.h, deviceScaleFactor: 3, mobile: vp.mobile });
    await send("Page.navigate", { url: "file://" + page }); await sleep(700);
    const dpr = await ev("devicePixelRatio");
    ok(dpr === 3, `${vp.name} device scale factor 3 (got ${dpr})`);
    ok((await ev("innerWidth")) === vp.w, `${vp.name} innerWidth ${vp.w}`);
    const stages = [
      ["initial", async () => {}],
      ["bad-cap", async () => { await ev(`(()=>{const e=document.getElementById('cap');e.value='0';e.dispatchEvent(new Event('input'))})()`); }],
      ["active", async () => { await ev(`(()=>{const e=document.getElementById('cap');e.value='100';e.dispatchEvent(new Event('input'))})()`); await click("b-create"); await click("b-pay"); }],
      ["revoked", async () => { await click("b-kill"); }],
    ];
    for (const [n, fn] of stages) {
      await fn(); await sleep(80);
      const a = await audit(n, vp.mobile);
      ok(a.overflow <= 0, `${vp.name}/${n} no horizontal overflow (${a.overflow}px)`);
      ok(a.bad.length === 0, `${vp.name}/${n} buttons and disabled reasons ok ${JSON.stringify(a.bad)}`);
      await shot(`${vp.name}-${n}`);
    }
    ok(requests.filter((u) => !u.startsWith("file://")).length === 0, `${vp.name} 0 non-file requests`);
    ok(problems.length === 0, `${vp.name} 0 console/CSP/exception problems ${JSON.stringify(problems)}`);
  }
  ws.close();
}
try { await main(); } catch (e) { console.error(e); failures++; }
proc.kill(); await sleep(300); rmSync(dir, { recursive: true, force: true });
console.log(failures === 0 ? "ALL PASS" : failures + " FAILED");
process.exit(failures ? 1 : 0);
