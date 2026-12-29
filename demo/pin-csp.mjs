// Pins sha256 hashes of the inline <script> and <style> into the CSP meta tag.
// Usage: node demo/pin-csp.mjs [--check] [file]. Offline, no dependencies.
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const args = process.argv.slice(2);
const check = args.includes("--check");
const file = args.find((a) => !a.startsWith("--")) ?? new URL("./agent-mandate-demo.html", import.meta.url).pathname;
const html = readFileSync(file, "utf8");
const body = (tag) => {
  const m = html.match(new RegExp(`<${tag}>([\\s\\S]*?)</${tag}>`));
  if (!m) throw new Error(`no inline <${tag}>`);
  return m[1];
};
const h = (s) => "sha256-" + createHash("sha256").update(s, "utf8").digest("base64");
const sh = h(body("script")), st = h(body("style"));
const next = html
  .replace(/script-src 'sha256-[^']*'/, `script-src '${sh}'`)
  .replace(/style-src 'sha256-[^']*'/, `style-src '${st}'`);
if (check) {
  if (next !== html) { console.error("CSP hashes are stale; run node demo/pin-csp.mjs"); process.exit(1); }
  console.log("CSP hashes match:", sh, st);
} else {
  writeFileSync(file, next);
  console.log("pinned", sh, st);
}
