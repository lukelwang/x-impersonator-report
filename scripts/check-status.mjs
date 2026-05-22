#!/usr/bin/env node
// Check whether a list of X handles still exist, are suspended, or deleted.
// Usage:
//   node check-status.mjs handle1 handle2 ...
//   node check-status.mjs --from runs/<file>.jsonl     # read reported handles from a run log
//   node check-status.mjs --watch 600                  # poll every N seconds until all gone
//
// Output: JSONL per handle: {handle, status, evidence}
//   status ∈ active | suspended | not_found | error
// X surfaces these states with distinct page text on the public profile URL.

import { chromium } from "playwright";
import { readFileSync, mkdirSync, appendFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
const flag = (k, def) => { const i = args.indexOf(k); return i === -1 ? def : args[i + 1]; };
const has = (k) => args.includes(k);

// Strip flag values (anything immediately after a known flag) before treating remaining args as handles.
const KNOWN_FLAGS_WITH_VALUE = new Set(["--from", "--cdp", "--watch"]);
const skipIdx = new Set();
for (let i = 0; i < args.length; i++) {
  if (KNOWN_FLAGS_WITH_VALUE.has(args[i])) skipIdx.add(i + 1);
}
let handles = args
  .filter((a, i) => !a.startsWith("--") && !skipIdx.has(i) && !/^\d+$/.test(a))
  .map((h) => h.replace(/^@/, ""));
const fromPath = flag("--from", null);
if (fromPath) {
  const text = readFileSync(fromPath, "utf8");
  const seen = new Set();
  for (const line of text.split("\n")) {
    if (!line.trim()) continue;
    try {
      const obj = JSON.parse(line);
      if (obj.event === "reported" && obj.author) seen.add(obj.author.split("/")[0]);
      if (obj.event === "flagged" && obj.author) seen.add(obj.author.split("/")[0]);
    } catch {}
  }
  handles = [...seen];
}
const watchSec = has("--watch") ? parseInt(flag("--watch", "600"), 10) : 0;

if (!handles.length) {
  console.error("usage: check-status.mjs @h1 @h2 ... | --from <runfile.jsonl> [--watch N]");
  process.exit(2);
}

const runsDir = join(__dirname, "..", "runs");
mkdirSync(runsDir, { recursive: true });
const logPath = join(runsDir, `status-${new Date().toISOString().replace(/[:.]/g, "-")}.jsonl`);
const log = (obj) => { const l = JSON.stringify({ t: Date.now(), ...obj }); appendFileSync(logPath, l + "\n"); console.log(l); };

const CDP_URL = flag("--cdp", process.env.CDP_URL) || (has("--cdp") ? "http://localhost:9222" : null);
const userDataDir = process.env.CHROME_USER_DATA_DIR
  || join(__dirname, "..", "chrome-profile");
mkdirSync(userDataDir, { recursive: true });

let ctx, browser, cdpPage = null;
if (CDP_URL) {
  const url = CDP_URL === "true" || CDP_URL === "" ? "http://localhost:9222" : CDP_URL;
  browser = await chromium.connectOverCDP(url);
  ctx = browser.contexts()[0] || (await browser.newContext());
  cdpPage = await ctx.newPage(); // dedicated tab — never hijack the scanner's tab
} else {
  ctx = await chromium.launchPersistentContext(userDataDir, { channel: "chrome", headless: true });
}
const page = cdpPage || ctx.pages()[0] || (await ctx.newPage());

async function checkOne(h) {
  try {
    const resp = await page.goto(`https://x.com/${h}`, { waitUntil: "domcontentloaded", timeout: 30000 });
    const status = resp ? resp.status() : 0;
    await page.waitForTimeout(1200);
    const body = await page.evaluate(() => document.body?.innerText || "");
    // Signals X uses on the public profile route:
    //   Suspended  → page text contains "Account suspended" + "X suspends accounts which violate the X Rules"
    //   Deleted    → "This account doesn't exist" or "Hmm...this page doesn't exist"
    //   Active     → bio/timeline renders; presence of [data-testid="UserName"] or follower count
    if (/Account suspended/i.test(body) || /X suspends accounts which violate/i.test(body)) {
      return { status: "suspended", http: status, evidence: "Account suspended" };
    }
    if (/this account doesn(?:'|’)t exist/i.test(body) || /page doesn(?:'|’)t exist/i.test(body)) {
      return { status: "not_found", http: status, evidence: "doesn't exist" };
    }
    const hasProfile = await page.locator('[data-testid="UserName"], [data-testid="UserProfileHeader_Items"]').first().count();
    if (hasProfile) return { status: "active", http: status, evidence: "profile rendered" };
    return { status: "error", http: status, evidence: "ambiguous page" };
  } catch (e) {
    return { status: "error", http: 0, evidence: String(e).slice(0, 200) };
  }
}

async function sweep() {
  const results = [];
  for (const h of handles) {
    const r = await checkOne(h);
    log({ event: "status", handle: h, ...r });
    results.push({ handle: h, ...r });
  }
  return results;
}

let pass = 0;
while (true) {
  pass++;
  const results = await sweep();
  const active = results.filter((r) => r.status === "active").length;
  log({ event: "sweep_done", pass, total: results.length, active,
        suspended: results.filter((r) => r.status === "suspended").length,
        not_found: results.filter((r) => r.status === "not_found").length,
        error: results.filter((r) => r.status === "error").length });
  if (!watchSec || active === 0) break;
  await new Promise((r) => setTimeout(r, watchSec * 1000));
}

if (browser) {
  if (cdpPage) await cdpPage.close().catch(() => {});
  await browser.close().catch(() => {});
} else { await ctx.close(); }
