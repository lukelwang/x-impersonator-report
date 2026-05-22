#!/usr/bin/env node
// Scan an X handle for impersonator / scam-link replies and (optionally) report them.
// Usage: node scan-and-report.mjs @handle [--dry-run] [--max-posts N] [--max-reports N] [--min-score N]

import { chromium } from "playwright";
import sharp from "sharp";
import { mkdirSync, appendFileSync, readFileSync, writeFileSync, existsSync, renameSync } from "node:fs";
import { homedir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { randomBytes } from "node:crypto";

const __dirname = dirname(fileURLToPath(import.meta.url));

// ---------- args ----------
const args = process.argv.slice(2);
if (args.length === 0) {
  console.error("usage: scan-and-report.mjs @handle [--dry-run] [--max-posts N] [--max-reports N] [--min-score N]");
  process.exit(2);
}
const flag = (k, def) => { const i = args.indexOf(k); return i === -1 ? def : args[i + 1]; };
const has = (k) => args.includes(k);
const collectAll = (k) => {
  const out = [];
  for (let i = 0; i < args.length; i++) if (args[i] === k) out.push(args[i + 1]);
  return out;
};
const handle = args[0].replace(/^@/, "");
// Direct-report mode: pass --target-reply <url> --target-author <handle> repeatedly to skip scanning.
const TARGET_REPLIES = collectAll("--target-reply");
const TARGET_AUTHORS = collectAll("--target-author");
// Focus scan on a single post URL (skip post-list collection).
const SINGLE_POST = flag("--post", null);
const DEBUG = has("--debug");
// Throttle: 25-35s between reports by default. X rate-limits aggressive reporting after ~15 fast hits.
const REPORT_DELAY_MIN_MS = parseInt(flag("--throttle-min", "25000"), 10);
const REPORT_DELAY_MAX_MS = parseInt(flag("--throttle-max", "35000"), 10);
const DRY = has("--dry-run");
const MAX_POSTS = parseInt(flag("--max-posts", "10"), 10);
const MAX_REPORTS = parseInt(flag("--max-reports", "20"), 10);
const MIN_SCORE = parseInt(flag("--min-score", "3"), 10);
// Actions to perform per flagged reply. Comma-separated subset of: report, hide, block.
// "hide" only runs when the logged-in user matches the target handle (X requires post-owner for Hide reply).
const ACTIONS = new Set((flag("--actions", "report") || "report").split(",").map((s) => s.trim()).filter(Boolean));

// ---------- log ----------
const runsDir = join(__dirname, "..", "runs");
mkdirSync(runsDir, { recursive: true });
const logPath = join(runsDir, `${new Date().toISOString().replace(/[:.]/g, "-")}.jsonl`);
const log = (obj) => {
  const line = JSON.stringify({ t: Date.now(), ...obj });
  appendFileSync(logPath, line + "\n");
  console.log(line);
};
process.on("uncaughtException", (e) => { log({ event: "uncaught", msg: String(e).slice(0, 500), stack: e?.stack?.slice(0, 800) }); process.exit(1); });
process.on("unhandledRejection", (e) => { log({ event: "unhandled_rejection", msg: String(e).slice(0, 500), stack: e?.stack?.slice(0, 800) }); process.exit(1); });

// ---------- detection ----------
// Each entry carries a weight; stronger signals like a real t.me/ link weigh more than soft keywords.
const SCAM_PATTERNS = [
  { re: /\bt\.me\/[a-z0-9_]+/i,                                                weight: 3, name: "telegram_link" },
  { re: /\bwa\.me\/\+?\d+/i,                                                   weight: 4, name: "whatsapp_link" },
  { re: /\bapi\.whatsapp\.com\/send/i,                                         weight: 4, name: "whatsapp_api_link" },
  { re: /(telegram|whatsapp)\s+(channel|group|community|join)/i,               weight: 2, name: "messenger_promo" },
  { re: /(join|follow|find)\s+(me|us)\s+on\s+(telegram|whatsapp|signal)/i,     weight: 2, name: "join_me_on" },
  { re: /reply\s+["'']?\w+["'']?\s+to\s+(telegram|whatsapp)/i,                 weight: 4, name: "reply_keyword_to" },
  { re: /\b(dm|pm|inbox)\s+me\s+(for|to|now|asap)/i,                           weight: 2, name: "dm_me_for" },
  { re: /\+\d{10,}\b/,                                                         weight: 2, name: "phone_number" },
  { re: /real[\-\s]?time\s+trade\s+alerts?/i,                                  weight: 3, name: "trade_alert" },
  { re: /entry\s*(&|and)\s*exit\s+points?/i,                                   weight: 3, name: "entry_exit_pitch" },
  { re: /click\s+below\s+to\s+join\s+my\s+(group|channel)/i,                   weight: 3, name: "click_to_join" },
  { re: /(daily\s+live\s+trading|trade\s+recaps?|personal\s+strategy)/i,       weight: 2, name: "tradegroup_menu" },
  { re: /(guaranteed|100%|risk[-\s]?free)\s+profit/i,                          weight: 3, name: "guaranteed_profit" },
  { re: /(forex|crypto|btc|eth|binary)\s+(mentor|coach|signals?|expert)/i,     weight: 2, name: "mentor_pitch" },
  { re: /(bit\.ly|tinyurl\.com|cutt\.ly|rebrand\.ly|t2m\.io)\/\S+/i,           weight: 2, name: "url_shortener" },
  { re: /\b(invest|earn)\s+\$?\d+[k+]?\s+(per|a|each|every)?\s*(day|week)/i,   weight: 3, name: "earn_per_day" },
  { re: /(message|contact)\s+(me|us)\s+on\s+(telegram|whatsapp)/i,             weight: 3, name: "contact_me_on" },
];

function normalizeName(s) {
  if (!s) return "";
  return s
    .normalize("NFKD")
    .replace(/[̀-ͯ]/g, "")
    .replace(/[​-‍﻿️]/g, "")
    .replace(/\p{Extended_Pictographic}/gu, "")
    .replace(/[^\p{L}\p{N}\s]/gu, " ")
    .replace(/\s+/g, " ")
    .trim()
    .toLowerCase();
}

function levenshtein(a, b) {
  if (a === b) return 0;
  const m = a.length, n = b.length;
  if (!m) return n; if (!n) return m;
  const dp = Array.from({ length: m + 1 }, (_, i) => [i, ...Array(n).fill(0)]);
  for (let j = 1; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++)
    for (let j = 1; j <= n; j++)
      dp[i][j] = a[i-1] === b[j-1]
        ? dp[i-1][j-1]
        : 1 + Math.min(dp[i-1][j-1], dp[i-1][j], dp[i][j-1]);
  return dp[m][n];
}

function nameMatches(targetNorm, replyNorm) {
  if (!targetNorm || !replyNorm) return false;
  if (targetNorm === replyNorm) return true;
  if (replyNorm.length < 4) return false;
  return levenshtein(targetNorm, replyNorm) <= 2;
}

function scamHits(text) {
  if (!text) return { names: [], weight: 0 };
  let weight = 0;
  const names = [];
  for (const p of SCAM_PATTERNS) {
    if (p.re.test(text)) { weight += p.weight; names.push(p.name); }
  }
  return { names, weight };
}

// ---------- avatar perceptual hash (dHash) ----------
const avatarCache = new Map(); // url -> bigint hash (0n on failure)
const AVATAR_MATCH_DIST = 30;  // hamming distance (out of 64). Bumped from 14 to tolerate watermark overlays on the same artwork.
// Bump to higher-res variant for better hash stability.
function upgradeAvatarUrl(u) {
  if (!u) return u;
  return u.replace(/_(normal|mini|bigger)\.(jpe?g|png|webp)/i, "_400x400.$2");
}
async function dHash(url) {
  if (!url) return 0n;
  if (avatarCache.has(url)) return avatarCache.get(url);
  try {
    const r = await fetch(url);
    if (!r.ok) throw new Error("http " + r.status);
    const buf = Buffer.from(await r.arrayBuffer());
    const px = await sharp(buf).removeAlpha().grayscale().resize(9, 8, { fit: "fill" }).raw().toBuffer();
    let hash = 0n;
    for (let row = 0; row < 8; row++) {
      for (let col = 0; col < 8; col++) {
        hash = (hash << 1n) | (px[row * 9 + col] > px[row * 9 + col + 1] ? 1n : 0n);
      }
    }
    avatarCache.set(url, hash);
    return hash;
  } catch (e) {
    avatarCache.set(url, 0n);
    return 0n;
  }
}
function hamming(a, b) {
  if (!a || !b) return 64;
  let x = a ^ b;
  let n = 0;
  while (x) { if (x & 1n) n++; x >>= 1n; }
  return n;
}

// ---------- selectors ----------
const SEL = {
  article: 'article[data-testid="tweet"]',
  userName: '[data-testid="User-Name"]',
  tweetText: '[data-testid="tweetText"]',
  caret: '[data-testid="caret"]',
};

// ---------- main ----------
const CDP_URL = flag("--cdp", process.env.CDP_URL) || (has("--cdp") ? "http://localhost:9222" : null);

// Two modes:
//   CDP attach (recommended): connect to a user-launched Chrome with remote-debugging.
//     bash scripts/launch-chrome-cdp.sh   # then log in interactively
//     node scripts/scan-and-report.mjs @handle --cdp
//   Persistent context: launch our own Chrome with a dedicated profile.
const userDataDir = process.env.CHROME_USER_DATA_DIR
  || join(__dirname, "..", "chrome-profile");
mkdirSync(userDataDir, { recursive: true });

log({ event: "start", handle, dry: DRY, maxPosts: MAX_POSTS, maxReports: MAX_REPORTS, minScore: MIN_SCORE,
      mode: CDP_URL ? "cdp" : "persistent", userDataDir: CDP_URL ? null : userDataDir, cdp: CDP_URL, logPath });

let ctx, browser, cdpPage = null;
try {
  if (CDP_URL) {
    const url = CDP_URL === "true" || CDP_URL === "" ? "http://localhost:9222" : CDP_URL;
    browser = await chromium.connectOverCDP(url);
    const contexts = browser.contexts();
    ctx = contexts[0] || (await browser.newContext());
    cdpPage = await ctx.newPage(); // dedicated tab for this run
  } else {
    ctx = await chromium.launchPersistentContext(userDataDir, {
      channel: "chrome",
      headless: false,
      viewport: { width: 1280, height: 900 },
    });
  }
} catch (e) {
  if (/ECONNREFUSED|connect ENOENT/i.test(String(e))) {
    log({ event: "fatal", code: "ECDP", msg: `Could not connect to ${CDP_URL}. Did you run launch-chrome-cdp.sh first?` });
  } else if (/ProcessSingleton|profile.*in use|cannot create/i.test(String(e))) {
    log({ event: "fatal", code: "EPROFILE_LOCKED", msg: "Another Playwright run is using this profile." });
  } else {
    log({ event: "fatal", code: "ELAUNCH", msg: String(e).slice(0, 400) });
  }
  process.exit(1);
}

const page = cdpPage || ctx.pages()[0] || (await ctx.newPage());

async function goto(url) {
  await page.goto(url, { waitUntil: "domcontentloaded", timeout: 45000 });
  await page.waitForTimeout(1500 + Math.random() * 1500);
}

async function isAuthed() {
  const authedSel = '[data-testid="SideNav_AccountSwitcher_Button"], [data-testid="SideNav_NewTweet_Button"], a[data-testid="AppTabBar_Profile_Link"], a[data-testid="AppTabBar_Home_Link"]';
  return (await page.locator(authedSel).first().count()) > 0;
}

async function isLoggedOutBanner() {
  // The "Don't miss out!" log-in banner that only renders for logged-out users.
  return (await page.locator('text=/Don\\u2019t miss what\\u2019s happening|Sign up|Log in/i').first().count()) > 0
      && !(await isAuthed());
}

async function ensureLoggedIn() {
  await goto("https://x.com/home");
  // Be patient: poll for up to 8 seconds before deciding we're logged out (sidebar can be slow).
  for (let i = 0; i < 4; i++) {
    if (await isAuthed()) { log({ event: "login_ok", method: "already_authed" }); return true; }
    await page.waitForTimeout(2000);
  }
  log({ event: "awaiting_login", msg: "Log in to X in the browser window the script opened. Waiting up to 8 minutes…" });
  console.error("\n>>> ACTION NEEDED: Log in to X in the Chrome window I just opened (it's a separate profile from your normal Chrome). I will continue automatically once you are signed in.\n");
  const deadline = Date.now() + 8 * 60 * 1000;
  while (Date.now() < deadline) {
    await page.waitForTimeout(2500);
    if (await isAuthed()) { log({ event: "login_ok", method: "interactive" }); return true; }
  }
  return false;
}

async function shutdown(code = 0) {
  try {
    if (browser) {
      if (cdpPage) await cdpPage.close().catch(() => {});
      await browser.close().catch(() => {});
    } else if (ctx) {
      await ctx.close().catch(() => {});
    }
  } catch {}
  process.exit(code);
}

if (!(await ensureLoggedIn())) {
  log({ event: "fatal", code: "EAUTH", msg: "Login timeout. Re-run after logging in." });
  await shutdown(1);
}

// Determine the logged-in user's handle for self-owned gating (hide-reply requires post owner).
async function getLoggedInHandle() {
  try {
    const href = await page.locator('a[data-testid="AppTabBar_Profile_Link"]').first().getAttribute("href");
    if (href) return href.replace(/^\//, "").toLowerCase();
  } catch {}
  return null;
}
const loggedInHandle = await getLoggedInHandle();
const selfOwned = !!(loggedInHandle && loggedInHandle === handle.toLowerCase());
log({ event: "auth_context", loggedInHandle, target: handle, selfOwned });
if (ACTIONS.has("hide") && !selfOwned) {
  log({ event: "warning", action: "hide",
        msg: `Hide-reply requires being signed in as @${handle}. Currently signed in as @${loggedInHandle || "?"}. Hide action disabled.` });
  ACTIONS.delete("hide");
}

// Direct-report shortcut: if --target-reply/--target-author given, build flagged list directly.
const DIRECT = TARGET_REPLIES.length > 0;
if (DIRECT) {
  log({ event: "direct_mode", count: TARGET_REPLIES.length });
}

// 1. profile fetch
await goto(`https://x.com/${handle}`);

const target = await page.evaluate(() => {
  const art = document.querySelector('div[data-testid="primaryColumn"]');
  if (!art) return null;
  const nameEl = art.querySelector('[data-testid="UserName"] span') || art.querySelector('h1 span');
  // Profile avatar – picks the largest avatar img.
  const avatarImg = art.querySelector('a[href$="/photo"] img, [data-testid$="-avatar"] img, img[src*="profile_images"]');
  return {
    displayName: nameEl ? nameEl.textContent : null,
    avatarUrl: avatarImg ? avatarImg.getAttribute("src") : null,
  };
}).catch(() => null);

const targetName = target?.displayName?.trim() || handle;
const targetNorm = normalizeName(targetName);
const targetAvatarUrl = upgradeAvatarUrl(target?.avatarUrl);
const targetHash = await dHash(targetAvatarUrl);
log({ event: "target", handle, displayName: targetName, normalized: targetNorm,
      avatarUrl: targetAvatarUrl, avatarHash: targetHash ? targetHash.toString(16) : null });

// 2. collect recent post URLs
async function collectPostUrls(path) {
  await goto(`https://x.com/${handle}${path}`);
  const urls = new Set();
  let stale = 0;
  while (urls.size < MAX_POSTS && stale < 4) {
    const before = urls.size;
    const found = await page.$$eval(`${SEL.article} a[href*="/status/"]`, (as, h) =>
      as.map((a) => a.getAttribute("href")).filter((href) => href && new RegExp(`^/${h}/status/\\d+$`).test(href)),
      handle
    );
    for (const u of found) { if (urls.size < MAX_POSTS) urls.add(u); }
    await page.mouse.wheel(0, 2000);
    await page.waitForTimeout(900 + Math.random() * 600);
    if (urls.size === before) stale++; else stale = 0;
  }
  return [...urls];
}

let postUrls;
if (DIRECT) {
  postUrls = [];
} else if (SINGLE_POST) {
  // Convert https://x.com/<handle>/status/<id>(?...)# → /<handle>/status/<id>
  const m = SINGLE_POST.match(/x\.com(\/[^?#]+)/);
  postUrls = [m ? m[1] : SINGLE_POST];
  log({ event: "single_post_mode", post: postUrls[0] });
} else {
  postUrls = await collectPostUrls("");
  log({ event: "posts_collected", count: postUrls.length });
}

// 3. scan replies (or use direct targets)
const flagged = DIRECT ? TARGET_REPLIES.map((replyUrl, i) => ({
  postUrl: null,
  replyUrl,
  author: (TARGET_AUTHORS[i] || replyUrl.match(/x\.com\/([^\/]+)\//)?.[1] || "").replace(/^@/, ""),
  displayName: "(direct target)",
  score: 99, signals: ["direct_target"], text: "",
})) : [];
if (DIRECT) {
  log({ event: "scan_done", flagged: flagged.length, mode: "direct" });
}
let postIdx = 0;
if (!DIRECT) for (const rel of postUrls) {
  postIdx++;
  try {
    log({ event: "scan_post", url: `https://x.com${rel}` });
    await goto(`https://x.com${rel}`);
    if (/\/(login|i\/flow\/login)/.test(page.url())) {
      log({ event: "scan_skip", reason: "login_redirect", url: page.url() });
      continue;
    }
    // Wait for the OP article, then for at least one reply article (count ≥ 2). Give up after 10s.
    await page.locator(SEL.article).first().waitFor({ timeout: 10000 }).catch(() => {});
    const replyDeadline = Date.now() + 10000;
    while (Date.now() < replyDeadline) {
      const c = await page.locator(SEL.article).count();
      if (c >= 2) break;
      await page.mouse.wheel(0, 1200);
      await page.waitForTimeout(700);
    }
    // Scroll, then keep clicking "Show more / Show probable spam / additional replies" toggles.
    for (let i = 0; i < 12; i++) {
      await page.mouse.wheel(0, 2200);
      await page.waitForTimeout(500 + Math.random() * 300);
      // Click any visible "Show more replies"-style buttons in the reply tree.
      const toggles = page.locator('[role="button"]').filter({
        hasText: /show (probable spam|more|additional) replies|show probable spam|show more$/i,
      });
      const tc = await toggles.count();
      for (let t = 0; t < tc && t < 4; t++) {
        await toggles.nth(t).click({ timeout: 2000 }).catch(() => {});
        await page.waitForTimeout(700);
      }
    }
    // diagnostic: snapshot the first post in this run
    if (postIdx === 1) {
      const shotPath = logPath.replace(/\.jsonl$/, `-post1.png`);
      await page.screenshot({ path: shotPath, fullPage: false }).catch(() => {});
      const title = await page.title().catch(() => "");
      log({ event: "diag_snapshot", post: rel, title, url: page.url(), screenshot: shotPath });
    }
    // Use evaluate-all to avoid stale ElementHandle issues
    const items = await page.$$eval(SEL.article, (els) => els.map((el) => {
      const nameWrap = el.querySelector('[data-testid="User-Name"]');
      const nameSpans = nameWrap ? nameWrap.querySelectorAll("span") : [];
      const displayName = nameSpans[0]?.textContent?.trim() || "";
      const handleAnchor = nameWrap?.querySelector('a[role="link"][href^="/"]');
      const authorHandle = handleAnchor?.getAttribute("href")?.replace(/^\//, "") || "";
      const textEl = el.querySelector('[data-testid="tweetText"]');
      const text = textEl ? textEl.textContent : "";
      const link = el.querySelector('a[href*="/status/"]')?.getAttribute("href") || "";
      const avatarImg = el.querySelector('[data-testid="Tweet-User-Avatar"] img, [data-testid^="UserAvatar-Container-"] img, img[src*="profile_images"]');
      const avatarUrl = avatarImg ? avatarImg.getAttribute("src") : "";
      return { displayName, authorHandle, text, link, avatarUrl };
    })).catch((e) => { log({ event: "eval_error", post: rel, msg: String(e).slice(0, 200) }); return []; });
    log({ event: "replies_seen", post: rel, count: items.length });
    // skip the first item (the OP itself)
    for (let i = 1; i < items.length; i++) {
      const info = items[i];
      if (!info.authorHandle || info.authorHandle.toLowerCase() === handle.toLowerCase()) continue;
      const replyNorm = normalizeName(info.displayName);
      const nameHit = nameMatches(targetNorm, replyNorm);
      const scam = scamHits(info.text);
      let score = 0;
      const signals = [];
      if (nameHit) { score += 3; signals.push("name_lookalike"); }
      if (scam.weight) { score += scam.weight; signals.push(...scam.names); }
      const textLower = (info.text || "").toLowerCase();
      const targetHandleLc = handle.toLowerCase();
      const targetDisplayLc = targetName.toLowerCase();
      const mentionsHandle = textLower.includes(targetHandleLc) || textLower.includes(targetHandleLc + "x") || textLower.includes(targetHandleLc + "tg");
      const mentionsTarget = targetDisplayLc.length >= 4 && textLower.includes(targetDisplayLc);
      const messengerWord = /\b(telegram|whatsapp|signal\s+group|tg|t\.me|wa\.me|dm|channel|group)\b/i.test(info.text || "");
      if ((mentionsHandle || mentionsTarget) && messengerWord) { score += 3; signals.push("target_namedrop"); }
      // Avatar lookalike: dHash of the reply author's avatar vs target avatar.
      // REQUIRED signal: text-only matches produce too many false positives (legit users mentioning
      // WhatsApp/phone in benign contexts). Only flag if avatar matches the target's.
      let avatarDist = null;
      let avatarMatched = false;
      if (targetHash && info.avatarUrl) {
        const replyHash = await dHash(upgradeAvatarUrl(info.avatarUrl));
        avatarDist = hamming(targetHash, replyHash);
        if (avatarDist !== null && avatarDist <= AVATAR_MATCH_DIST) {
          score += 4; signals.push(`avatar_lookalike:d=${avatarDist}`); avatarMatched = true;
        }
      }
      if (DEBUG) {
        log({ event: "reply_scan", author: info.authorHandle, displayName: info.displayName,
              avatarUrl: info.avatarUrl, avatarDist, score, signals, avatarMatched,
              textPreview: (info.text || "").slice(0, 120) });
      }
      if (!avatarMatched) continue; // avatar match is REQUIRED — drop text-only candidates
      if (score === 0) continue;

      flagged.push({
        postUrl: `https://x.com${rel}`,
        replyUrl: info.link ? `https://x.com${info.link}` : null,
        author: info.authorHandle,
        displayName: info.displayName,
        score, signals, avatarDist,
        text: info.text.slice(0, 280),
      });
      log({ event: "flagged", postUrl: `https://x.com${rel}`, replyUrl: info.link ? `https://x.com${info.link}` : null,
            author: info.authorHandle, displayName: info.displayName, score, signals, avatarDist,
            textPreview: info.text.slice(0, 200) });
    }
  } catch (e) {
    log({ event: "scan_error", post: rel, msg: String(e).slice(0, 300) });
  }
}

log({ event: "scan_done", flagged: flagged.length });

// Dedupe within this run: keep only the highest-scoring flagged reply per author.
const byAuthor = new Map();
for (const f of flagged) {
  const key = (f.author || "").toLowerCase();
  if (!key) continue;
  const prev = byAuthor.get(key);
  if (!prev || f.score > prev.score) byAuthor.set(key, f);
}
// Persistent dedupe: skip authors we've already reported in earlier runs.
const cachePath = join(__dirname, "..", "reported-cache.json");
let reportedCache = {};
try { if (existsSync(cachePath)) reportedCache = JSON.parse(readFileSync(cachePath, "utf8") || "{}"); } catch {}
const beforePersist = byAuthor.size;
for (const k of [...byAuthor.keys()]) {
  if (reportedCache[k]) byAuthor.delete(k);
}
const flaggedUnique = [...byAuthor.values()].sort((a, b) => b.score - a.score);
log({ event: "dedupe", before: flagged.length, after_run: beforePersist, after_persistent: flaggedUnique.length });

// 4. report
let reported = 0, skipped = 0, errors = 0, consecErr = 0;

async function reportFlow(author) {
  // X dialog pattern: each step shows a list of radios + a "Next" button. Next is disabled until
  // a radio is selected. Final step is "Submit" / "Send" / "Done". So: pick a radio, then Next.
  const path = [];
  const shotDir = logPath.replace(/\.jsonl$/, `-report-${author}`);
  // Priority of category text — Spam path is simpler than Impersonation (which asks for the
  // impersonated user's handle in a text field).
  const radioPriority = [
    /^Spam$/i,
    /scams? and fraud/i,
    /scam.*link|scam.*content|harmful.*link|phishing|malicious link/i,
    /coordinated inauthentic|engagement manipulation/i,
    /^Impersonation$/i,
    /pretend|posing|imperson/i,
    /this account is fake/i,
    /spam/i,
  ];
  for (let step = 0; step < 10; step++) {
    await page.waitForTimeout(700);
    if (await page.locator('div[role="dialog"]').filter({
      hasText: /Thanks for letting us know|We received your report|Your report (was|has been) (sent|received|submitted)|Report (sent|submitted)/i,
    }).count()) {
      path.push("confirmed");
      return { ok: true, path };
    }
    await page.screenshot({ path: `${shotDir}-step${step}.png`, fullPage: false }).catch(() => {});
    // 1. Pick a radio if any matching text exists in the dialog.
    let picked = null;
    for (const rx of radioPriority) {
      const radio = page.locator('div[role="dialog"] [role="radio"], div[role="dialog"] label, div[role="dialog"] [role="button"]')
        .filter({ hasText: rx }).first();
      if (await radio.count()) {
        await radio.click({ timeout: 4000 }).catch(() => {});
        picked = rx.source;
        break;
      }
    }
    if (picked) { path.push(`radio:${picked}`); await page.waitForTimeout(400); }
    // 2. Click Next / Submit / Send.
    const btn = page.locator('div[role="dialog"] [role="button"], div[role="dialog"] button').filter({
      hasText: /^(Next|Submit|Send|Done|Send report|Report|Continue|Finish)$/i,
    }).first();
    if (await btn.count()) {
      const label = (await btn.textContent().catch(() => "")).trim();
      await btn.click({ timeout: 4000 }).catch(() => {});
      path.push(`btn:${label}`);
      continue;
    }
    // 3. Nothing actionable — bail.
    if (!picked) { path.push("no_match"); return { ok: false, path }; }
  }
  return { ok: false, path };
}

// ---------- action helpers ----------

async function snapshot(tag, author) {
  const p = logPath.replace(/\.jsonl$/, `-${tag}-${author}.png`);
  await page.screenshot({ path: p, fullPage: false }).catch(() => {});
  return p;
}

async function dismissDialogs() {
  await page.keyboard.press("Escape").catch(() => {});
  await page.waitForTimeout(150);
  await page.keyboard.press("Escape").catch(() => {});
  await page.waitForTimeout(150);
}

function safeHandle(author) {
  return String(author).replace(/[^A-Za-z0-9_]/g, "");
}

async function findReplyArticle(author) {
  const safe = safeHandle(author);
  if (!safe) return null;
  // First wait for *any* article to render — domcontentloaded fires before React hydrates.
  await page.locator('article[data-testid="tweet"]').first().waitFor({ timeout: 10000 }).catch(() => {});
  const article = page.locator(`article[data-testid="tweet"]:has(a[href^="/${safe}/"])`).first();
  await article.waitFor({ timeout: 8000 }).catch(() => {});
  if (!(await article.count())) return null;
  return article;
}

async function openCaretMenu(article, author) {
  await article.hover().catch(() => {});
  await page.waitForTimeout(250);
  const candidates = [
    article.locator('[data-testid="caret"]').first(),
    article.locator('[aria-label="More"]').first(),
    article.locator('button[aria-label*="More" i]').first(),
  ];
  for (const c of candidates) {
    if (await c.count()) {
      await c.click({ timeout: 4000 }).catch(() => {});
      // confirm a menu appeared
      const menuOpen = await page.locator('[role="menu"], [role="menuitem"]').first().waitFor({ timeout: 2000 }).then(() => true).catch(() => false);
      if (menuOpen) return true;
    }
  }
  await snapshot("miss-caret", author);
  return false;
}

async function menuHasText(rx) {
  return (await page.locator('[role="menuitem"], [role="button"]').filter({ hasText: rx }).count()) > 0;
}

async function clickMenuExactish(rxList, timeoutMs = 4000) {
  for (const rx of rxList) {
    const item = page.locator('[role="menuitem"], [role="button"], [role="radio"], [role="link"]').filter({ hasText: rx }).first();
    if (await item.count()) {
      await item.click({ timeout: timeoutMs }).catch(() => {});
      return rx.source;
    }
  }
  return null;
}

// ---------- action: report ----------

async function doReport(f) {
  await goto(f.replyUrl || f.postUrl);
  const article = await findReplyArticle(f.author);
  if (!article) return { ok: false, reason: "no_article" };
  if (!(await openCaretMenu(article, f.author))) return { ok: false, reason: "no_caret" };

  const opened = await clickMenuExactish([/^Report post$/i, /^Report$/i]);
  if (!opened) {
    await snapshot("miss-report-menu", f.author);
    await dismissDialogs();
    return { ok: false, reason: "no_report_menuitem" };
  }
  await page.waitForTimeout(800);

  if (DRY) { await dismissDialogs(); return { ok: true, dryRun: true, path: ["dry"] }; }

  const res = await reportFlow(f.author);
  await dismissDialogs();
  return { ok: res.ok, path: res.path };
}

// ---------- action: hide reply ----------

async function doHide(f) {
  if (!selfOwned) return { ok: false, reason: "not_self_owned" };
  await goto(f.replyUrl || f.postUrl);
  const article = await findReplyArticle(f.author);
  if (!article) return { ok: false, reason: "no_article" };
  if (!(await openCaretMenu(article, f.author))) return { ok: false, reason: "no_caret" };

  // Already hidden? Skip cleanly.
  if (await menuHasText(/^Unhide reply$/i)) { await dismissDialogs(); return { ok: true, alreadyDone: true }; }

  const picked = await clickMenuExactish([/^Hide reply$/i]);
  if (!picked) {
    await snapshot("miss-hide-menu", f.author);
    await dismissDialogs();
    return { ok: false, reason: "no_hide_menuitem" };
  }
  await page.waitForTimeout(700);

  if (DRY) { await dismissDialogs(); return { ok: true, dryRun: true }; }

  // Confirmation sheet: prefer testid, fallback to text-matched Hide button.
  const confirmCandidates = [
    page.locator('[data-testid="confirmationSheetConfirm"]').first(),
    page.locator('div[role="dialog"] [role="button"]').filter({ hasText: /^Hide(\s+reply)?$/i }).first(),
  ];
  let confirmed = false;
  for (const c of confirmCandidates) {
    if (await c.count()) {
      await c.click({ timeout: 4000 }).catch(() => {});
      confirmed = true;
      break;
    }
  }
  if (!confirmed) {
    await snapshot("miss-hide-confirm", f.author);
    await dismissDialogs();
    return { ok: false, reason: "no_confirm_button" };
  }
  await page.waitForTimeout(900);
  // Verify success: dialog gone + (toast OR an Unhide menu now appears).
  const dialogStillOpen = await page.locator('div[role="dialog"]').count();
  await dismissDialogs();
  return { ok: dialogStillOpen === 0 };
}

// ---------- action: block ----------

async function doBlock(f) {
  await goto(f.replyUrl || f.postUrl);
  const article = await findReplyArticle(f.author);
  if (!article) return { ok: false, reason: "no_article" };
  if (!(await openCaretMenu(article, f.author))) return { ok: false, reason: "no_caret" };

  const safe = safeHandle(f.author);
  // Already blocked? Caret shows "Unblock @handle".
  if (safe && (await menuHasText(new RegExp(`^Unblock @?${safe}\\b`, "i")) || await menuHasText(/^Unblock @\w+/i))) {
    await dismissDialogs();
    return { ok: true, alreadyDone: true };
  }

  // Require @ prefix in any fallback to avoid matching destructive items like "Block all in conversation".
  const picked = safe ? await clickMenuExactish([
    new RegExp(`^Block @${safe}$`, "i"),
    new RegExp(`^Block @?${safe}\\b`, "i"),
    new RegExp(`Block[^A-Za-z0-9_]+@${safe}\\b`, "i"),
    /^Block @\w+/i,
  ]) : null;
  if (!picked) {
    await snapshot("miss-block-menu", f.author);
    await dismissDialogs();
    return { ok: false, reason: "no_block_menuitem" };
  }
  await page.waitForTimeout(700);

  if (DRY) { await dismissDialogs(); return { ok: true, dryRun: true }; }

  const confirmCandidates = [
    page.locator('[data-testid="confirmationSheetConfirm"]').first(),
    page.locator('div[role="dialog"] [role="button"]').filter({ hasText: /^Block$/i }).first(),
  ];
  let confirmed = false;
  for (const c of confirmCandidates) {
    if (await c.count()) {
      await c.click({ timeout: 4000 }).catch(() => {});
      confirmed = true;
      break;
    }
  }
  if (!confirmed) {
    await snapshot("miss-block-confirm", f.author);
    await dismissDialogs();
    return { ok: false, reason: "no_confirm_button" };
  }
  await page.waitForTimeout(900);
  const dialogStillOpen = await page.locator('div[role="dialog"]').count();
  await dismissDialogs();
  return { ok: dialogStillOpen === 0 };
}

// ---------- action loop ----------

// Action order: report (file evidence before account becomes harder to view) → hide (clean thread) → block (final).
const actionOrder = ["report", "hide", "block"].filter((a) => ACTIONS.has(a));
log({ event: "actions_enabled", actions: actionOrder, selfOwned });

for (const f of flaggedUnique) {
  if (f.score < MIN_SCORE) { skipped++; continue; }
  if (reported >= MAX_REPORTS) { log({ event: "cap_hit", cap: MAX_REPORTS }); break; }
  if (consecErr >= 3) { log({ event: "abort_consec_errors" }); break; }

  const author = f.author;
  const cacheKey = author.toLowerCase();
  const existing = reportedCache[cacheKey] || {};
  let anyOk = false;
  let anyErr = false;

  for (const action of actionOrder) {
    // Skip if already done in a previous run. Honor legacy schema for the report action.
    if (existing[action] || (action === "report" && existing.reportedAt)) {
      log({ event: "action_skipped_cached", action, author });
      continue;
    }
    let res;
    try {
      if (action === "report") res = await doReport(f);
      else if (action === "hide") res = await doHide(f);
      else if (action === "block") res = await doBlock(f);
    } catch (e) {
      res = { ok: false, reason: "exception", msg: String(e).slice(0, 200) };
    }
    if (res?.ok) {
      log({ event: "action_ok", action, author, dryRun: !!res.dryRun, alreadyDone: !!res.alreadyDone, path: res.path });
      existing[action] = new Date().toISOString();
      anyOk = true;
    } else {
      log({ event: "action_failed", action, author, reason: res?.reason, msg: res?.msg, path: res?.path });
      anyErr = true;
    }
    // ALWAYS throttle between actions (even on failure) to avoid burst-driven soft-blocks.
    await page.waitForTimeout(REPORT_DELAY_MIN_MS + Math.random() * (REPORT_DELAY_MAX_MS - REPORT_DELAY_MIN_MS));
  }

  // Persist per-author per-action state. Atomic write (temp + rename) so a kill mid-write doesn't corrupt the cache.
  if (anyOk) {
    existing.score = Math.max(existing.score || 0, f.score || 0);
    existing.signals = (f.signals || []).slice(0, 12);
    if (existing.report && !existing.reportedAt) existing.reportedAt = existing.report;
    reportedCache[cacheKey] = existing;
    try {
      const tmpPath = cachePath + "." + randomBytes(4).toString("hex") + ".tmp";
      writeFileSync(tmpPath, JSON.stringify(reportedCache, null, 2));
      renameSync(tmpPath, cachePath);
    } catch (e) {
      log({ event: "cache_write_error", msg: String(e).slice(0, 200) });
    }
    reported++; consecErr = 0;
  } else if (anyErr) {
    errors++; consecErr++;
  }
}

log({ event: "summary", flagged: flagged.length, reported, skipped, errors, actions: actionOrder, logPath });
await shutdown(0);
