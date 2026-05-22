// Sanity tests for detection helpers — copied from scan-and-report.mjs.
// Run: node _test-detection.mjs
const SCAM_PATTERNS = [
  /\bt\.me\/[a-z0-9_]+/i,
  /\bwa\.me\/\+?\d+/i,
  /whats\s*app|telegram|signal\s*group/i,
  /\b(dm|pm|inbox)\s+me\b/i,
  /\+\d{10,}\b/,
  /(guaranteed|100%|risk[-\s]?free)\s+profit/i,
  /(forex|crypto|btc|eth|binary)\s+(mentor|coach|signal|expert|trader)/i,
  /(bit\.ly|tinyurl\.com|cutt\.ly|rebrand\.ly)\/\S+/i,
  /\b(invest|earn)\s+\$?\d+[k+]?/i,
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
      dp[i][j] = a[i-1] === b[j-1] ? dp[i-1][j-1] : 1 + Math.min(dp[i-1][j-1], dp[i-1][j], dp[i][j-1]);
  return dp[m][n];
}

function nameMatches(t, r) {
  if (!t || !r) return false;
  if (t === r) return true;
  if (r.length < 4) return false;
  return levenshtein(t, r) <= 2;
}

function scamHits(text) { return SCAM_PATTERNS.filter((re) => re.test(text)).map((re) => re.source); }

let fails = 0;
function eq(label, got, want) {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) { fails++; console.log(`FAIL ${label}: got ${JSON.stringify(got)} want ${JSON.stringify(want)}`); }
  else console.log(`pass ${label}`);
}

// normalization
eq("emoji+zwsp strip", normalizeName("Serenity 🌙‌"), "serenity");
eq("punctuation+case", normalizeName("Alea-Bito  Reddit!"), "alea bito reddit");
eq("empty", normalizeName(""), "");

// name matching
const target = normalizeName("Serenity");
eq("exact name", nameMatches(target, normalizeName("Serenity")), true);
eq("lookalike (lev 1)", nameMatches(target, normalizeName("Serenityy")), true);
eq("lookalike emoji", nameMatches(target, normalizeName("Serenity 💎")), true);
eq("different name", nameMatches(target, normalizeName("Random Guy")), false);
eq("short reply name", nameMatches(target, normalizeName("Bob")), false);

// scam patterns
eq("telegram link", scamHits("ping me on t.me/scamguy123").length > 0, true);
eq("wa link", scamHits("wa.me/+15551234567").length > 0, true);
eq("dm me", scamHits("DM me for signals").length >= 1, true);
eq("phone", scamHits("+19998887777 call now").length > 0, true);
eq("crypto mentor", scamHits("I am a crypto mentor").length > 0, true);
eq("clean text", scamHits("Great post, thanks for sharing!"), []);

console.log(fails === 0 ? "ALL PASS" : `${fails} FAILED`);
process.exit(fails === 0 ? 0 : 1);
