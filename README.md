# x-impersonator-report

Scan a target X (Twitter) handle's recent post replies for impersonator accounts (avatar lookalikes that hijack the target's identity to push WhatsApp/Telegram scams) and auto-**report**, **hide-reply**, and **block** them via the X web UI.

> Built because X does not provide tooling for repeat-victim impersonation campaigns. This script files Spam reports through the public web UI; it is not a bypass of X's rules or rate limits.

## What it does

For a given `@target` handle:

1. Opens the target's profile, captures their **display name + avatar perceptual hash (dHash)**.
2. Scrolls recent posts, opens each, scrolls reply threads (including X's hidden "probable spam" sub-section).
3. For every reply, scores by combining:
   - **Avatar match (required)** — dHash hamming distance ≤ 30 to the target's avatar. Watermark-tolerant.
   - Display-name lookalike (Levenshtein ≤ 2 of any token).
   - Scam-text patterns (`wa.me/`, `api.whatsapp.com/send`, "Reply 'join' to WhatsApp +1xxx", "real-time TRADE alert", phone numbers, etc.).
   - Target name-drop with a messenger keyword.
4. For each matched reply, performs the actions you enabled (report, hide, block), throttled to evade X's soft rate-limit.
5. Persists a cache of per-author per-action timestamps so re-runs skip already-handled accounts.
6. A separate `check-status` script polls reported accounts and reports which X has suspended or deleted.

**Detection is gated on the avatar match.** Text-only matches produce false positives (legit users mentioning WhatsApp).

## Limitations

- **Hide reply** only works when you are signed in as `@target` (X requires post-owner to hide replies under their own posts). The script auto-detects this and disables `hide` otherwise.
- **You can't "delete" other users' posts** on X. The closest is *Hide reply*, which makes them invisible by default to other viewers of your thread.
- **Rate-limit**: X soft-blocks after ~15-50 reports in a short window. The default 25-35s per-action throttle works for most sessions; bump to 60s if you've already filed many.
- **Selector fragility**: X redesigns the UI periodically. Selectors are pinned to current (2026-05) DOM and may need updates.
- **Auth**: needs you to log in once in a dedicated Chrome window (CDP attach, see Setup). The script does not handle login itself — X's anti-bot blocks Playwright-driven login.

## Requirements

- macOS or Linux (paths and the Chrome launcher are macOS-tuned; minor adjustments for Linux)
- Node.js ≥ 18
- Google Chrome (any recent version)
- A real X account you can use for reporting

## Setup

```bash
git clone https://github.com/lukelwang/x-impersonator-report.git
cd x-impersonator-report
npm install
```

## Usage

### One-time: launch a dedicated Chrome with debugging enabled

```bash
npm run launch-chrome
# or directly: bash scripts/launch-chrome-cdp.sh
```

A Chrome window opens on a dedicated profile (`./chrome-cdp-profile/`, separate from your normal Chrome). Log in to X **once**. Leave that window open while running the scanner.

### Scan + report (default action)

```bash
node scripts/scan-and-report.mjs @target_handle --cdp http://localhost:9222
```

### Scan + report + hide + block (you must be signed in as @target_handle)

```bash
node scripts/scan-and-report.mjs @target_handle --cdp http://localhost:9222 \
  --actions report,hide,block
```

If you are not signed in as `@target_handle`, the script auto-disables `hide` and only runs the actions you're allowed to perform.

### Useful flags

| Flag | Default | Description |
|---|---|---|
| `--actions <list>` | `report` | Comma-separated: `report,hide,block` |
| `--max-posts <N>` | `10` | How many recent posts of the target to scan |
| `--max-reports <N>` | `20` | Hard cap on actions per run (safety brake) |
| `--min-score <N>` | `3` | Score threshold to act on (avatar match alone = 4) |
| `--post <url>` | — | Skip post-listing, scan only this single post's replies |
| `--target-reply <url> --target-author <handle>` | — | Direct mode: skip scanning, act on these specific replies (repeatable) |
| `--dry-run` | off | Open menus but do not submit confirmation clicks |
| `--debug` | off | Log every scanned reply (not just flagged ones) |
| `--throttle-min <ms>` | `25000` | Min delay between actions |
| `--throttle-max <ms>` | `35000` | Max delay between actions |

### Single-post mode (focused cleanup)

```bash
node scripts/scan-and-report.mjs @target --cdp http://localhost:9222 \
  --post "https://x.com/target/status/123456789012345678" \
  --actions report,hide,block
```

### Verify suspensions

After reports go out, X's spam-review pipeline typically acts in **6–48 hours**. Check what X has done so far:

```bash
node scripts/check-status.mjs --cdp http://localhost:9222 \
  --from runs/<latest>.jsonl

# or pass handles directly:
node scripts/check-status.mjs --cdp http://localhost:9222 @bad1 @bad2

# or watch every 30 minutes until everyone is gone:
node scripts/check-status.mjs --cdp http://localhost:9222 --watch 1800 @bad1 @bad2
```

Status mapping:

| status | meaning |
|---|---|
| `suspended` | X took action (page shows "Account suspended") |
| `not_found` | account deleted/deactivated |
| `active` | profile still rendering |
| `error` | ambiguous page or network issue |

## How the dedupe cache works

After every successful action the script writes `./reported-cache.json`:

```json
{
  "scammer123": {
    "report": "2026-05-21T18:33:35.000Z",
    "hide":   "2026-05-21T18:33:55.000Z",
    "block":  "2026-05-21T18:34:15.000Z",
    "score": 11,
    "signals": ["avatar_lookalike:d=4", "whatsapp_api_link", "phone_number"]
  }
}
```

On the next run, any author with an entry for the action being performed is skipped. So you can re-run safely; it picks up where it left off and only acts on fresh accounts.

The cache file is in `.gitignore` — it stays local to your machine. Do not check it in.

## Safety brakes built in

- `--max-reports` (default 20): hard per-run cap.
- 3 consecutive errors → abort the run (probably soft-blocked or selectors broke).
- 25–35 s randomized delay between actions.
- All clicks gated on `[data-testid="confirmationSheetConfirm"]` testid first, text-matched buttons second.
- `Unblock` / `Unhide reply` menu items detected → skip cleanly as `alreadyDone`.

## Run log

Every run writes `runs/<ISO-timestamp>.jsonl` with one JSON object per event (`flagged`, `action_ok`, `action_failed`, `selector_miss`, `summary`, etc.) and screenshots on selector misses for debugging.

```bash
ls -la runs/                    # recent runs
jq -c '.' runs/<file>.jsonl     # pretty-print events
```

## How detection works

See [REFERENCE.md](REFERENCE.md) for:
- Full regex set with weights
- Avatar dHash algorithm + threshold rationale
- X selectors and known fragility points

## Privacy

- All processing is local. No data leaves your machine except the requests Playwright makes to x.com on your behalf.
- The dedicated Chrome profile (`./chrome-cdp-profile/`) only contains your X session for this skill, not your normal browser data.
- Reported account names are stored in `./reported-cache.json` locally and are git-ignored.

## Use ethically

This tool is for cleaning up impersonation/scam replies on accounts you own or whose owner has asked for help. Don't aim it at users you disagree with. X's spam-report tier already disincentivises abuse — submitting bad reports gets your account's report weight reduced and can get you suspended.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `EAUTH` / login loop | Run `bash scripts/launch-chrome-cdp.sh`, log in there, leave the window open. |
| `ECDP` / can't connect | The CDP Chrome window has been closed. Re-run `launch-chrome-cdp.sh`. |
| Same-account reports loop without "Thanks for letting us know" | X soft-blocked. Wait 1 hour, bump `--throttle-min` to `60000`, re-run. |
| `selector_miss: caret` repeated | X redesigned the UI. Open `scripts/scan-and-report.mjs`, update `findReplyArticle` and `openCaretMenu` selectors. |
| 0 replies seen on a post | The reply rail didn't hydrate. Scroll-toggle loop already aggressive — check the per-run screenshot under `runs/`. |

## Real-world example: cleaning up @aleabitoreddit's mentions

Run over two days in May 2026 against the @aleabitoreddit (Serenity) impersonation ring:

| Metric | Value |
|---|---|
| Posts scanned | 50 of her most recent |
| Replies inspected | ~1,500 |
| Unique impersonator accounts reported | **89** |
| Suspended by X within 18-24 h | **36** (40% kill rate after first overnight batch) |
| Common pattern | Identical avatar (Serenity's anime portrait, sometimes with "Serenity" watermark) + display name variants like "Seranity/Market Analysis", "Serlaude", "Serenity Assistant" + WhatsApp scam pitch "I share real-time TRADE alerts (entry & exit points)" |
| False positives reported | 1 (a confused real user asking about a subscription group) — fixed by tightening detection to require an avatar match |

The first 36 suspensions came overnight after the initial batch — X's coordinated-spam detection picked up the cluster once enough independent signal accumulated. The remaining ~53 keep getting picked off in subsequent overnight batches as X correlates more reports.

## X's enforcement timeline (what to expect)

X does **not** auto-suspend reported accounts immediately. Per their published Rules and our measured outcomes:

| Time after report | Typical outcome |
|---|---|
| Under 6 h | Most reports queued; ~0% suspensions |
| 6 – 24 h | Overnight batch job runs; coordinated rings start collapsing (we saw ~40%) |
| 24 – 72 h | Steady-state suspensions of clear-cut spam accounts; usually climbs to 40-60% |
| > 7 days | What survives is harder to remove without intervention from the impersonated account |

### What moves X to act faster

In order of decreasing impact:

1. **The impersonated person files the report from their own account** (1 – 24 h turnaround). This is the single biggest accelerator.
2. **Many independent reporters** flag the same account within a short window (triggers X's coordinated-report detector).
3. Reports tied to **known scam infrastructure** (banned phone numbers, banned `wa.me/` recipients, banned URL shorteners) cascade fast.
4. Reports from X **Trust & Safety partners** (NGOs, news orgs).
5. Repeated reports from a single account — bottom of the queue (this is the lane this tool's reporting falls into).

### Practical implication for this tool

- If you're cleaning up your own account's mentions, **sign in as the target** before running with `--actions report,hide,block`. The `hide` action only fires when X confirms you own the parent post, and reports filed from the impersonated party's own account are weighted highest.
- If you're helping a friend, ask them to **also file a few reports from their own account** against the worst offenders. A handful of impersonated-party reports does more than 100 third-party reports.
- Bulk-impersonation campaigns can also be reported via X's dedicated form: <https://help.x.com/forms/impersonation>.

## Pull requests welcome

Common upgrades:
- Phash (DCT) instead of dHash for more robust avatar matching against transformed copies
- Linux support for `launch-chrome-cdp.sh`
- Bulk-report via X's impersonation form
- A web UI for managing the cache

## License

MIT. See [LICENSE](LICENSE).
