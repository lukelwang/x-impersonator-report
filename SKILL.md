---
name: x-impersonator-report
description: Scan recent posts/replies under a given X (Twitter) handle, detect impersonator/scam-link replies, and auto-report them with Playwright using the user's existing Chrome profile. Use when the user gives an X handle and asks to find or report impersonators/spammers (e.g. "check @aleabitoreddit for impersonators").
---

# x-impersonator-report

Given a target X handle, scan their recent posts and the replies under each, flag impersonators (display-name lookalikes) and scam-link replies, then auto-file Spam reports against the high-confidence matches.

## Quick start (CDP-attach — recommended)

X actively detects Playwright-launched Chrome and silently breaks the login form, so we attach to a Chrome that **you** launched. Steps:

```bash
# 1. Launch a debug-enabled Chrome (uses its own profile, won't touch your normal Chrome).
bash ~/.claude/skills/x-impersonator-report/scripts/launch-chrome-cdp.sh

# 2. Log in to X in that window (only the first time). Keep the window open.

# 3. Scan + auto-report.
node ~/.claude/skills/x-impersonator-report/scripts/scan-and-report.mjs @aleabitoreddit --cdp http://localhost:9222
```

After reporting, verify suspensions later:

```bash
node ~/.claude/skills/x-impersonator-report/scripts/check-status.mjs --cdp http://localhost:9222 \
  --from ~/.claude/skills/x-impersonator-report/runs/<latest>.jsonl
```

## Detection signals

- **Avatar pHash (dHash, threshold 30)** — the strongest signal. Compares each reply author's avatar to the target's via 64-bit dHash; matches within hamming distance 30 score +4. Threshold 30 (not 14) tolerates watermark overlays on the same artwork.
- **Scam text patterns** — 17 weighted regexes for WhatsApp/Telegram links, "Reply 'join' to WhatsApp", "real-time TRADE alert", phone numbers, etc.
- **Display-name lookalike** — Levenshtein ≤ 2 of target name across normalized tokens (catches "Seranity" misspell, "Serenity Assistant" suffix).
- **Target name-drop** — reply text contains target handle + a messenger keyword.

A reply scoring ≥ 5 is auto-reported in live mode.

## Persistent dedupe + rate-limit handling

The script writes `~/.claude/skills/x-impersonator-report/reported-cache.json` after every successful report. Subsequent runs skip authors already in the cache, so re-running after an X soft-block is safe.

X soft-blocks aggressive reporting after ~15 reports in a couple minutes (Spam→Next loop without confirmation). Default throttle is 25-35s between reports. Override with `--throttle-min`/`--throttle-max`.

```bash
# Slower throttle if X is still blocking
node scan-and-report.mjs @handle --cdp http://localhost:9222 --throttle-min 60000 --throttle-max 90000
```

## Focused single-post mode

```bash
node scan-and-report.mjs @handle --cdp http://localhost:9222 \
  --post "https://x.com/<handle>/status/<id>"
```

## Direct-report mode (skip scan)

If you already have specific reply URLs you want to file Spam reports against:

```bash
node ~/.claude/skills/x-impersonator-report/scripts/scan-and-report.mjs @target_handle --cdp http://localhost:9222 \
  --target-reply https://x.com/<author>/status/<id> --target-author <author> \
  --target-reply https://x.com/<author2>/status/<id2> --target-author <author2>
```

## Verified report path

X's current Spam-report flow (as of May 2026, confirmed working):

```
caret menu → "Report post" → radio "Spam" → "Next" → "Thanks for letting us know"
```

That's it — one radio, one Next, done. The state machine in `reportFlow()` handles this; it also tolerates extra steps if X adds them.

Optional flags:
- `--dry-run` — scan + score only, do not click Report.
- `--max-posts N` — how many recent posts of the target to scan (default 10).
- `--max-reports N` — cap reports per run (default 20, hard safety brake).
- `--min-score N` — confidence threshold to auto-report (default 2; see scoring below).

The script prints a JSONL action log to stdout and writes `~/.claude/skills/x-impersonator-report/runs/<timestamp>.jsonl`.

## Workflow

1. **Pre-flight** — confirm Chrome is closed, then invoke the script with the target handle.
2. **Profile fetch** — script visits `x.com/<handle>` to capture the target's display name + avatar URL as ground truth.
3. **Crawl** — visits `x.com/<handle>` and `x.com/<handle>/with_replies`, collects up to `--max-posts` recent post URLs.
4. **Reply scan** — opens each post, scrolls the reply thread, and for every reply scores:
   - **+2** display-name matches the target (normalized: lowercased, emojis/zero-width/punctuation stripped; exact or Levenshtein ≤ 2).
   - **+2** reply text contains a scam-link signal (`t.me/`, `wa.me/`, telegram/whatsapp handles, `dm me`, `+<phone>`, crypto/forex "mentor"/"signals"/"guaranteed profit" patterns — see REFERENCE.md).
   - **+1** account is brand-new (joined < 60 days) — fetched lazily only when a reply already has ≥ 1 other signal.
5. **Report** — replies with `score >= --min-score` are reported via the "..." menu → Report → Spam flow. Each report is logged with the reply URL, author handle, score, signals, and outcome (`reported|skipped|error`).
6. **Summary** — at the end the script prints counts of `flagged`, `reported`, `errors`, and the log file path.

## Detection details

See [REFERENCE.md](REFERENCE.md) for the full scam-link regex set, name-normalization rules, X selectors used in the report flow, and known fragility points.

## Verifying deletion / suspension

After a report run, use the status checker to see which reported accounts X has acted on. The check uses the public profile page text — X does not expose a per-report API for reporters.

```bash
node ~/.claude/skills/x-impersonator-report/scripts/check-status.mjs --from runs/<file>.jsonl
# or watch a list until everyone is gone:
node ~/.claude/skills/x-impersonator-report/scripts/check-status.mjs --watch 600 @h1 @h2
```

Status mapping:
- `suspended` — page shows "Account suspended" (X took enforcement action)
- `not_found` — page shows "This account doesn't exist" (deleted by owner, deactivated past 30-day grace, or hard-deleted by X)
- `active` — profile still rendering
- `error` — ambiguous / network issue

Practical note: X almost never emails reporters with case-level outcomes for spam/impersonation reports. The profile-page check is the most reliable autonomous signal that an account is gone. A `suspended` or `not_found` result counts as "deleted" for our purposes.

## Failure modes you should handle

- **Profile locked** → another instance of this skill is already running on the same profile dir. Wait or kill it.
- **Login timeout** → script exits with `EAUTH` after 5 minutes if the user never logs in. Re-run.
- **Selector drift** (X changes the report UI) → script logs `selector_miss` per reply; if >50% miss in a run, stop and ask the user to update REFERENCE.md selectors before re-running.
- **Rate-limit / soft-block** → if 3 consecutive reports fail, stop and surface the error; do not keep clicking.

## Invocation pattern

When the user names a handle, run the script directly. If Chrome is open, ask them to close it first — do not try to kill Chrome yourself. After the run, summarize the log: how many flagged, how many reported, top signals seen.
