# Reference

## Name normalization

Before comparison, both the target's and reply author's display names are normalized:

1. NFKD unicode normalize, strip combining marks.
2. Strip emoji, zero-width chars (`​-‍﻿`), variation selectors.
3. Strip punctuation + collapse whitespace.
4. Lowercase.

Match if normalized strings are equal OR Levenshtein distance ≤ 2 AND length ≥ 4.

## Scam-link signal regexes

Any one match → +2 score:

```
/\bt\.me\/[a-z0-9_]+/i
/\bwa\.me\/\+?\d+/i
/whats\s*app|telegram|signal\s*group/i
/\b(dm|pm|inbox)\s+me\b/i
/\+\d{10,}\b/                                    // phone-style
/(guaranteed|100%|risk[-\s]?free)\s+profit/i
/(forex|crypto|btc|eth|binary)\s+(mentor|coach|signal|expert|trader)/i
/(bit\.ly|tinyurl\.com|cutt\.ly|rebrand\.ly)\/\S+/i
/\b(invest|earn)\s+\$?\d+[k+]?/i
```

## X selectors (current as of 2026-05; expect drift)

- Tweet article: `article[data-testid="tweet"]`
- Display name inside article: `[data-testid="User-Name"] span`
- Avatar img: `[data-testid="Tweet-User-Avatar"] img`
- Reply author handle anchor: `a[role="link"][href^="/"]` (first inside User-Name)
- Caret/more menu on the tweet: `[data-testid="caret"]`
- Menu item by role: `[role="menuitem"]` — filter by visible text `Report post`
- Report flow root: `div[role="dialog"]` with iframe-less DOM; category buttons are `[role="radio"]` or `[role="button"]` with visible text.
  - Path: `It's suspicious or spam` → `Includes a scam link or content` → `Submit` / `Done`.
- Confirmation: dialog text contains `Thanks for letting us know`.

If any selector fails, the script logs `{event: "selector_miss", step: <name>}` and skips that reply.

## Known fragility

- X periodically A/B-tests the report flow; sub-category names shift. The script tries category text in this priority order: ["scam", "impersonation", "spam", "suspicious"].
- Chrome profile path is hard-coded for macOS default: `~/Library/Application Support/Google/Chrome` + `--profile-directory=Default`. Override with `CHROME_USER_DATA_DIR` / `CHROME_PROFILE_DIR` env vars.
- Playwright must use `channel: "chrome"` (not the bundled chromium) for the persistent profile to load cleanly.

## Safety brakes built into the script

- `--max-reports` (default 20): hard cap per run.
- 3 consecutive `report_error`s abort the run.
- 1.5–3.5s randomized delay between reports.
- Dry-run mode skips all clicks past the menu open.
