# Begone US Spam Blocklist (20k)

A community-maintained, 20,000-entry US spam & robocall blocklist (`Begone-US-20k.xml`) formatted as an Apple Property List (`.plist` XML) for the **Begone** iOS call-blocking app.

## How to Import into Begone (iOS)

1. On your iPhone, open the raw XML link in Safari:
   `https://raw.githubusercontent.com/ignore1616/begone-us-spam-list/main/Begone-US-20k.xml`
2. Tap **Share → Save to Files** (save as `Begone-US-20k.xml`).
3. Open **Begone** → **Blocked** (or **Lists**) → **Import** → select `Begone-US-20k.xml`.
4. Ensure **Begone** is enabled in **iOS Settings → Phone → Call Blocking & Identification**.

## How It's Built

- **Source:** Aggregated Federal Trade Commission (FTC) Do Not Call complaint records (`usacallerlookup/ftc-robocall-dataset`).
- **Filtering:** Valid 10-digit US numbers normalized to `+1XXXXXXXXXX`, filtered to repeat offenders (`>= 2` complaints), ranked by complaint and robocall count, and capped at **20,000** exact numbers (no area-code wildcards).
- **Auto-Updates:** Weekly GitHub Actions workflow regenerates and validates `Begone-US-20k.xml`.

## Disclaimer

Entries are derived from public, unverified FTC consumer complaint filings. Caller IDs can be spoofed by spammers; a complaint record does not guarantee the legitimate number holder placed the call.
