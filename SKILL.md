---
name: mac-clipboard-hijacker-check
description: Use when checking a Mac for a clipboard hijacker / crypto address-swapping malware (clipper, AMOS-style stealer) — before sending crypto, after a pasted wallet address looked different, after an unexpected/failed transfer, or when suspicious LaunchDaemons/LaunchAgents or hidden "com.apple.*" folders appear. macOS only.
---

# Mac clipboard hijacker check

## Overview

A **clipboard hijacker** (clipper) is malware that watches everything you copy and, the instant you paste something that looks like a crypto wallet address, silently swaps it for the attacker's address. Your money goes to them. It is almost impossible to notice by eye.

This skill runs checks on a Mac to detect such malware and makes **no changes to files or system state**. The one thing it touches is the clipboard — the behavioral test writes test data for a moment and restores the original (including on interrupt). It only looks and reports, so it is safe to run and safe to share.

The core test is **behavioral**: copy several known crypto addresses, paste them back, and see if any got changed. This catches a clipper regardless of which malware family it belongs to. The scan then adds targeted persistence and indicator checks.

## When to use

- Before sending any meaningful crypto transfer.
- A pasted wallet address looked different from what you copied.
- A transfer "didn't arrive" or went to an address you don't recognize.
- You see unexpected `com.apple.*` entries in LaunchDaemons/LaunchAgents, or hidden `.com.apple.*` folders in `~/Library/Application Support`.
- General hygiene check after installing an unverified app, browser extension, MCP server, "update" link, or AI tool.

This is **detection only**. If something is found, do not improvise removal — see "If something is flagged".

## Quick start

```bash
bash ~/.claude/skills/mac-clipboard-hijacker-check/scan.sh
```

The script saves your current clipboard, runs the tests, restores the clipboard, and prints a verdict: `CLEAN`, `SUSPICIOUS`, or `INFECTED`. No `sudo` is required for the core checks; if run with `sudo` it can additionally query `launchctl` system services.

## What it checks

| Check | What it means if it fires |
|-------|---------------------------|
| **Clipboard swap test** | A copied crypto address (ETH/BTC/BTC-bech32/TRON/SOL formats) changed on paste → an active clipper is running. Strongest signal. |
| **Hidden payload folders** | Folders like `~/Library/Application Support/.com.apple.accountsd` or `.com.apple.metadata.mds` — Apple does not hide its own folders with a leading dot. |
| **Fake-Apple persistence** | LaunchDaemon/Agent plists with Apple-looking labels but `ProgramArguments` pointing into a user/hidden path, or containing `osascript`, `curl`, `/bin/bash -c`, `launchctl asuser`, base64. |
| **Known indicators (IOCs)** | Names seen in this AMOS-style "macSync" case: `AccountsHelper`, fake user-space `mdworker_shared`, labels `com.apple.accountsd.helper`, `com.apple.metadata.mds.worker`. |
| **launchctl services** | The two known malicious labels still loaded as user (gui) or system services. |

## If something is flagged

1. **Stop all crypto / login activity on that machine immediately.** Assume copied/typed secrets may be exposed.
2. **Do not paste any wallet address** until the machine is verified clean.
3. From a **separate clean device**, rotate the high-value secrets first: email, Apple ID, Google, Telegram sessions, password manager, GitHub/SSH/API keys, exchange and wallet credentials, 2FA recovery codes, seed phrases.
4. **Preserve evidence** — do not delete the suspicious files yourself. Copy paths/hashes and keep them. If money was stolen, you'll need them for reports (Chainabuse, Tether law-enforcement contact, police).
5. Get expert help for actual removal (a security professional, or run cleanup under guidance). Reckless deletion destroys evidence and can miss the persistence chain.

## Common mistakes

- **"It's a Mac, Macs don't get viruses."** They do. AMOS-style stealers are commodity crimeware actively targeting macOS, especially developers and crypto holders.
- **Trusting the eye instead of the test.** A swapped address often differs only in the middle. Run the behavioral test.
- **Deleting on sight.** That destroys evidence and often leaves a second persistence chain alive. Detect → preserve → rotate from a clean device → remove with care.
- **Checking once and relaxing.** Re-run after reboot; some payloads only re-arm after restart or when a transfer starts.

## Notes for the reading agent

- Make **no file or system changes**: never delete, move, unload, or modify system state. The one allowed write is the temporary clipboard test, which must restore the original clipboard (the script does this, including on interrupt).
- If the clipboard round-trip fails (sandbox/headless/no GUI session), report the clipboard test as INCONCLUSIVE — never as a swap/infection.
- Never print recovered secret values, attacker config contents, or full clipboard contents in chat — report findings as paths/labels/verdicts only.
- The behavioral clipboard test temporarily overwrites the pasteboard; always restore it (the script does this).
