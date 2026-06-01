# mac-clipboard-hijacker-check

A **read-only** check for a macOS *clipboard hijacker* — malware that silently swaps a crypto wallet address the moment you paste it, so your money goes to the attacker instead of where you meant.

It only looks and reports. It makes **no changes to your files or system** — the one thing it touches is the clipboard, which it uses for a moment to run the test and then restores (even if you interrupt it). Safe to run, safe to read, safe to share.

> Built after a real incident: a clipper sitting on a Mac for two months swapped a USDT address on paste and redirected the transfer. The money was gone before anything looked wrong. This is the check I wish I'd run *before* sending.

## What it checks

- **Clipboard swap test (the important one).** It copies several known crypto addresses (ETH / BTC / bech32 / TRON / Solana formats), pastes them back, and sees if any got changed. A swap = an active hijacker, *whatever malware family it is*. Your real clipboard is saved and restored.
- **Hidden payload folders** in `~/Library/Application Support` (e.g. fake `.com.apple.*` dirs — Apple never hides its own with a leading dot).
- **Suspicious persistence** — LaunchDaemons/LaunchAgents that impersonate Apple or launch shell/network code from hidden paths.
- **Known indicators** from the AMOS-style "macSync" stealer seen in the original incident.
- **Running processes** and (with `sudo`) loaded `launchctl` services.

Verdict at the end: `CLEAN`, `SUSPICIOUS`, or `INFECTED`.

## Run it (any Mac, no AI tools needed)

The whole point of this tool is *don't paste blindly*. Same rule applies to the tool itself — **read it before you run it.** Don't pipe it straight from the internet into your shell.

```bash
# 1. Download the script
curl -fsSL https://raw.githubusercontent.com/neferzem/mac-clipboard-hijacker-check/main/scan.sh -o scan.sh

# 2. READ it first — it's short and commented.
#    Open it in any editor, or have your AI assistant review it and confirm it's safe:
less scan.sh

# 3. Only then run it
bash scan.sh
```

For the full system-service check too:

```bash
sudo bash scan.sh
```

It takes about a minute and prints what it finds, section by section.

## Use it as a Claude Code / Codex skill

If you use an AI coding agent, drop this folder in as a skill and just ask the agent to run the check.

```bash
# Claude Code
git clone https://github.com/neferzem/mac-clipboard-hijacker-check ~/.claude/skills/mac-clipboard-hijacker-check

# Codex
git clone https://github.com/neferzem/mac-clipboard-hijacker-check ~/.agents/skills/mac-clipboard-hijacker-check
```

Then: *"check my Mac for a clipboard hijacker."* `SKILL.md` tells the agent when and how to use it.

## If something is flagged

1. **Stop all crypto and login activity on that machine.** Assume copied/typed secrets may be exposed.
2. **Do not paste any wallet address** until the machine is verified clean.
3. From a **separate clean device**, rotate the important secrets first: email, Apple ID, Google, Telegram, password manager, GitHub/SSH/API keys, exchange and wallet credentials, 2FA recovery codes, seed phrases.
4. **Preserve evidence** — don't delete the suspicious files yourself. Keep paths/hashes; you'll need them if money was stolen (Chainabuse, Tether's law-enforcement contact, police).
5. Get expert help for actual removal. Reckless deletion destroys evidence and often misses a second persistence chain.

## Trust & limits

- **No file or system changes.** It doesn't delete, move, or modify anything on disk. It does briefly write to the clipboard during the swap test and restores your original right after (including on Ctrl-C). Read `scan.sh` (it's ~250 lines, commented) or have your AI read it — don't take my word for it.
- **Honest about gaps.** If the clipboard can't be tested (headless/SSH/sandbox session), it says `INCONCLUSIVE` and tells you to re-run in a real desktop Terminal — it won't cry wolf.
- It does **not** print your clipboard contents, secrets, or attacker data into the terminal.
- This is a targeted detector, **not a full antivirus**. A `CLEAN` result means *these* checks found nothing — keep good hygiene: copy → paste → verify the **full** address before every transfer, and re-run after reboots.

Provided as-is, no warranty. macOS only.
