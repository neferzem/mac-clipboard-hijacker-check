#!/usr/bin/env bash
#
# mac-clipboard-hijacker-check / scan.sh
#
# Read-only detector for macOS clipboard hijackers (clippers) and AMOS-style
# stealers that swap copied crypto addresses on paste.
#
# It NEVER deletes, moves, unloads, or modifies anything. It only looks and
# reports. Safe to run and safe to share.
#
# Usage:   bash scan.sh
# Better:  sudo bash scan.sh   (also queries launchctl system services)
#
set -u

# ---------- output helpers ----------
if [ -t 1 ]; then
  RED=$'\033[31m'; GRN=$'\033[32m'; YEL=$'\033[33m'; BLU=$'\033[34m'; BLD=$'\033[1m'; RST=$'\033[0m'
else
  RED=''; GRN=''; YEL=''; BLU=''; BLD=''; RST=''
fi

FINDINGS=0   # confirmed infection signals
SUSPECTS=0   # things worth a human look

hit()    { FINDINGS=$((FINDINGS+1)); printf '%s[INFECTED]%s   %s\n' "$RED" "$RST" "$1"; }
suspect(){ SUSPECTS=$((SUSPECTS+1)); printf '%s[SUSPECT]%s    %s\n' "$YEL" "$RST" "$1"; }
ok()     { printf '%s[ok]%s         %s\n' "$GRN" "$RST" "$1"; }
section(){ printf '\n%s%s== %s ==%s\n' "$BLD" "$BLU" "$1" "$RST"; }

if [ "$(uname)" != "Darwin" ]; then
  echo "This check is for macOS only."; exit 2
fi

echo "${BLD}Mac clipboard-hijacker check${RST}  —  read-only, makes no changes"
echo "$(date '+%Y-%m-%d %H:%M:%S')  host: $(scutil --get LocalHostName 2>/dev/null || hostname)"

# ============================================================
# 1. Behavioral clipboard-swap test (the strongest signal)
# ============================================================
section "1. Clipboard swap test"

# Save whatever the user currently has, so we can restore it.
ORIG_CLIP="$(pbpaste 2>/dev/null || true)"

# Representative addresses across chains. A clipper usually swaps at least one.
TEST_ADDRS=(
  "0x1111111111111111111111111111111111111111"          # ETH / ERC-20 (USDT etc.)
  "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"                   # BTC legacy
  "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"          # BTC bech32
  "TEn3Z9p7Qe6m6kq1bQ2y9N9Qe6m6kq1bQ2"                  # TRON / TRC-20
  "5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf" # base58 (SOL-ish)
)

swap_detected=0
for addr in "${TEST_ADDRS[@]}"; do
  printf '%s' "$addr" | pbcopy 2>/dev/null
  sleep 1.2
  got="$(pbpaste 2>/dev/null || true)"
  if [ "$got" != "$addr" ]; then
    swap_detected=1
    # Show only a masked diff, never assume it's safe to echo full attacker data.
    short_got="$(printf '%s' "$got" | head -c 64)"
    hit "Clipboard was MODIFIED on paste. Copied a test address, got back something else."
    printf '             copied : %s\n' "$addr"
    printf '             pasted : %s%s\n' "$short_got" "$( [ ${#got} -gt 64 ] && echo '…' )"
    printf '             %sAn active clipboard hijacker is running on this machine.%s\n' "$RED" "$RST"
    break
  fi
done

# Restore the user's original clipboard.
printf '%s' "$ORIG_CLIP" | pbcopy 2>/dev/null || true

[ "$swap_detected" -eq 0 ] && ok "Copied test addresses across 5 chains; none were swapped on paste."

# ============================================================
# 2. Hidden payload folders in Application Support
# ============================================================
section "2. Hidden folders in ~/Library/Application Support"

APPSUP="$HOME/Library/Application Support"
hidden_found=0
if [ -d "$APPSUP" ]; then
  while IFS= read -r d; do
    [ -z "$d" ] && continue
    hidden_found=1
    base="$(basename "$d")"
    case "$base" in
      .com.apple.accountsd*|.com.apple.metadata.mds*)
        hit "Known-malicious hidden folder: $d" ;;
      .com.apple.*)
        hit "Apple-impersonating hidden folder (Apple never hides these with a leading dot): $d" ;;
      *)
        suspect "Hidden folder in Application Support — worth a look: $d" ;;
    esac
  done < <(find "$APPSUP" -maxdepth 1 -type d -name '.*' 2>/dev/null)
fi
[ "$hidden_found" -eq 0 ] && ok "No hidden (dot-prefixed) folders in Application Support."

# ============================================================
# 3. Persistence: LaunchDaemons / LaunchAgents
# ============================================================
section "3. LaunchDaemons / LaunchAgents persistence"

PLIST_DIRS=(
  "/Library/LaunchDaemons"
  "/Library/LaunchAgents"
  "$HOME/Library/LaunchAgents"
)
# Patterns that legit third-party plists rarely contain but clippers do.
RED_FLAGS='osascript|/bin/bash -c|/bin/sh -c|launchctl asuser|curl |/usr/bin/curl|base64 -d|Application Support/\.|/private/tmp/|/var/folders/.*/T/'
plist_problem=0

for dir in "${PLIST_DIRS[@]}"; do
  [ -d "$dir" ] || continue
  while IFS= read -r p; do
    [ -z "$p" ] && continue
    base="$(basename "$p")"
    # Known-bad labels from this incident.
    case "$base" in
      com.apple.accountsd.helper.plist|com.apple.metadata.mds.worker.plist)
        hit "Known-malicious persistence file: $p"; plist_problem=1; continue ;;
    esac
    # Apple-looking label living outside /System (real Apple items live in /System/Library).
    # Heuristic, not proof — flag as a suspect for a human to inspect, not as confirmed infection.
    if printf '%s' "$base" | grep -q '^com\.apple\.'; then
      suspect "Apple-named plist in a third-party location (real Apple daemons live under /System/Library): $p"
      plist_problem=1; continue
    fi
    # Content red flags.
    if grep -aEl "$RED_FLAGS" "$p" >/dev/null 2>&1; then
      match="$(grep -aoE "$RED_FLAGS" "$p" 2>/dev/null | sort -u | tr '\n' ' ')"
      suspect "Plist runs shell/network/hidden-path code: $p  [$match]"
      plist_problem=1
    fi
  done < <(find "$dir" -maxdepth 1 -type f -name '*.plist' 2>/dev/null)
done
[ "$plist_problem" -eq 0 ] && ok "No Apple-impersonating or shell/network-launching plists found."

# ============================================================
# 4. Known indicators (IOCs) anywhere under home
# ============================================================
section "4. Known indicator names"

ioc_found=0
while IFS= read -r f; do
  [ -z "$f" ] && continue
  case "$f" in
    *MalwareQuarantine*|*SecurityQuarantine*) continue ;;  # skip your own evidence vault
  esac
  ioc_found=1
  hit "Indicator file present outside quarantine: $f"
done < <(find "$HOME" \
            -path "$HOME/MalwareQuarantine" -prune -o \
            -path "$HOME/SecurityQuarantine*" -prune -o \
            \( -name 'AccountsHelper' \
               -o -name '.com.apple.accountsd' \
               -o -name '.com.apple.metadata.mds' \) -print 2>/dev/null)
[ "$ioc_found" -eq 0 ] && ok "No known indicator names found in your home folder."

# ============================================================
# 5. Running processes
# ============================================================
section "5. Running processes"

PS_OUT="$(ps -ax -o pid,command 2>/dev/null)"
proc_hit=0
# Malicious user-space copies of these; the legit ones live under /System/Library.
while IFS= read -r line; do
  [ -z "$line" ] && continue
  case "$line" in
    *grep*|*scan.sh*) continue ;;
    *"Library/Application Support/.com.apple"*) hit "Suspicious process from hidden Application Support: $line"; proc_hit=1 ;;
    *AccountsHelper*)                            hit "Suspicious process 'AccountsHelper': $line"; proc_hit=1 ;;
  esac
done < <(printf '%s\n' "$PS_OUT" | grep -aiE 'AccountsHelper|Application Support/\.com\.apple')
[ "$proc_hit" -eq 0 ] && ok "No malicious payload processes running."

# ============================================================
# 6. launchctl services (best with sudo)
# ============================================================
section "6. launchctl services"

if [ "$(id -u)" -eq 0 ]; then
  for label in com.apple.accountsd.helper com.apple.metadata.mds.worker; do
    if launchctl print "system/$label" >/dev/null 2>&1; then
      hit "Malicious launchctl system service is loaded: system/$label"
    else
      ok "Service not loaded: system/$label"
    fi
  done
else
  ok "Skipped system-service query (run with: sudo bash scan.sh — to also check this)."
fi

# ============================================================
# Verdict
# ============================================================
section "Verdict"
if [ "$FINDINGS" -gt 0 ]; then
  printf '%s%sINFECTED — %d strong signal(s), %d suspect item(s).%s\n' "$BLD" "$RED" "$FINDINGS" "$SUSPECTS" "$RST"
  echo "Stop crypto/login activity now. Do NOT paste wallet addresses. Rotate secrets from a CLEAN device."
  echo "Preserve evidence (paths above) — do not delete it yourself. Get expert help for removal."
  exit 1
elif [ "$SUSPECTS" -gt 0 ]; then
  printf '%s%sSUSPICIOUS — %d item(s) need a human look (see [SUSPECT] lines).%s\n' "$BLD" "$YEL" "$SUSPECTS" "$RST"
  echo "Not proof of infection, but inspect those entries before trusting this machine with crypto."
  exit 1
else
  printf '%s%sCLEAN — no clipboard swap and no known persistence/indicators found.%s\n' "$BLD" "$GRN" "$RST"
  echo "Good hygiene anyway: copy → paste → verify the FULL address before every transfer, and re-run after reboots."
  exit 0
fi
