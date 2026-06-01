#!/usr/bin/env bash
#
# mac-clipboard-hijacker-check / scan.sh
#
# Read-only detector for macOS clipboard hijackers (clippers) and AMOS-style
# stealers that swap copied crypto addresses on paste.
#
# It makes NO changes to your files or system. The only thing it touches is the
# clipboard: it briefly writes test data during the swap test and restores your
# original clipboard afterwards (including on interrupt). Safe to run and share.
#
# Usage:   bash scan.sh
# Better:  sudo bash scan.sh   (also queries launchctl system-domain services)
#
set -u

# ---------- output helpers ----------
if [ -t 1 ]; then
  RED=$'\033[31m'; GRN=$'\033[32m'; YEL=$'\033[33m'; BLU=$'\033[34m'; BLD=$'\033[1m'; RST=$'\033[0m'
else
  RED=''; GRN=''; YEL=''; BLU=''; BLD=''; RST=''
fi

FINDINGS=0          # confirmed infection signals
SUSPECTS=0          # things worth a human look
CLIP_STATUS=unknown # pass | swap | inconclusive

hit()    { FINDINGS=$((FINDINGS+1)); printf '%s[INFECTED]%s     %s\n' "$RED" "$RST" "$1"; }
suspect(){ SUSPECTS=$((SUSPECTS+1)); printf '%s[SUSPECT]%s      %s\n' "$YEL" "$RST" "$1"; }
ok()     { printf '%s[ok]%s           %s\n' "$GRN" "$RST" "$1"; }
info()   { printf '%s[info]%s         %s\n' "$BLU" "$RST" "$1"; }
section(){ printf '\n%s%s== %s ==%s\n' "$BLD" "$BLU" "$1" "$RST"; }

if [ "$(uname)" != "Darwin" ]; then
  echo "This check is for macOS only."; exit 2
fi

# ---------- resolve the real (GUI) user, even under sudo ----------
if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ]; then
  IS_ROOT=1; TARGET_USER="$SUDO_USER"
else
  IS_ROOT=$([ "$(id -u)" -eq 0 ] && echo 1 || echo 0); TARGET_USER="$(id -un)"
fi
TARGET_UID="$(id -u "$TARGET_USER" 2>/dev/null || id -u)"
USER_HOME="$(dscl . -read /Users/"$TARGET_USER" NFSHomeDirectory 2>/dev/null | awk '{print $2}')"
[ -z "$USER_HOME" ] && USER_HOME="$HOME"

# Run a command in the target user's GUI context (needed for pbcopy/pbpaste when root).
clip() {
  if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ]; then
    launchctl asuser "$TARGET_UID" sudo -u "$TARGET_USER" "$@"
  else
    "$@"
  fi
}

echo "${BLD}Mac clipboard-hijacker check${RST}  —  no file/system changes; restores your clipboard"
echo "$(date '+%Y-%m-%d %H:%M:%S')  host: $(scutil --get LocalHostName 2>/dev/null || hostname)  user: $TARGET_USER"

# ============================================================
# 1. Behavioral clipboard-swap test (the strongest signal)
# ============================================================
section "1. Clipboard swap test"

# Save the user's current clipboard and guarantee restore (even on Ctrl-C).
ORIG_CLIP=""; CLIP_SAVED=0
restore_clip() {
  [ "$CLIP_SAVED" -eq 1 ] || return 0
  printf '%s' "$ORIG_CLIP" | clip pbcopy 2>/dev/null || true
}
trap restore_clip EXIT INT TERM
ORIG_CLIP="$(clip pbpaste 2>/dev/null || true)"; CLIP_SAVED=1

# Preflight: confirm the clipboard API actually round-trips a benign value here.
# In sandboxes / headless / non-GUI sessions pbcopy can silently fail and pbpaste
# returns empty — which must NOT be mistaken for an address swap.
SENTINEL="clipcheck-$$-not-an-address"
preflight_ok=0
if printf '%s' "$SENTINEL" | clip pbcopy 2>/dev/null; then
  sleep 0.3
  [ "$(clip pbpaste 2>/dev/null || true)" = "$SENTINEL" ] && preflight_ok=1
fi

if [ "$preflight_ok" -ne 1 ]; then
  CLIP_STATUS=inconclusive
  suspect "Clipboard API is not usable here (pbcopy/pbpaste round-trip failed)."
  info    "The most important test could NOT run. Re-run in a normal Terminal in a"
  info    "logged-in desktop session (not over a headless/SSH/sandbox shell)."
else
  # Representative addresses across chains. A clipper usually swaps at least one.
  TEST_ADDRS=(
    "0x1111111111111111111111111111111111111111"           # ETH / ERC-20 (USDT etc.)
    "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"                    # BTC legacy
    "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"           # BTC bech32
    "TEn3Z9p7Qe6m6kq1bQ2y9N9Qe6m6kq1bQ2"                   # TRON / TRC-20
    "So11111111111111111111111111111111111111112"          # Solana public address
  )
  swap=0
  for addr in "${TEST_ADDRS[@]}"; do
    printf '%s' "$addr" | clip pbcopy 2>/dev/null
    sleep 1.0
    if [ "$(clip pbpaste 2>/dev/null || true)" != "$addr" ]; then swap=1; break; fi
  done
  if [ "$swap" -eq 1 ]; then
    CLIP_STATUS=swap
    hit  "Clipboard was MODIFIED on paste — a test address came back changed."
    info "An active clipboard hijacker is running on this machine."
    info "The substituted value is intentionally NOT printed (it could be sensitive)."
  else
    CLIP_STATUS=pass
    ok "Copied test addresses across 5 chains; none were swapped on paste."
  fi
fi

# ============================================================
# 2. Hidden payload folders in Application Support
# ============================================================
section "2. Hidden folders in ~/Library/Application Support"

APPSUP="$USER_HOME/Library/Application Support"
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
  "$USER_HOME/Library/LaunchAgents"
)
# Patterns legit third-party plists rarely contain but clippers do.
RED_FLAGS='osascript|/bin/bash -c|/bin/sh -c|launchctl asuser|curl |/usr/bin/curl|base64 -d|Application Support/\.|/private/tmp/|/var/folders/.*/T/'
plist_problem=0

for dir in "${PLIST_DIRS[@]}"; do
  [ -d "$dir" ] || continue
  while IFS= read -r p; do
    [ -z "$p" ] && continue
    base="$(basename "$p")"
    case "$base" in
      com.apple.accountsd.helper.plist|com.apple.metadata.mds.worker.plist)
        hit "Known-malicious persistence file: $p"; plist_problem=1; continue ;;
    esac
    # Apple-looking label outside /System — heuristic, flag for a human, not as proof.
    if printf '%s' "$base" | grep -q '^com\.apple\.'; then
      suspect "Apple-named plist in a third-party location (real Apple daemons live under /System/Library): $p"
      plist_problem=1; continue
    fi
    if grep -aEl "$RED_FLAGS" "$p" >/dev/null 2>&1; then
      match="$(grep -aoE "$RED_FLAGS" "$p" 2>/dev/null | sort -u | tr '\n' ' ')"
      suspect "Plist runs shell/network/hidden-path code: $p  [$match]"
      plist_problem=1
    fi
  done < <(find "$dir" -maxdepth 1 -type f -name '*.plist' 2>/dev/null)
done
[ "$plist_problem" -eq 0 ] && ok "No Apple-impersonating or shell/network-launching plists found."

# ============================================================
# 4. Known indicators (IOCs) under the user's home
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
done < <(find "$USER_HOME" \
            -path "$USER_HOME/MalwareQuarantine" -prune -o \
            -path "$USER_HOME/SecurityQuarantine*" -prune -o \
            \( -name 'AccountsHelper' \
               -o -name '.com.apple.accountsd' \
               -o -name '.com.apple.metadata.mds' \) -print 2>/dev/null)
[ "$ioc_found" -eq 0 ] && ok "No known indicator names found in the home folder."

# ============================================================
# 5. Running processes
# ============================================================
section "5. Running processes"

proc_hit=0
while IFS= read -r line; do
  [ -z "$line" ] && continue
  case "$line" in
    *grep*|*scan.sh*) continue ;;
    *"Library/Application Support/.com.apple"*) hit "Suspicious process from hidden Application Support: $line"; proc_hit=1 ;;
    *AccountsHelper*)                            hit "Suspicious process 'AccountsHelper': $line"; proc_hit=1 ;;
  esac
done < <(ps -ax -o pid,command 2>/dev/null | grep -aiE 'AccountsHelper|Application Support/\.com\.apple')
[ "$proc_hit" -eq 0 ] && ok "No malicious payload processes running."

# ============================================================
# 6. launchctl services (user gui domain + system domain)
# ============================================================
section "6. launchctl services"

for label in com.apple.accountsd.helper com.apple.metadata.mds.worker; do
  if launchctl print "gui/$TARGET_UID/$label" >/dev/null 2>&1; then
    hit "Malicious launchctl USER service is loaded: gui/$TARGET_UID/$label"
  else
    ok "Not loaded (user domain): gui/$TARGET_UID/$label"
  fi
  if [ "$IS_ROOT" -eq 1 ]; then
    if launchctl print "system/$label" >/dev/null 2>&1; then
      hit "Malicious launchctl SYSTEM service is loaded: system/$label"
    else
      ok "Not loaded (system domain): system/$label"
    fi
  fi
done
[ "$IS_ROOT" -ne 1 ] && info "System-domain services not checked (run with: sudo bash scan.sh)."

# ============================================================
# Verdict
# ============================================================
section "Verdict"
if [ "$FINDINGS" -gt 0 ]; then
  printf '%s%sINFECTED — %d strong signal(s), %d suspect item(s).%s\n' "$BLD" "$RED" "$FINDINGS" "$SUSPECTS" "$RST"
  echo "Stop crypto/login activity now. Do NOT paste wallet addresses. Rotate secrets from a CLEAN device."
  echo "Preserve evidence (paths above) — do not delete it yourself. Get expert help for removal."
  exit 1
elif [ "$CLIP_STATUS" = inconclusive ] && [ "$SUSPECTS" -le 1 ]; then
  printf '%s%sINCONCLUSIVE — the clipboard swap test could not run here.%s\n' "$BLD" "$YEL" "$RST"
  echo "Persistence/indicator checks found nothing, but the most important test was skipped."
  echo "Re-run in a normal desktop Terminal session to get a real result."
  exit 2
elif [ "$SUSPECTS" -gt 0 ]; then
  printf '%s%sSUSPICIOUS — %d item(s) need a human look (see [SUSPECT] lines).%s\n' "$BLD" "$YEL" "$SUSPECTS" "$RST"
  echo "Not proof of infection, but inspect those entries before trusting this machine with crypto."
  exit 1
else
  printf '%s%sCLEAN — no clipboard swap and no known persistence/indicators found.%s\n' "$BLD" "$GRN" "$RST"
  echo "Good hygiene anyway: copy → paste → verify the FULL address before every transfer, and re-run after reboots."
  exit 0
fi
