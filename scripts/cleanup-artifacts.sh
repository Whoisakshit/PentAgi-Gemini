#!/usr/bin/env bash
# Securely cleans up temporary session cookies, Playwright storage_state files,
# VNC password files, browser profiles, and scratch screenshots (#134).
set -uo pipefail

DRY_RUN=0
TARGET_DIR=""

while [ "$#" -gt 0 ]; do
    case "$1" in
        --dry-run) DRY_RUN=1; shift ;;
        --dir) TARGET_DIR="${2:-}"; shift 2 ;;
        *) echo "Usage: cleanup-artifacts [--dir DIR] [--dry-run]" >&2; exit 2 ;;
    esac
done

secure_rm() {
    local f="$1"
    [ -e "$f" ] || return 0
    if [ "$DRY_RUN" -eq 1 ]; then
        echo "[DRY_RUN] would remove: $f"
        return 0
    fi
    if [ -f "$f" ] && command -v shred >/dev/null 2>&1; then
        shred -u -n 1 "$f" 2>/dev/null || rm -f "$f"
    else
        rm -rf "$f"
    fi
    echo "[CLEANED] $f"
}

if [ -x /usr/local/bin/browser-ui ] && [ "$DRY_RUN" -eq 0 ]; then
    /usr/local/bin/browser-ui purge >/dev/null 2>&1 || true
fi

secure_rm /tmp/browser-ui/vnc.passwd
secure_rm /tmp/browser-ui/chrome-profile
secure_rm /tmp/web-browser-shot.png

for dir in /tmp "${TARGET_DIR:-}"; do
    [ -n "$dir" ] && [ -d "$dir" ] || continue
    while IFS= read -r -d '' f; do
        secure_rm "$f"
    done < <(find "$dir" -maxdepth 2 -type f \( -name "*cookies*.json" -o -name "*storage_state*.json" -o -name "*.state.json" -o -name "vnc.passwd" -o -name "*.har" \) -print0 2>/dev/null)
done

echo "[SCAN_STATUS] stage=cleanup-artifacts status=ok exit=0 dry_run=$DRY_RUN"
