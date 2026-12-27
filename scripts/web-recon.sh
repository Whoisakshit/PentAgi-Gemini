#!/usr/bin/env bash
# Compound web reconnaissance, JS/secret mining, and vulnerability triage pipeline for Vulnix.
# Runs wafw00f, httpx (-json), katana + JS endpoint/gitleaks mining, tech-fuzz, web-probes, and nuclei
# with hard per-stage timeouts so it always finishes inside TERMINAL_TOOL_TIMEOUT (180s) without leaving orphans.
set -uo pipefail

if [ "$#" -lt 1 ]; then
    echo "Usage: web-recon <url> [crawl_depth]" >&2
    exit 2
fi

TARGET="$1"
DEPTH="${2:-2}"
WORKDIR="$(mktemp -d /tmp/webrecon-XXXXXX)"
JS_DIR="$WORKDIR/js"
mkdir -p "$JS_DIR"
trap 'rm -rf "$WORKDIR"' EXIT

echo "=== [1/6] WAF Detection ==="
if command -v wafw00f >/dev/null 2>&1; then
    timeout 12 wafw00f "$TARGET" 2>/dev/null | grep -E "is behind|No WAF|Generic" || true
else
    echo "wafw00f not installed"
fi

echo "=== [2/6] HTTP Probe (httpx -json) ==="
if command -v httpx >/dev/null 2>&1; then
    printf '%s\n' "$TARGET" | timeout 15 httpx -silent -json -title -tech-detect -status-code -web-server -timeout 8 | tee "$WORKDIR/httpx.jsonl" || true
else
    echo "httpx not installed"
fi

echo "=== [3/6] Endpoint Crawl (katana) ==="
if command -v katana >/dev/null 2>&1; then
    timeout 35 katana -u "$TARGET" -d "$DEPTH" -jc -silent -timeout 8 -ct 30 2>/dev/null | head -n 80 | tee "$WORKDIR/urls.txt" || true
else
    printf '%s\n' "$TARGET" > "$WORKDIR/urls.txt"
fi

if [ ! -s "$WORKDIR/urls.txt" ]; then
    printf '%s\n' "$TARGET" > "$WORKDIR/urls.txt"
fi

echo "=== [4/6] JS Bundle Route & Secret Mining ==="
grep -Eoi 'https?://[^"'\'' <>]+\.js(\?[^"'\'' <>]*)?' "$WORKDIR/urls.txt" | sort -u | head -n 10 > "$WORKDIR/js_urls.txt" || true
if [ -s "$WORKDIR/js_urls.txt" ]; then
    idx=0
    while IFS= read -r js_url; do
        idx=$((idx + 1))
        curl -skL --max-time 5 "$js_url" -o "$JS_DIR/bundle_${idx}.js" || true
    done < "$WORKDIR/js_urls.txt"

    echo "-- Hidden API / Route candidates from JS --"
    grep -RhoE '["'\''](/[a-zA-Z0-9_./:-]*api[a-zA-Z0-9_./:-]*|/v[0-9]+/[a-zA-Z0-9_./:-]*|/graphql[a-zA-Z0-9_./:-]*|/admin[a-zA-Z0-9_./:-]*)["'\'']' "$JS_DIR" 2>/dev/null \
        | tr -d '"'\''' | sort -u | head -n 40 || true

    if command -v gitleaks >/dev/null 2>&1; then
        echo "-- Secret Scan (gitleaks) --"
        timeout 15 gitleaks detect --no-git --source "$JS_DIR" --no-banner --exit-code 0 2>/dev/null | head -n 30 || true
    fi
else
    echo "No external JS bundles discovered."
fi

echo "=== [5/6] Tech Micro-Fuzz & CORS/GraphQL Probes ==="
if command -v tech-fuzz >/dev/null 2>&1; then
    timeout 20 tech-fuzz --url "$TARGET" 2>/dev/null || true
fi
if command -v web-probes >/dev/null 2>&1; then
    timeout 20 web-probes --url "$TARGET" --mode all 2>/dev/null || true
fi

echo "=== [6/6] Template Vulnerability Scan (nuclei) ==="
if command -v nuclei >/dev/null 2>&1; then
    timeout 55 nuclei -l "$WORKDIR/urls.txt" -silent -severity low,medium,high,critical -timeout 6 -retries 1 -c 15 -bulk-size 15 -mhe 10 -rate-limit 40 2>/dev/null || true
else
    echo "nuclei not installed"
fi

echo "=== Web Recon Complete ==="
