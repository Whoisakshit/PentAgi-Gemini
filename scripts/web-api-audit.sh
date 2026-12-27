#!/usr/bin/env bash
# Single-pass historical URLs, API route discovery, secret scan, and optional OpenAPI check.
# Emits compact structured lines auto-parsed by pkg/evidence/extractor.go.
set -uo pipefail

if [ "$#" -lt 1 ]; then
    echo "Usage: web-api-audit <url_or_domain> [openapi_url] [local_dir]" >&2
    exit 2
fi

TARGET="$1"
OPENAPI_URL="${2:-}"
LOCAL_DIR="${3:-}"
HOST="$(printf '%s' "$TARGET" | sed -E 's#https?://##; s#/.*##; s#:.*##')"

echo "=== [1/4] Historical URLs (gau / waybackurls) ==="
{
    if command -v gau >/dev/null 2>&1; then
        timeout 25 gau --subs --threads 2 "$HOST" 2>/dev/null | head -n 100 || true
    fi
    if command -v waybackurls >/dev/null 2>&1; then
        printf '%s\n' "$HOST" | timeout 20 waybackurls 2>/dev/null | head -n 100 || true
    fi
} | sort -u | head -n 80 | sed -E 's/^(https?:\/\/.+)$/[TECH_HIT] \1 (0)/' || true

echo "=== [2/4] Secret Scan (trufflehog) ==="
if [ -n "$LOCAL_DIR" ] && [ -d "$LOCAL_DIR" ] && command -v trufflehog >/dev/null 2>&1; then
    timeout 30 trufflehog filesystem --no-update --only-verified --json "$LOCAL_DIR" 2>/dev/null \
        | jq -r '"[TRUFFLEHOG] " + (.DetectorName // "unknown") + " | " + (.SourceMetadata.Data.Filesystem.file // "unknown")' 2>/dev/null \
        | head -n 20 || true
else
    echo "Skipped (pass local_dir as 3rd arg)"
fi

echo "=== [3/4] API Route Probe (kiterunner) ==="
if command -v kr >/dev/null 2>&1 && [ -f /opt/kiterunner/routes-small.kite ]; then
    timeout 45 kr scan "$TARGET" -w /opt/kiterunner/routes-small.kite -x 5 --ignore-length 0 -q 2>/dev/null \
        | head -n 30 || true
else
    echo "kiterunner wordlist not cached"
fi

echo "=== [4/4] OpenAPI Schema Test (schemathesis) ==="
if [ -n "$OPENAPI_URL" ] && command -v schemathesis >/dev/null 2>&1; then
    timeout 45 schemathesis run "$OPENAPI_URL" --max-examples=5 --checks=not_a_server_error --request-timeout=8 2>/dev/null \
        | tail -n 30 || true
else
    echo "Skipped (pass openapi_url as 2nd arg)"
fi
