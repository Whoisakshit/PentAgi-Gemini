#!/usr/bin/env bash
# Single-pass TLS, fingerprinting, and web server misconfiguration check.
# Emits compact structured lines auto-parsed by pkg/evidence/extractor.go.
set -uo pipefail

if [ "$#" -lt 1 ]; then
    echo "Usage: web-tls-check <url>" >&2
    exit 2
fi

TARGET="$1"

echo "=== [1/3] Fingerprint (whatweb) ==="
if command -v whatweb >/dev/null 2>&1; then
    whatweb --color=never --no-errors --open-timeout=8 --read-timeout=10 -a 1 "$TARGET" 2>/dev/null | head -n 10 || true
else
    echo "whatweb not installed"
fi

echo "=== [2/3] TLS Audit (testssl.sh) ==="
if command -v testssl.sh >/dev/null 2>&1; then
    timeout 60 testssl.sh --fast --color 0 --warnings off --quiet "$TARGET" 2>/dev/null \
        | grep -iE "VULNERABLE|expired|self-signed|not offered|TLS 1\.0|TLS 1\.1|weak|CRITICAL|HIGH|MEDIUM" \
        | head -n 30 \
        | sed "s/^/[TLS_ISSUE] $TARGET | /" || true
else
    echo "testssl.sh not installed"
fi

echo "=== [3/3] Server Checks (nikto) ==="
if command -v nikto >/dev/null 2>&1; then
    timeout 60 nikto -h "$TARGET" -Tuning 123b -maxtime 55 -nointeractive 2>/dev/null \
        | grep -E "^\+ " | head -n 30 || true
else
    echo "nikto not installed"
fi
