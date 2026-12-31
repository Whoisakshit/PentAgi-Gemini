#!/usr/bin/env bash
# Single-pass TLS (structured testssl.sh JSON parsing, R9), fingerprinting, and Nikto observations.
# Persists outputs under ${OUT_DIR:-/work/tls/<timestamp>} and emits [TLS_ISSUE] only for real
# LOW/MEDIUM/HIGH/CRITICAL/WARN severities (strictly ignoring OK/INFO/DEBUG).
set -uo pipefail

if [ "$#" -lt 1 ]; then
    echo "Usage: web-tls-check <url> [--out-dir DIR] [--testssl-json FILE]" >&2
    exit 2
fi

TARGET="$1"
shift
OUT_DIR="${OUT_DIR:-}"
TESTSSL_JSON_IN=""

while [ "$#" -gt 0 ]; do
    case "$1" in
        --out-dir) OUT_DIR="${2:-}"; shift 2 ;;
        --testssl-json) TESTSSL_JSON_IN="${2:-}"; shift 2 ;;
        *) echo "Unknown arg: $1" >&2; exit 2 ;;
    esac
done

TS="$(date -u +%Y%m%dT%H%M%SZ)"
if [ -z "$OUT_DIR" ]; then
    if [ -d /work ] && [ -w /work ]; then
        OUT_DIR="/work/tls/$TS"
    else
        OUT_DIR="/tmp/vulnix-tls/$TS"
    fi
fi
mkdir -p "$OUT_DIR"
echo "[ARTIFACTS] dir=$OUT_DIR"

emit_status() {
    local stage="$1" status="$2" rc="$3" note="${4:-}"
    printf '[SCAN_STATUS] stage=%s status=%s exit=%s %s\n' "$stage" "$status" "$rc" "$note"
}

map_rc() {
    local rc="$1"
    if [ "$rc" -eq 0 ]; then echo "ok"
    elif [ "$rc" -eq 124 ]; then echo "timeout"
    else echo "failed"
    fi
}

parse_testssl_json() {
    local json_file="$1"
    python3 - "$json_file" "$TARGET" <<'PY'
import json, sys
path, target = sys.argv[1], sys.argv[2]
allowed = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "WARN"}
try:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        data = json.load(fh)
except Exception as exc:
    print(f"[WARN] failed to parse testssl JSON: {exc}", file=sys.stderr)
    raise SystemExit(1)

entries = data if isinstance(data, list) else data.get("scanResult", [{}])[0].get("vulnerabilities", [])
if not isinstance(entries, list):
    entries = []
count = 0
for item in entries:
    if not isinstance(item, dict):
        continue
    sev = str(item.get("severity", "")).upper().strip()
    if sev not in allowed:
        continue
    finding = str(item.get("finding", "")).strip()
    low = finding.lower()
    if "not vulnerable (ok)" in low or "not offered (ok)" in low:
        continue
    cid = str(item.get("id", "tls")).strip()
    print(f"[TLS_ISSUE] {target} | {sev} {cid}: {finding}")
    count += 1
    if count >= 40:
        break
PY
}

echo "=== [1/3] Fingerprint (whatweb) ==="
if command -v whatweb >/dev/null 2>&1; then
    timeout 20 whatweb --color=never --no-errors --open-timeout=8 --read-timeout=10 -a 1 "$TARGET" >"$OUT_DIR/whatweb.txt" 2>"$OUT_DIR/whatweb.err"
    rc=$?
    head -n 10 "$OUT_DIR/whatweb.txt" || true
    emit_status "whatweb" "$(map_rc "$rc")" "$rc" "artifact=$OUT_DIR/whatweb.txt"
else
    echo "whatweb not installed"
    emit_status "whatweb" "skipped" 127 "reason=not_installed"
fi

echo "=== [2/3] TLS Audit (testssl.sh JSON) ==="
if [ -n "$TESTSSL_JSON_IN" ] && [ -f "$TESTSSL_JSON_IN" ]; then
    parse_testssl_json "$TESTSSL_JSON_IN"
    rc=$?
    emit_status "testssl" "$(map_rc "$rc")" "$rc" "artifact=$TESTSSL_JSON_IN"
elif command -v testssl.sh >/dev/null 2>&1; then
    JSON_OUT="$OUT_DIR/testssl.json"
    timeout 90 testssl.sh --fast --color 0 --warnings off --quiet --jsonfile "$JSON_OUT" "$TARGET" >"$OUT_DIR/testssl.log" 2>"$OUT_DIR/testssl.err"
    rc=$?
    if [ -s "$JSON_OUT" ]; then
        parse_testssl_json "$JSON_OUT" || true
    fi
    emit_status "testssl" "$(map_rc "$rc")" "$rc" "artifact=$JSON_OUT"
else
    echo "testssl.sh not installed"
    emit_status "testssl" "skipped" 127 "reason=not_installed"
fi

echo "=== [3/3] Server Observations (nikto) ==="
if command -v nikto >/dev/null 2>&1; then
    timeout 65 nikto -h "$TARGET" -Tuning 123b -maxtime 55 -nointeractive >"$OUT_DIR/nikto.txt" 2>"$OUT_DIR/nikto.err"
    rc=$?
    grep -E "^\+ " "$OUT_DIR/nikto.txt" | head -n 30 || true
    emit_status "nikto" "$(map_rc "$rc")" "$rc" "artifact=$OUT_DIR/nikto.txt"
else
    echo "nikto not installed"
    emit_status "nikto" "skipped" 127 "reason=not_installed"
fi
