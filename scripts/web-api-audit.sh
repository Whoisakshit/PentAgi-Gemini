#!/usr/bin/env bash
# Single-pass historical URLs ([HISTORICAL_URL]), secret scan, kiterunner API route discovery (R11),
# and OpenAPI auto-discovery + schemathesis test. Emits [SCAN_STATUS] per stage.
set -uo pipefail

if [ "$#" -lt 1 ]; then
    echo "Usage: web-api-audit <url_or_domain> [openapi_url] [local_dir] [--insecure] [--out-dir DIR]" >&2
    exit 2
fi

TARGET="$1"
shift
OPENAPI_URL=""
LOCAL_DIR=""
INSECURE=0
OUT_DIR="${OUT_DIR:-}"

# Backwards-compatible positional args: [openapi_url] [local_dir]
pos=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        --insecure) INSECURE=1; shift ;;
        --out-dir) OUT_DIR="${2:-}"; shift 2 ;;
        -*) echo "Unknown option: $1" >&2; exit 2 ;;
        *)
            pos=$((pos + 1))
            if [ "$pos" -eq 1 ]; then OPENAPI_URL="$1"
            elif [ "$pos" -eq 2 ]; then LOCAL_DIR="$1"
            fi
            shift
            ;;
    esac
done

TS="$(date -u +%Y%m%dT%H%M%SZ)"
if [ -z "$OUT_DIR" ]; then
    if [ -d /work ] && [ -w /work ]; then
        OUT_DIR="/work/api/$TS"
    else
        OUT_DIR="/tmp/vulnix-api/$TS"
    fi
fi
mkdir -p "$OUT_DIR"
HOST="$(printf '%s' "$TARGET" | sed -E 's#https?://##; s#/.*##; s#:.*##')"
BASE_URL="${TARGET%/}"
if [[ ! "$BASE_URL" =~ ^https?:// ]]; then
    BASE_URL="https://$BASE_URL"
fi

CURL_TLS=()
if [ "$INSECURE" -eq 1 ]; then
    echo "[WARN] TLS verification disabled (--insecure)" >&2
    CURL_TLS=(-k)
fi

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

echo "[ARTIFACTS] dir=$OUT_DIR"

echo "=== [1/4] Historical URLs (gau / waybackurls) ==="
RAN_HIST=0
{
    if command -v gau >/dev/null 2>&1; then
        RAN_HIST=1
        timeout 25 gau --subs --threads 2 "$HOST" 2>/dev/null | head -n 100 || true
    fi
    if command -v waybackurls >/dev/null 2>&1; then
        RAN_HIST=1
        printf '%s\n' "$HOST" | timeout 20 waybackurls 2>/dev/null | head -n 100 || true
    fi
} | sort -u | head -n 80 >"$OUT_DIR/historical_urls.txt" || true

if [ "$RAN_HIST" -eq 1 ]; then
    sed -E 's/^(https?:\/\/.+)$/[HISTORICAL_URL] \1/' "$OUT_DIR/historical_urls.txt" || true
    emit_status "historical_urls" "ok" 0 "count=$(wc -l < "$OUT_DIR/historical_urls.txt" | tr -d ' ') artifact=$OUT_DIR/historical_urls.txt"
else
    echo "gau/waybackurls not installed"
    emit_status "historical_urls" "skipped" 127 "reason=not_installed"
fi

echo "=== [2/4] Secret Scan (trufflehog) ==="
if [ -n "$LOCAL_DIR" ] && [ -d "$LOCAL_DIR" ] && command -v trufflehog >/dev/null 2>&1; then
    timeout 35 trufflehog filesystem --no-update --only-verified --json "$LOCAL_DIR" >"$OUT_DIR/trufflehog.jsonl" 2>"$OUT_DIR/trufflehog.err"
    rc=$?
    jq -r '"[TRUFFLEHOG] " + (.DetectorName // "unknown") + " | " + (.SourceMetadata.Data.Filesystem.file // "unknown")' "$OUT_DIR/trufflehog.jsonl" 2>/dev/null | head -n 25 || true
    emit_status "trufflehog" "$(map_rc "$rc")" "$rc" "artifact=$OUT_DIR/trufflehog.jsonl"
else
    echo "Skipped (pass local_dir as 3rd arg)"
    emit_status "trufflehog" "skipped" 0 "reason=no_local_dir_or_binary"
fi

echo "=== [3/4] API Route Probe (kiterunner) ==="
KR_WORDLIST="${KITERUNNER_WORDLIST:-/opt/kiterunner/routes-small.kite}"
if command -v kr >/dev/null 2>&1 && [ -s "$KR_WORDLIST" ]; then
    timeout 50 kr scan "$BASE_URL" -w "$KR_WORDLIST" -x 5 --ignore-length 0 -q >"$OUT_DIR/kiterunner.txt" 2>"$OUT_DIR/kiterunner.err"
    rc=$?
    head -n 30 "$OUT_DIR/kiterunner.txt" || true
    emit_status "kiterunner" "$(map_rc "$rc")" "$rc" "wordlist=$KR_WORDLIST artifact=$OUT_DIR/kiterunner.txt"
else
    echo "kiterunner or wordlist ($KR_WORDLIST) not installed"
    emit_status "kiterunner" "skipped" 127 "reason=missing_binary_or_wordlist"
fi

echo "=== [4/4] OpenAPI Schema Test (schemathesis) ==="
if [ -z "$OPENAPI_URL" ]; then
    for cand in /openapi.json /swagger.json /v3/api-docs /api/openapi.json /swagger/v1/swagger.json; do
        code="$(curl -sS "${CURL_TLS[@]}" -o "$OUT_DIR/spec_probe.json" -w '%{http_code}' --max-time 5 "${BASE_URL}${cand}" 2>/dev/null || echo "000")"
        if [ "$code" = "200" ] && grep -qiE '"(openapi|swagger)"\s*:' "$OUT_DIR/spec_probe.json" 2>/dev/null; then
            OPENAPI_URL="${BASE_URL}${cand}"
            echo "[OPENAPI_DISCOVERED] $OPENAPI_URL"
            break
        fi
    done
fi

if [ -n "$OPENAPI_URL" ] && command -v schemathesis >/dev/null 2>&1; then
    ST_ARGS=(run "$OPENAPI_URL" --max-examples=5 --checks=not_a_server_error --request-timeout=8)
    if [ "$INSECURE" -eq 1 ]; then
        ST_ARGS+=(--verify-ssl=false)
    fi
    timeout 50 schemathesis "${ST_ARGS[@]}" >"$OUT_DIR/schemathesis.txt" 2>"$OUT_DIR/schemathesis.err"
    rc=$?
    tail -n 30 "$OUT_DIR/schemathesis.txt" || true
    emit_status "schemathesis" "$(map_rc "$rc")" "$rc" "spec=$OPENAPI_URL artifact=$OUT_DIR/schemathesis.txt"
else
    echo "Skipped (no OpenAPI spec found and none passed, or schemathesis unavailable)"
    emit_status "schemathesis" "skipped" 0 "reason=no_spec_or_binary"
fi
