#!/usr/bin/env bash
# Compound web reconnaissance, JS/secret mining, and vulnerability triage pipeline for Vulnix.
# Persists artifacts under ${OUT_DIR:-/work/recon/<timestamp>} (fallback /tmp/vulnix-recon/<timestamp>),
# auto-detects stack tags from httpx JSON for tech-fuzz, enforces TLS verification by default
# (--insecure opt-in), and emits [SCAN_STATUS] lines parsed by pkg/evidence/extractor.go.
set -uo pipefail

usage() {
    echo "Usage: web-recon <url> [crawl_depth] [--insecure] [--out-dir DIR] [--max-urls N] [--max-js N] [--stage-timeout S]" >&2
}

if [ "$#" -lt 1 ]; then
    usage
    exit 2
fi

TARGET="$1"
shift
DEPTH="2"
if [ "$#" -gt 0 ] && [[ "$1" =~ ^[0-9]+$ ]]; then
    DEPTH="$1"
    shift
fi

INSECURE=0
OUT_DIR="${OUT_DIR:-}"
MAX_URLS=80
MAX_JS=10
STAGE_TIMEOUT=55

while [ "$#" -gt 0 ]; do
    case "$1" in
        --insecure) INSECURE=1; shift ;;
        --out-dir) OUT_DIR="${2:-}"; shift 2 ;;
        --max-urls) MAX_URLS="${2:-80}"; shift 2 ;;
        --max-js) MAX_JS="${2:-10}"; shift 2 ;;
        --stage-timeout) STAGE_TIMEOUT="${2:-55}"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown argument: $1" >&2; usage; exit 2 ;;
    esac
done

TS="$(date -u +%Y%m%dT%H%M%SZ)"
if [ -z "$OUT_DIR" ]; then
    if [ -d /work ] && [ -w /work ]; then
        OUT_DIR="/work/recon/$TS"
    else
        OUT_DIR="/tmp/vulnix-recon/$TS"
    fi
fi
JS_DIR="$OUT_DIR/js"
mkdir -p "$JS_DIR"
echo "[ARTIFACTS] dir=$OUT_DIR"

CURL_TLS_FLAGS=()
SCRIPT_TLS_FLAGS=()
if [ "$INSECURE" -eq 1 ]; then
    echo "[WARN] TLS verification disabled (--insecure)" >&2
    CURL_TLS_FLAGS=(-k)
    SCRIPT_TLS_FLAGS=(--insecure)
fi

emit_status() {
    local stage="$1" status="$2" rc="$3" note="${4:-}"
    if [ -n "$note" ]; then
        printf '[SCAN_STATUS] stage=%s status=%s exit=%s %s\n' "$stage" "$status" "$rc" "$note"
    else
        printf '[SCAN_STATUS] stage=%s status=%s exit=%s\n' "$stage" "$status" "$rc"
    fi
}

map_rc() {
    local rc="$1"
    if [ "$rc" -eq 0 ]; then
        echo "ok"
    elif [ "$rc" -eq 124 ]; then
        echo "timeout"
    else
        echo "failed"
    fi
}

echo "=== [1/6] WAF Detection ==="
if command -v wafw00f >/dev/null 2>&1; then
    timeout 15 wafw00f "$TARGET" >"$OUT_DIR/wafw00f.txt" 2>"$OUT_DIR/wafw00f.err"
    rc=$?
    grep -E "is behind|No WAF|Generic" "$OUT_DIR/wafw00f.txt" || true
    emit_status "wafw00f" "$(map_rc "$rc")" "$rc" "artifact=$OUT_DIR/wafw00f.txt"
else
    echo "wafw00f not installed"
    emit_status "wafw00f" "skipped" 127 "reason=not_installed"
fi

echo "=== [2/6] HTTP Probe (httpx -json) ==="
DETECTED_TECH="common"
if command -v httpx >/dev/null 2>&1; then
    printf '%s\n' "$TARGET" | timeout 20 httpx -silent -json -title -tech-detect -status-code -web-server -timeout 8 >"$OUT_DIR/httpx.jsonl" 2>"$OUT_DIR/httpx.err"
    rc=$?
    cat "$OUT_DIR/httpx.jsonl"
    if [ -s "$OUT_DIR/httpx.jsonl" ] && command -v python3 >/dev/null 2>&1; then
        DETECTED_TECH="$(python3 - "$OUT_DIR/httpx.jsonl" <<'PY'
import json, sys
tags = {"common"}
mapping = {
    "spring": "spring", "java": "spring", "tomcat": "spring",
    "next.js": "nextjs", "nextjs": "nextjs",
    "laravel": "laravel", "php": "php",
    "django": "django", "flask": "flask", "fastapi": "fastapi",
    "express": "express", "node": "node", "rails": "rails", "ruby": "rails",
    "asp.net": "aspnet", "iis": "aspnet",
    "wordpress": "wordpress", "nginx": "nginx",
}
try:
    with open(sys.argv[1], "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            vals = list(obj.get("tech") or [])
            if obj.get("webserver"):
                vals.append(str(obj["webserver"]))
            for v in vals:
                lv = str(v).lower()
                for needle, stack in mapping.items():
                    if needle in lv:
                        tags.add(stack)
except Exception:
    pass
print(",".join(sorted(tags)))
PY
)"
    fi
    emit_status "httpx" "$(map_rc "$rc")" "$rc" "tech=$DETECTED_TECH artifact=$OUT_DIR/httpx.jsonl"
else
    echo "httpx not installed"
    emit_status "httpx" "skipped" 127 "reason=not_installed"
fi

echo "=== [3/6] Endpoint Crawl (katana) ==="
if command -v katana >/dev/null 2>&1; then
    timeout 35 katana -u "$TARGET" -d "$DEPTH" -jc -silent -timeout 8 -ct 30 >"$OUT_DIR/urls_raw.txt" 2>"$OUT_DIR/katana.err"
    rc=$?
    head -n "$MAX_URLS" "$OUT_DIR/urls_raw.txt" | sort -u | tee "$OUT_DIR/urls.txt"
    emit_status "katana" "$(map_rc "$rc")" "$rc" "count=$(wc -l < "$OUT_DIR/urls.txt" | tr -d ' ') artifact=$OUT_DIR/urls.txt"
else
    printf '%s\n' "$TARGET" > "$OUT_DIR/urls.txt"
    emit_status "katana" "skipped" 127 "reason=not_installed"
fi

if [ ! -s "$OUT_DIR/urls.txt" ]; then
    printf '%s\n' "$TARGET" > "$OUT_DIR/urls.txt"
fi

echo "=== [4/6] JS Bundle Route & Secret Mining ==="
grep -Eoi 'https?://[^"'\'' <>]+\.js(\?[^"'\'' <>]*)?' "$OUT_DIR/urls.txt" | sort -u | head -n "$MAX_JS" > "$OUT_DIR/js_urls.txt" || true
if [ -s "$OUT_DIR/js_urls.txt" ]; then
    idx=0
    fetch_fail=0
    while IFS= read -r js_url; do
        [ -z "$js_url" ] && continue
        idx=$((idx + 1))
        if ! curl -sSL "${CURL_TLS_FLAGS[@]}" --max-time 6 "$js_url" -o "$JS_DIR/bundle_${idx}.js" 2>/dev/null; then
            fetch_fail=$((fetch_fail + 1))
        fi
    done < "$OUT_DIR/js_urls.txt"

    echo "-- Hidden API / Route candidates from JS --"
    grep -RhoE '["'\''](/[a-zA-Z0-9_./:-]*api[a-zA-Z0-9_./:-]*|/v[0-9]+/[a-zA-Z0-9_./:-]*|/graphql[a-zA-Z0-9_./:-]*|/admin[a-zA-Z0-9_./:-]*)["'\'']' "$JS_DIR" 2>/dev/null \
        | tr -d '"'\''' | sort -u | head -n 60 | tee "$OUT_DIR/js_routes.txt" || true

    if command -v gitleaks >/dev/null 2>&1; then
        echo "-- Secret Scan (gitleaks) --"
        timeout 20 gitleaks detect --no-git --redact --source "$JS_DIR" --no-banner --exit-code 0 >"$OUT_DIR/gitleaks.txt" 2>"$OUT_DIR/gitleaks.err"
        rc=$?
        head -n 30 "$OUT_DIR/gitleaks.txt" || true
        emit_status "gitleaks" "$(map_rc "$rc")" "$rc" "artifact=$OUT_DIR/gitleaks.txt"
    else
        emit_status "gitleaks" "skipped" 127 "reason=not_installed"
    fi
    emit_status "js_mining" "ok" 0 "bundles=$idx fetch_failures=$fetch_fail"
else
    echo "No external JS bundles discovered."
    emit_status "js_mining" "ok" 0 "bundles=0"
fi

echo "=== [5/6] Tech Micro-Fuzz ($DETECTED_TECH) & Web Probes ==="
if command -v tech-fuzz >/dev/null 2>&1; then
    timeout 25 tech-fuzz --url "$TARGET" --tech "$DETECTED_TECH" "${SCRIPT_TLS_FLAGS[@]}" >"$OUT_DIR/tech_fuzz.txt" 2>"$OUT_DIR/tech_fuzz.err"
    rc=$?
    cat "$OUT_DIR/tech_fuzz.txt"
    emit_status "tech_fuzz" "$(map_rc "$rc")" "$rc" "artifact=$OUT_DIR/tech_fuzz.txt"
else
    emit_status "tech_fuzz" "skipped" 127 "reason=not_installed"
fi

if command -v web-probes >/dev/null 2>&1; then
    timeout 25 web-probes --url "$TARGET" --mode all "${SCRIPT_TLS_FLAGS[@]}" >"$OUT_DIR/web_probes.txt" 2>"$OUT_DIR/web_probes.err"
    rc=$?
    cat "$OUT_DIR/web_probes.txt"
    emit_status "web_probes" "$(map_rc "$rc")" "$rc" "artifact=$OUT_DIR/web_probes.txt"
else
    emit_status "web_probes" "skipped" 127 "reason=not_installed"
fi

echo "=== [6/6] Template Vulnerability Scan (nuclei) ==="
if command -v nuclei >/dev/null 2>&1; then
    timeout "$STAGE_TIMEOUT" nuclei -l "$OUT_DIR/urls.txt" -silent -severity low,medium,high,critical -timeout 6 -retries 1 -c 15 -bulk-size 15 -mhe 10 -rate-limit 40 >"$OUT_DIR/nuclei.txt" 2>"$OUT_DIR/nuclei.err"
    rc=$?
    cat "$OUT_DIR/nuclei.txt"
    emit_status "nuclei" "$(map_rc "$rc")" "$rc" "artifact=$OUT_DIR/nuclei.txt"
else
    echo "nuclei not installed"
    emit_status "nuclei" "skipped" 127 "reason=not_installed"
fi

echo "=== Web Recon Complete (artifacts preserved in $OUT_DIR) ==="
