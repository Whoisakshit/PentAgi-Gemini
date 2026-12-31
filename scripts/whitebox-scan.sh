#!/usr/bin/env bash
# White-box source code, secrets, SCA, IaC, and GitHub Actions security scanner.
# Runs installed scanners (semgrep, osv-scanner, trivy, checkov, gitleaks, trufflehog, syft)
# plus a built-in Python static checker so it works even offline or without extra binaries.
# Emits [SAST_FINDING], [SCA_FINDING], [IAC_FINDING], [SECRET_FINDING], and [SCAN_STATUS].
set -uo pipefail

if [ "$#" -lt 1 ]; then
    echo "Usage: whitebox-scan <repo_dir> [--out-dir DIR]" >&2
    exit 2
fi

REPO_DIR="$1"
shift
OUT_DIR="${OUT_DIR:-}"
while [ "$#" -gt 0 ]; do
    case "$1" in
        --out-dir) OUT_DIR="${2:-}"; shift 2 ;;
        *) echo "Unknown arg: $1" >&2; exit 2 ;;
    esac
done

if [ ! -d "$REPO_DIR" ]; then
    echo "Directory not found: $REPO_DIR" >&2
    exit 2
fi

TS="$(date -u +%Y%m%dT%H%M%SZ)"
if [ -z "$OUT_DIR" ]; then
    if [ -d /work ] && [ -w /work ]; then OUT_DIR="/work/whitebox/$TS"
    else OUT_DIR="/tmp/vulnix-whitebox/$TS"
    fi
fi
mkdir -p "$OUT_DIR"

emit_status() {
    printf '[SCAN_STATUS] stage=%s status=%s exit=%s %s\n' "$1" "$2" "$3" "${4:-}"
}

echo "=== [1/6] Built-in SAST / CI / Secret Heuristics ==="
python3 - "$REPO_DIR" <<'PY'
import os, re, sys

root = sys.argv[1]
skip_dirs = {".git", "node_modules", "vendor", "__pycache__", ".venv", "dist", "build"}
rules = [
    ("SAST_FINDING", "python_yaml_load", re.compile(r"\byaml\.load\s*\([^)]*\)"), "Insecure yaml.load (use safe_load)"),
    ("SAST_FINDING", "python_pickle", re.compile(r"\bpickle\.loads?\s*\("), "Insecure pickle deserialization"),
    ("SAST_FINDING", "subprocess_shell", re.compile(r"shell\s*=\s*True"), "Command injection risk via shell=True"),
    ("SAST_FINDING", "weak_hash", re.compile(r"hashlib\.(md5|sha1)\s*\("), "Weak cryptographic hash usage"),
    ("SAST_FINDING", "js_inner_html", re.compile(r"dangerouslySetInnerHTML|\.innerHTML\s*="), "Potential DOM XSS sink"),
    ("SAST_FINDING", "go_tls_skip", re.compile(r"InsecureSkipVerify\s*:\s*true"), "TLS verification disabled"),
    ("IAC_FINDING", "gha_pr_target", re.compile(r"pull_request_target"), "Review GitHub Actions pull_request_target trigger"),
    ("SECRET_FINDING", "aws_key_pattern", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "Hardcoded AWS access key pattern (value redacted)"),
    ("SECRET_FINDING", "private_key", re.compile(r"BEGIN [A-Z ]*PRIVATE KEY"), "Private key material detected"),
]

hits = 0
for dirpath, dirnames, filenames in os.walk(root):
    dirnames[:] = [d for d in dirnames if d not in skip_dirs]
    for fn in filenames:
        if fn.endswith((".png", ".jpg", ".gif", ".zip", ".pdf", ".woff", ".woff2", ".bin", ".exe")):
            continue
        path = os.path.join(dirpath, fn)
        rel = os.path.relpath(path, root)
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                content = fh.read(200000)
        except OSError:
            continue
        if ".github/workflows" in rel.replace("\\", "/") and fn.endswith((".yml", ".yaml")):
            for line_no, line in enumerate(content.splitlines(), 1):
                if re.search(r"^\s*-?\s*uses:\s*[^@\s]+@(main|master|v\d+)\s*$", line):
                    hits += 1
                    print(f"[IAC_FINDING] {rel}:{line_no} | unpinned GitHub Action ref")
        for tag, rid, pat, desc in rules:
            if tag == "IAC_FINDING" and ".github/workflows" not in rel.replace("\\", "/"):
                continue
            if pat.search(content):
                hits += 1
                print(f"[{tag}] {rel} | rule={rid} {desc}")
                if hits >= 80:
                    break
    if hits >= 80:
        break
print(f"[SCAN_STATUS] stage=whitebox-builtin status=ok exit=0 findings={hits}")
PY

echo "=== [2/6] SAST (semgrep) ==="
if command -v semgrep >/dev/null 2>&1; then
    timeout 120 semgrep scan --config auto --quiet --json "$REPO_DIR" >"$OUT_DIR/semgrep.json" 2>"$OUT_DIR/semgrep.err"
    rc=$?
    python3 - "$OUT_DIR/semgrep.json" <<'PY' || true
import json, sys
try:
    data = json.load(open(sys.argv[1], encoding="utf-8"))
    for r in (data.get("results") or [])[:40]:
        print(f"[SAST_FINDING] {r.get('path')}:{r.get('start', {}).get('line', 0)} | {r.get('check_id')} {r.get('extra', {}).get('severity', '')}")
except Exception:
    pass
PY
    emit_status "semgrep" "$([ "$rc" -eq 0 ] && echo ok || echo failed)" "$rc" "artifact=$OUT_DIR/semgrep.json"
else
    emit_status "semgrep" "skipped" 127 "reason=not_installed"
fi

echo "=== [3/6] Secrets (gitleaks / trufflehog) ==="
if command -v gitleaks >/dev/null 2>&1; then
    timeout 60 gitleaks detect --no-git --redact --source "$REPO_DIR" --no-banner --exit-code 0 >"$OUT_DIR/gitleaks.txt" 2>&1
    rc=$?
    head -n 30 "$OUT_DIR/gitleaks.txt" || true
    emit_status "gitleaks" "$([ "$rc" -eq 0 ] && echo ok || echo failed)" "$rc" "artifact=$OUT_DIR/gitleaks.txt"
else
    emit_status "gitleaks" "skipped" 127 "reason=not_installed"
fi

echo "=== [4/6] SCA / Dependencies (osv-scanner / trivy) ==="
if command -v osv-scanner >/dev/null 2>&1; then
    timeout 90 osv-scanner scan -r "$REPO_DIR" >"$OUT_DIR/osv.txt" 2>&1
    rc=$?
    head -n 30 "$OUT_DIR/osv.txt" || true
    emit_status "osv-scanner" "$([ "$rc" -eq 0 ] && echo ok || echo failed)" "$rc" "artifact=$OUT_DIR/osv.txt"
elif command -v trivy >/dev/null 2>&1; then
    timeout 90 trivy fs --quiet "$REPO_DIR" >"$OUT_DIR/trivy.txt" 2>&1
    rc=$?
    head -n 30 "$OUT_DIR/trivy.txt" || true
    emit_status "trivy" "$([ "$rc" -eq 0 ] && echo ok || echo failed)" "$rc" "artifact=$OUT_DIR/trivy.txt"
else
    emit_status "sca" "skipped" 127 "reason=not_installed"
fi

echo "=== [5/6] IaC (checkov) ==="
if command -v checkov >/dev/null 2>&1; then
    timeout 90 checkov -d "$REPO_DIR" --quiet >"$OUT_DIR/checkov.txt" 2>&1
    rc=$?
    head -n 30 "$OUT_DIR/checkov.txt" || true
    emit_status "checkov" "$([ "$rc" -eq 0 ] && echo ok || echo failed)" "$rc" "artifact=$OUT_DIR/checkov.txt"
else
    emit_status "checkov" "skipped" 127 "reason=not_installed"
fi

echo "=== [6/6] SBOM (syft) ==="
if command -v syft >/dev/null 2>&1; then
    timeout 60 syft "dir:$REPO_DIR" -o spdx-json="$OUT_DIR/sbom.spdx.json" >/dev/null 2>&1
    rc=$?
    emit_status "syft" "$([ "$rc" -eq 0 ] && echo ok || echo failed)" "$rc" "artifact=$OUT_DIR/sbom.spdx.json"
else
    emit_status "syft" "skipped" 127 "reason=not_installed"
fi
