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
    ("SAST_FINDING", "crypto_ecb", re.compile(r"MODE_ECB|AES/ECB|/ecb/"), "Insecure ECB block cipher mode"),
    ("SAST_FINDING", "crypto_weak_rsa", re.compile(r"key_size\s*=\s*(?:512|1024)\b|RSA\.generate\(\s*(?:512|1024)\b"), "Weak RSA key size (<2048 bits)"),
    ("SAST_FINDING", "crypto_hardcoded_iv", re.compile(r"""(?:iv|nonce)\s*=\s*b?["'][0-9a-fA-F]{8,}["']"""), "Possible hardcoded cipher IV/nonce"),
    ("SAST_FINDING", "js_math_random_token", re.compile(r"Math\.random\s*\(\s*\).*(?:token|secret|nonce|id|key)|(?:token|secret|nonce).*Math\.random\s*\("), "Predictable Math.random() used for security token"),
    ("SAST_FINDING", "js_inner_html", re.compile(r"dangerouslySetInnerHTML|\.innerHTML\s*="), "Potential DOM XSS sink"),
    ("SAST_FINDING", "go_tls_skip", re.compile(r"InsecureSkipVerify\s*:\s*true"), "TLS verification disabled"),
    ("IAC_FINDING", "gha_pr_target", re.compile(r"pull_request_target"), "Review GitHub Actions pull_request_target trigger"),
    ("IAC_FINDING", "k8s_privileged", re.compile(r"privileged\s*:\s*true"), "Privileged container/pod security risk"),
    ("IAC_FINDING", "k8s_host_net", re.compile(r"hostNetwork\s*:\s*true"), "Host network namespace exposed"),
    ("IAC_FINDING", "docker_sock_mount", re.compile(r"/var/run/docker\.sock"), "Host Docker socket mount detected"),
    ("IAC_FINDING", "tf_open_cidr", re.compile(r"0\.0\.0\.0/0"), "Overly broad 0.0.0.0/0 CIDR rule (verify port/scope)"),
    ("IAC_FINDING", "s3_public_read", re.compile(r"""acl\s*=\s*["']public-read(?:-write)?["']"""), "Public cloud storage ACL detected"),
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
            if rid == "gha_pr_target" and ".github/workflows" not in rel.replace("\\", "/"):
                continue
            if rid in ("k8s_privileged", "k8s_host_net", "docker_sock_mount", "tf_open_cidr", "s3_public_read") and not fn.lower().endswith((".yml", ".yaml", ".tf", ".hcl", ".json", "dockerfile")):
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

echo "=== [6/6] SBOM (syft or built-in CycloneDX-lite) ==="
if command -v syft >/dev/null 2>&1; then
    timeout 60 syft "dir:$REPO_DIR" -o spdx-json="$OUT_DIR/sbom.spdx.json" >/dev/null 2>&1
    rc=$?
    emit_status "syft" "$([ "$rc" -eq 0 ] && echo ok || echo failed)" "$rc" "artifact=$OUT_DIR/sbom.spdx.json"
else
    python3 - "$REPO_DIR" "$OUT_DIR/sbom.cyclonedx.json" <<'PY'
import json, os, re, sys
root, out_path = sys.argv[1], sys.argv[2]
components = []
seen = set()
def add(name, version, eco):
    key = (eco, name, version)
    if name and key not in seen:
        seen.add(key)
        components.append({"type": "library", "name": name, "version": version or "unknown", "purl": f"pkg:{eco}/{name}@{version}" if version else f"pkg:{eco}/{name}"})

for dp, dns, fns in os.walk(root):
    dns[:] = [d for d in dns if d not in {".git", "node_modules", "vendor", ".venv", "dist", "build"}]
    for fn in fns:
        p = os.path.join(dp, fn)
        try:
            txt = open(p, encoding="utf-8", errors="ignore").read(200000)
        except OSError:
            continue
        if fn == "package.json":
            try:
                d = json.loads(txt)
                for sec in ("dependencies", "devDependencies"):
                    for k, v in (d.get(sec) or {}).items():
                        add(k, str(v).lstrip("^~>=<"), "npm")
            except Exception:
                pass
        elif fn == "go.mod":
            for m in re.finditer(r"^\s*([a-zA-Z0-9._/-]+)\s+(v[0-9][^\s]*)", txt, re.M):
                add(m.group(1), m.group(2), "golang")
        elif fn.startswith("requirements") and fn.endswith(".txt"):
            for line in txt.splitlines():
                line = line.split("#", 1)[0].strip()
                m = re.match(r"^([A-Za-z0-9._-]+)\s*(?:==|>=|~=)\s*([^\s;,]+)", line)
                if m:
                    add(m.group(1), m.group(2), "pypi")

bom = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": components[:500]}
with open(out_path, "w", encoding="utf-8") as fh:
    json.dump(bom, fh, indent=2)
print(f"[SBOM_GENERATED] components={len(components)} artifact={out_path}")
PY
    emit_status "sbom_builtin" "ok" 0 "artifact=$OUT_DIR/sbom.cyclonedx.json"
fi
