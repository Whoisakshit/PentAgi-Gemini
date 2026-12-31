#!/usr/bin/env bash
# Infrastructure, DNS, SSH, AD/SMB, Linux/Docker/K8s, and Cloud audit helper for Vulnix.
# Non-destructive discovery & posture checks emitting [SCAN_STATUS] per stage.
set -uo pipefail

if [ "$#" -lt 1 ]; then
    echo "Usage: infra-audit <host_or_domain|local> [--out-dir DIR] [--mode all|dns|ssh|smb|local]" >&2
    exit 2
fi

TARGET="$1"
shift
MODE="all"
OUT_DIR="${OUT_DIR:-}"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --mode) MODE="${2:-all}"; shift 2 ;;
        --out-dir) OUT_DIR="${2:-}"; shift 2 ;;
        *) echo "Unknown arg: $1" >&2; exit 2 ;;
    esac
done

TS="$(date -u +%Y%m%dT%H%M%SZ)"
if [ -z "$OUT_DIR" ]; then
    if [ -d /work ] && [ -w /work ]; then OUT_DIR="/work/infra/$TS"
    else OUT_DIR="/tmp/vulnix-infra/$TS"
    fi
fi
mkdir -p "$OUT_DIR"

emit_status() {
    printf '[SCAN_STATUS] stage=%s status=%s exit=%s %s\n' "$1" "$2" "$3" "${4:-}"
}

if [ "$MODE" = "all" ] || [ "$MODE" = "dns" ]; then
    echo "=== [1/4] DNS / SPF / DMARC / Zone Transfer Check ==="
    if [ "$TARGET" != "local" ] && command -v dig >/dev/null 2>&1; then
        {
            echo "-- NS --"; timeout 10 dig +short NS "$TARGET"
            echo "-- TXT (SPF) --"; timeout 10 dig +short TXT "$TARGET" | grep -i "spf" || echo "(no SPF)"
            echo "-- DMARC --"; timeout 10 dig +short TXT "_dmarc.$TARGET" || echo "(no DMARC)"
            echo "-- DNSSEC (DNSKEY) --"; timeout 10 dig +short DNSKEY "$TARGET" | head -n 3 || echo "(no DNSKEY)"
            for ns in $(timeout 10 dig +short NS "$TARGET" | head -n 3); do
                echo "-- AXFR @$ns --"
                timeout 8 dig AXFR "$TARGET" "@${ns%.}" | head -n 10 || true
            done
        } >"$OUT_DIR/dns.txt" 2>"$OUT_DIR/dns.err"
        cat "$OUT_DIR/dns.txt"
        emit_status "dns" "ok" 0 "artifact=$OUT_DIR/dns.txt"
    else
        emit_status "dns" "skipped" 0 "reason=local_or_no_dig"
    fi
fi

if [ "$MODE" = "all" ] || [ "$MODE" = "ssh" ]; then
    echo "=== [2/4] SSH Banner & Policy ==="
    if [ "$TARGET" != "local" ] && command -v python3 >/dev/null 2>&1; then
        python3 - "$TARGET" <<'PY'
import re, socket, sys
host = sys.argv[1].split(":")[0]
try:
    s = socket.create_connection((host, 22), timeout=4)
    banner = s.recv(256).decode("utf-8", errors="replace").strip()
    s.close()
    print(f"[SSH_BANNER] {host}:22 | {banner}")
    if banner.startswith("SSH-1.") or re.search(r"OpenSSH_[1-6]\.", banner):
        print(f"[SSH_WEAK] {host}:22 | legacy SSH protocol/version detected: {banner}")
except Exception as exc:
    print(f"[SSH_CHECK] {host}:22 unreachable ({exc})")
PY
        emit_status "ssh" "ok" 0 ""
    else
        emit_status "ssh" "skipped" 0 "reason=local_mode"
    fi
fi

if [ "$MODE" = "all" ] || [ "$MODE" = "smb" ]; then
    echo "=== [3/4] SMB / AD Checklist Hook ==="
    if [ "$TARGET" != "local" ] && command -v smbclient >/dev/null 2>&1; then
        timeout 15 smbclient -N -L "//$TARGET" >"$OUT_DIR/smb.txt" 2>"$OUT_DIR/smb.err"
        rc=$?
        head -n 25 "$OUT_DIR/smb.txt" || true
        emit_status "smb" "$([ "$rc" -eq 0 ] && echo ok || echo failed)" "$rc" "artifact=$OUT_DIR/smb.txt"
    else
        echo "Skipped (smbclient not installed or local mode; check impacket for authorized AD testing)"
        emit_status "smb" "skipped" 127 "reason=not_installed_or_local"
    fi
fi

if [ "$MODE" = "all" ] || [ "$MODE" = "local" ]; then
    echo "=== [4/4] Local / Container / K8s Posture ==="
    {
        echo "-- UID / Caps --"
        id
        grep -E 'CapEff|NoNewPrivs|Seccomp' /proc/self/status 2>/dev/null || true
        echo "-- Docker Socket Exposure --"
        [ -S /var/run/docker.sock ] && echo "[WARN] /var/run/docker.sock is mounted!" || echo "OK: no docker.sock"
        echo "-- Privileged / Host Mounts --"
        grep -qE '/dev/(sda|nvme|xvda)' /proc/mounts 2>/dev/null && echo "[WARN] host block device mounted" || echo "OK: no host block device"
        echo "-- K8s ServiceAccount Token --"
        [ -f /var/run/secrets/kubernetes.io/serviceaccount/token ] && echo "[INFO] K8s SA token mounted (check RBAC)" || echo "OK: no K8s SA token"
        echo "-- Writable SUID/Cloud Hints --"
        env | grep -iE '^(AWS_|GOOGLE_|AZURE_|KUBE)' | cut -d= -f1 || true
    } >"$OUT_DIR/local_posture.txt" 2>&1
    cat "$OUT_DIR/local_posture.txt"
    emit_status "local_posture" "ok" 0 "artifact=$OUT_DIR/local_posture.txt"
fi
