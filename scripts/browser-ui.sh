#!/usr/bin/env bash
# On-demand, low-RAM Live Browser supervisor for Vulnix worker containers.
# Zero idle CPU/RAM: only runs when started from the UI Browser tab or agent.
# Security (R10, #134): enforces VNC password auth via x11vnc -passwdfile (auto-generated
# per session if NOVNC_PASSWORD is unset; never uses -nopw unless NOVNC_ALLOW_NOPW=1),
# keeps TLS verification ON unless EXTERNAL_SSL_INSECURE=true, and supports `purge`.
# Usage:
#   browser-ui start [url]
#   browser-ui open <url>
#   browser-ui stop
#   browser-ui purge
#   browser-ui status
set -uo pipefail

DISPLAY_NUM=":99"
VNC_PORT="5900"
NOVNC_PORT="6080"
CDP_PORT="9222"
STATE_DIR="/tmp/browser-ui"
PROFILE_DIR="/tmp/browser-ui/chrome-profile"
PASSWD_FILE="$STATE_DIR/vnc.passwd"
NOVNC_WEB="/usr/share/novnc"
mkdir -p "$STATE_DIR" "$PROFILE_DIR"
chmod 700 "$STATE_DIR" "$PROFILE_DIR"

CHROME_BIN=""
find_chrome() {
    if [ -x "${PLAYWRIGHT_BROWSERS_PATH:-/opt/ms-playwright}" ] || [ -d "${PLAYWRIGHT_BROWSERS_PATH:-/opt/ms-playwright}" ]; then
        CHROME_BIN="$(find "${PLAYWRIGHT_BROWSERS_PATH:-/opt/ms-playwright}" -type f \( -name chrome -o -name headless_shell \) 2>/dev/null | grep -E '/chrome$' | head -n 1 || true)"
    fi
    if [ -z "$CHROME_BIN" ]; then
        for cand in chromium chromium-browser google-chrome; do
            if command -v "$cand" >/dev/null 2>&1; then
                CHROME_BIN="$(command -v "$cand")"
                break
            fi
        done
    fi
}

is_running() {
    local pidfile="$STATE_DIR/$1.pid"
    if [ -f "$pidfile" ]; then
        local pid
        pid="$(cat "$pidfile" 2>/dev/null || true)"
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            return 0
        fi
    fi
    return 1
}

stop_proc() {
    local name="$1"
    local pidfile="$STATE_DIR/$name.pid"
    if [ -f "$pidfile" ]; then
        local pid
        pid="$(cat "$pidfile" 2>/dev/null || true)"
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            kill "$pid" 2>/dev/null || true
            sleep 0.3
            kill -9 "$pid" 2>/dev/null || true
        fi
        rm -f "$pidfile"
    fi
}

spawn_detached() {
    local name="$1"
    local logfile="$2"
    shift 2
    python3 - "$logfile" "$@" <<'PY' >"$STATE_DIR/$name.pid"
import subprocess, sys
logfile, cmd = sys.argv[1], sys.argv[2:]
with open(logfile, "ab", buffering=0) as logf:
    p = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=logf,
        stderr=subprocess.STDOUT,
        start_new_session=True,
        close_fds=True,
    )
print(p.pid)
PY
}

prepare_vnc_auth() {
    if [ "${NOVNC_ALLOW_NOPW:-0}" = "1" ]; then
        echo "[WARN] NOVNC_ALLOW_NOPW=1 set; starting x11vnc without password" >&2
        echo "-nopw"
        return 0
    fi
    local pw="${NOVNC_PASSWORD:-}"
    if [ -z "$pw" ]; then
        pw="$(python3 -c 'import secrets; print(secrets.token_urlsafe(12)[:16])')"
        echo "[AUTH] Generated ephemeral per-session VNC password file at $PASSWD_FILE" >&2
    fi
    if command -v x11vnc >/dev/null 2>&1; then
        umask 077
        x11vnc -storepasswd "$pw" "$PASSWD_FILE" >/dev/null 2>&1 || printf '%s\n' "$pw" >"$PASSWD_FILE"
        chmod 600 "$PASSWD_FILE"
    else
        umask 077
        printf '%s\n' "$pw" >"$PASSWD_FILE"
        chmod 600 "$PASSWD_FILE"
    fi
    echo "-rfbauth"
}

start_all() {
    local url="${1:-about:blank}"
    export DISPLAY="$DISPLAY_NUM"

    if ! is_running xvfb; then
        rm -f "/tmp/.X99-lock" "/tmp/.X11-unix/X99" 2>/dev/null || true
        spawn_detached xvfb "$STATE_DIR/xvfb.log" \
            Xvfb "$DISPLAY_NUM" -screen 0 1280x720x16 -nolisten tcp -ac
        sleep 0.8
    fi

    if ! is_running fluxbox && command -v fluxbox >/dev/null 2>&1; then
        spawn_detached fluxbox "$STATE_DIR/fluxbox.log" fluxbox
        sleep 0.3
    fi

    if ! is_running x11vnc; then
        local auth_flag
        auth_flag="$(prepare_vnc_auth)"
        if [ "$auth_flag" = "-rfbauth" ]; then
            spawn_detached x11vnc "$STATE_DIR/x11vnc.log" \
                x11vnc -display "$DISPLAY_NUM" -forever -shared -rfbauth "$PASSWD_FILE" -localhost -rfbport "$VNC_PORT" -quiet -wait 30 -defer 30
        else
            spawn_detached x11vnc "$STATE_DIR/x11vnc.log" \
                x11vnc -display "$DISPLAY_NUM" -forever -shared -nopw -localhost -rfbport "$VNC_PORT" -quiet -wait 30 -defer 30
        fi
        sleep 0.5
    fi

    if ! is_running websockify; then
        spawn_detached websockify "$STATE_DIR/websockify.log" \
            websockify --web="$NOVNC_WEB" "0.0.0.0:$NOVNC_PORT" "127.0.0.1:$VNC_PORT"
        sleep 0.5
    fi

    find_chrome
    if ! is_running chrome && [ -n "$CHROME_BIN" ]; then
        local tls_flag=()
        if [ "${EXTERNAL_SSL_INSECURE:-false}" = "true" ]; then
            tls_flag=(--ignore-certificate-errors)
        fi
        spawn_detached chrome "$STATE_DIR/chrome.log" \
            "$CHROME_BIN" \
            --no-sandbox \
            --disable-setuid-sandbox \
            --disable-dev-shm-usage \
            --disable-gpu \
            --disable-extensions \
            --disable-background-networking \
            --disable-default-apps \
            --disable-sync \
            --disable-translate \
            --no-first-run \
            --mute-audio \
            "${tls_flag[@]}" \
            --renderer-process-limit=2 \
            --js-flags="--max-old-space-size=512" \
            --window-size=1280,720 \
            --window-position=0,0 \
            --user-data-dir="$PROFILE_DIR" \
            --remote-debugging-address=127.0.0.1 \
            --remote-debugging-port="$CDP_PORT" \
            "$url"
        sleep 1.2
    elif [ "$url" != "about:blank" ]; then
        open_url "$url"
    fi

    print_status
}

open_url() {
    local url="$1"
    if [ -z "$url" ]; then
        echo "URL required" >&2
        exit 2
    fi
    if ! is_running chrome || ! is_running x11vnc || ! is_running websockify; then
        start_all "$url"
        return
    fi
    python3 - "$url" "$CDP_PORT" <<'PY' >/dev/null 2>&1 || true
import json, os, sys, urllib.request, urllib.parse
url, port = sys.argv[1], sys.argv[2]
insecure = os.getenv("EXTERNAL_SSL_INSECURE", "false").lower() == "true"
req = urllib.request.Request(f"http://127.0.0.1:{port}/json/list")
tabs = json.loads(urllib.request.urlopen(req, timeout=3).read().decode())
if tabs and "id" in tabs[0]:
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        b = p.chromium.connect_over_cdp(f"http://127.0.0.1:{port}")
        ctx = b.contexts[0] if b.contexts else b.new_context(ignore_https_errors=insecure)
        page = ctx.pages[0] if ctx.pages else ctx.new_page()
        page.goto(url, wait_until="domcontentloaded", timeout=20000)
else:
    urllib.request.urlopen(f"http://127.0.0.1:{port}/json/new?{urllib.parse.quote(url, safe='')}", timeout=3)
PY
    print_status
}

stop_all() {
    stop_proc chrome
    stop_proc websockify
    stop_proc x11vnc
    stop_proc fluxbox
    stop_proc xvfb
    pkill -9 -f "chrome-profile" 2>/dev/null || true
    rm -f "/tmp/.X99-lock" "/tmp/.X11-unix/X99" 2>/dev/null || true
    print_status
}

purge_all() {
    stop_all >/dev/null
    rm -rf "$PROFILE_DIR" "$PASSWD_FILE" "$STATE_DIR"/*.log /tmp/web-browser-shot.png 2>/dev/null || true
    mkdir -p "$PROFILE_DIR"
    chmod 700 "$STATE_DIR" "$PROFILE_DIR"
    echo '{"purged":true}'
}

print_status() {
    local novnc=false vnc=false cdp=false chrome=false running=false auth=false
    is_running websockify && novnc=true
    is_running x11vnc && vnc=true
    is_running chrome && chrome=true
    [ -s "$PASSWD_FILE" ] && auth=true
    if curl -fsS --max-time 1 "http://127.0.0.1:$CDP_PORT/json/version" >/dev/null 2>&1; then
        cdp=true
    fi
    if [ "$novnc" = true ] && [ "$vnc" = true ] && [ "$chrome" = true ]; then
        running=true
    fi
    printf '{"running":%s,"vnc":%s,"vnc_auth":%s,"chrome":%s,"cdp_ready":%s,"novnc_port":%s,"cdp_port":%s}\n' \
        "$running" "$vnc" "$auth" "$chrome" "$cdp" "$NOVNC_PORT" "$CDP_PORT"
}

case "${1:-status}" in
    start)  start_all "${2:-about:blank}" ;;
    open)   open_url "${2:-}" ;;
    stop)   stop_all ;;
    purge)  purge_all ;;
    status) print_status ;;
    *)      echo "Usage: browser-ui {start [url]|open <url>|stop|purge|status}" >&2; exit 2 ;;
esac
