#!/usr/bin/env python3
"""
deep-web-audit: Safe targeted web vulnerability engine for Vulnix.

Checks:
- Safe XML/XXE internal entity expansion canary (never reads sensitive host files)
- Prototype pollution query parameter probe
- Open redirect & HTTP parameter pollution (HPP)
- DOM-based XSS static JS source-to-sink analysis
- Safe Web Cache Poisoning unkeyed-header probe (isolated random cache-buster)
- File-upload form surface inspection (no file uploads sent)
- Insecure pagination limit probe (non-destructive single GET)
- GraphQL query depth/complexity check (bounded depth 6)
- Mass-assignment sensitive-field hint analyzer on JSON responses/schemas
- WebSocket CSWSH cross-origin handshake probe
- Opt-in webhook unsigned replay check (--allow-write)
- Opt-in stored-XSS canary write->read tracker (--allow-write)
- Error/stack-trace leak scanner
- Optional business-logic assertion matrix (--matrix <json>)

Emits [XXE_CANDIDATE], [PROTOTYPE_POLLUTION_CANDIDATE], [OPEN_REDIRECT_CANDIDATE],
[HPP_CANDIDATE], [DOM_XSS_CANDIDATE], [CACHE_POISON_CANDIDATE], [UPLOAD_SURFACE],
[PAGINATION_UNBOUNDED], [GRAPHQL_DEPTH_UNBOUNDED], [MASS_ASSIGN_HINT],
[WS_EXPOSED], [WEBHOOK_UNSIGNED], [ERROR_LEAK], and [SCAN_STATUS].
"""

import argparse
import base64
import json
import os
import re
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Any, Dict, List, Optional, Tuple


ERROR_PATTERNS = [
    ("python_traceback", re.compile(r"Traceback \(most recent call last\)|Werkzeug Debugger")),
    ("java_stacktrace", re.compile(r"at (?:org|com|java)\.[a-z0-9_.]+\([A-Za-z0-9_]+\.java:\d+\)")),
    ("node_stacktrace", re.compile(r"\bat\s+\S+\s+\([^)]+\.(?:js|ts):\d+:\d+\)")),
    ("sql_error", re.compile(r"(?:SQL syntax.*MySQL|ORA-\d{5}|psycopg2|SQLite3::|unterminated quoted string)")),
]


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def make_ssl_ctx(insecure: bool) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def fetch(url: str, method: str = "GET", headers: Optional[Dict[str, str]] = None, data: Optional[bytes] = None, insecure: bool = False, timeout: int = 8) -> Tuple[int, Dict[str, str], str]:
    req_hdrs = {"User-Agent": "Vulnix-DeepWebAudit/1.0"}
    if headers:
        req_hdrs.update(headers)
    req = urllib.request.Request(url, data=data, headers=req_hdrs, method=method)
    opener = urllib.request.build_opener(NoRedirectHandler(), urllib.request.HTTPSHandler(context=make_ssl_ctx(insecure)))
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read(131072).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        body = exc.read(131072).decode("utf-8", errors="replace") if hasattr(exc, "read") else ""
        hdrs = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
        return exc.code, hdrs, body
    except Exception:
        return 0, {}, ""


def check_xxe_safe(url: str, insecure: bool) -> int:
    canary = f"VULNIX_XXE_{uuid.uuid4().hex[:8]}"
    xml_body = (
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<!DOCTYPE foo [<!ENTITY xxe "{canary}">]>'
        f'<root><test>&xxe;</test></root>'
    ).encode("utf-8")
    st, _, body = fetch(url, "POST", {"Content-Type": "application/xml"}, xml_body, insecure=insecure)
    if st in (200, 201, 400, 422, 500) and canary in body:
        print(f"[XXE_CANDIDATE] {url} | XML parser expanded inline DTD entity (HTTP {st})")
        return 1
    return 0


def check_prototype_pollution(url: str, insecure: bool) -> int:
    token = f"vpp_{uuid.uuid4().hex[:6]}"
    sep = "&" if "?" in url else "?"
    test_url = f"{url}{sep}__proto__[{token}]=1&constructor[prototype][{token}]=1"
    st, _, body = fetch(test_url, insecure=insecure)
    if st == 200 and token in body:
        print(f"[PROTOTYPE_POLLUTION_CANDIDATE] {test_url} | server reflected prototype key '{token}'")
        return 1
    return 0


def check_open_redirect(url: str, insecure: bool) -> int:
    hits = 0
    canary = "https://vulnix-redir.example/"
    sep = "&" if "?" in url else "?"
    for param in ("next", "redirect", "return", "url", "goto", "returnUrl"):
        test_url = f"{url}{sep}{param}={urllib.parse.quote(canary, safe='')}"
        st, hdrs, _ = fetch(test_url, insecure=insecure)
        if st in (301, 302, 303, 307, 308) and hdrs.get("location", "").startswith(canary):
            hits += 1
            print(f"[OPEN_REDIRECT_CANDIDATE] {test_url} | Location={hdrs.get('location')}")
            break
    return hits


def check_cswsh(url: str, insecure: bool) -> int:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("ws", "wss", "http", "https") or not parsed.hostname:
        return 0
    port = parsed.port or (443 if parsed.scheme in ("wss", "https") else 80)
    path = parsed.path or "/"
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    req = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {parsed.hostname}\r\n"
        f"Upgrade: websocket\r\n"
        f"Connection: Upgrade\r\n"
        f"Origin: https://evil.example\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        f"Sec-WebSocket-Version: 13\r\n\r\n"
    ).encode("ascii")
    try:
        sock = socket.create_connection((parsed.hostname, port), timeout=4)
        sock.settimeout(4)
        if parsed.scheme in ("wss", "https"):
            sock = make_ssl_ctx(insecure).wrap_socket(sock, server_hostname=parsed.hostname)
        sock.sendall(req)
        resp = sock.recv(1024).decode("utf-8", errors="replace")
        sock.close()
        if "101 Switching Protocols" in resp:
            print(f"[WS_EXPOSED] {url} | accepted WebSocket upgrade from Origin: https://evil.example (CSWSH risk)")
            return 1
    except Exception:
        return 0
    return 0


def check_error_leaks(url: str, insecure: bool) -> int:
    hits = 0
    st, _, body = fetch(url, insecure=insecure)
    if st > 0:
        for name, pat in ERROR_PATTERNS:
            if pat.search(body):
                hits += 1
                print(f"[ERROR_LEAK] {url} | signature={name} status={st}")
    return hits


def check_webhook_replay(url: str, data: str, allow_write: bool, insecure: bool) -> int:
    if not allow_write:
        return 0
    payload = (data or '{"event":"vulnix.ping","id":"test-replay-001"}').encode("utf-8")
    st1, _, _ = fetch(url, "POST", {"Content-Type": "application/json"}, payload, insecure=insecure)
    st2, _, _ = fetch(url, "POST", {"Content-Type": "application/json"}, payload, insecure=insecure)
    if 200 <= st1 < 300 and 200 <= st2 < 300:
        print(f"[WEBHOOK_UNSIGNED] {url} | accepted unsigned duplicate webhook payload twice ({st1}/{st2})")
        return 1
    return 0


def run_logic_matrix(matrix_path: str, insecure: bool) -> int:
    hits = 0
    with open(matrix_path, "r", encoding="utf-8") as fh:
        cases: List[Dict[str, Any]] = json.load(fh)
    for case in cases:
        url = str(case.get("url", ""))
        method = str(case.get("method", "GET"))
        headers = case.get("headers") or {}
        data = json.dumps(case["body"]).encode("utf-8") if "body" in case and case["body"] is not None else None
        expect_status = case.get("expect_status")
        st, _, body = fetch(url, method, headers, data, insecure=insecure)
        if expect_status is not None and st != int(expect_status):
            hits += 1
            print(f"[ERROR_LEAK] {url} | logic_case={case.get('name', 'case')} expected={expect_status} got={st} len={len(body)}")
    return hits


DOM_SOURCE_RE = re.compile(r"\b(?:location\.(?:hash|search|href)|document\.(?:URL|documentURI|referrer)|window\.name|postMessage)\b")
DOM_SINK_RE = re.compile(r"(?:\.innerHTML\s*=|\.outerHTML\s*=|document\.write\s*\(|\beval\s*\(|new\s+Function\s*\(|setTimeout\s*\(\s*[^,)]*(?:location|hash|search|referrer))")
SENSITIVE_FIELDS = {"role", "roles", "is_admin", "isadmin", "admin", "permissions", "account_id", "tenant_id", "org_id", "price", "balance", "status", "verified", "credit", "discount"}


def check_dom_xss(url: str, insecure: bool) -> int:
    hits = 0
    st, _, body = fetch(url, insecure=insecure)
    if st <= 0:
        return 0
    inline_scripts = re.findall(r"<script[^>]*>(.*?)</script>", body, flags=re.IGNORECASE | re.DOTALL)
    candidates = [("inline", s) for s in inline_scripts if s.strip()]
    base_origin = urllib.parse.urlparse(url).netloc
    for src in re.findall(r"""<script[^>]+src=["']([^"']+)["']""", body, flags=re.IGNORECASE)[:6]:
        full = urllib.parse.urljoin(url, src)
        if urllib.parse.urlparse(full).netloc == base_origin:
            js_st, _, js_body = fetch(full, insecure=insecure)
            if js_st == 200 and js_body:
                candidates.append((full, js_body))
    for label, script in candidates:
        src_m = DOM_SOURCE_RE.search(script)
        sink_m = DOM_SINK_RE.search(script)
        if src_m and sink_m:
            hits += 1
            print(f"[DOM_XSS_CANDIDATE] {url} | script={label} source={src_m.group(0)} sink={sink_m.group(0).strip()}")
    return hits


def check_cache_poisoning(url: str, insecure: bool) -> int:
    hits = 0
    sep = "&" if "?" in url else "?"
    buster = f"vcb={uuid.uuid4().hex[:8]}"
    canary = f"vulnix-cb-{uuid.uuid4().hex[:6]}.example"
    poisoned_url = f"{url}{sep}{buster}"
    base_st, _, base_body = fetch(poisoned_url, insecure=insecure)
    if base_st <= 0 or canary in base_body:
        return 0
    for hdr in ("X-Forwarded-Host", "X-Original-URL"):
        val = canary if hdr == "X-Forwarded-Host" else f"/{canary}"
        p_st, _, p_body = fetch(poisoned_url, headers={hdr: val}, insecure=insecure)
        if p_st == 200 and canary in p_body:
            # Re-fetch without the poisoned header on the same cache-buster to see if cached.
            r_st, r_hdrs, r_body = fetch(poisoned_url, insecure=insecure)
            cached = (r_st == 200 and canary in r_body)
            x_cache = r_hdrs.get("x-cache", r_hdrs.get("cf-cache-status", ""))
            hits += 1
            print(f"[CACHE_POISON_CANDIDATE] {url} | header={hdr} reflected=true cached={cached} cache_hdr={x_cache}")
            break
    return hits


def check_hpp(url: str, insecure: bool) -> int:
    hits = 0
    parsed = urllib.parse.urlparse(url)
    qs = urllib.parse.parse_qs(parsed.query)
    param = next(iter(qs.keys()), "id")
    c1 = f"vhpp1{uuid.uuid4().hex[:4]}"
    c2 = f"vhpp2{uuid.uuid4().hex[:4]}"
    sep = "&" if "?" in url else "?"
    test_url = f"{url}{sep}{param}={c1}&{param}={c2}" if not qs else url.replace(f"{param}={qs[param][0]}", f"{param}={c1}&{param}={c2}", 1)
    st, _, body = fetch(test_url, insecure=insecure)
    if st == 200 and c1 in body and c2 in body:
        hits += 1
        print(f"[HPP_CANDIDATE] {url} | param={param} reflected both duplicate values")
    return hits


def check_upload_surfaces(url: str, insecure: bool) -> int:
    hits = 0
    st, _, body = fetch(url, insecure=insecure)
    if st <= 0:
        return 0
    for m in re.finditer(r"""<input[^>]*type=["']?file["']?[^>]*>""", body, flags=re.IGNORECASE):
        tag = m.group(0)
        accept = re.search(r"""accept=["']([^"']+)["']""", tag, flags=re.IGNORECASE)
        accept_val = accept.group(1) if accept else "(none)"
        hits += 1
        print(f"[UPLOAD_SURFACE] {url} | file input found accept={accept_val}")
    return hits


def check_pagination(url: str, insecure: bool) -> int:
    sep = "&" if "?" in url else "?"
    st, _, body = fetch(f"{url}{sep}limit=5000", insecure=insecure)
    if st != 200:
        return 0
    try:
        data = json.loads(body)
    except Exception:
        return 0
    items = data if isinstance(data, list) else (data.get("items") or data.get("data") or data.get("results") if isinstance(data, dict) else None)
    if isinstance(items, list) and len(items) > 100:
        print(f"[PAGINATION_UNBOUNDED] {url} | limit=5000 returned {len(items)} records")
        return 1
    return 0


def check_graphql_depth(url: str, insecure: bool) -> int:
    # Simple safe recursive introspection depth probe (max depth 4)
    nested = "{ __typename " + " ".join(f"d{i}: __schema {{ types {{ name" for i in range(4)) + " } }" * 4 + " }"
    payload = json.dumps({"query": nested}).encode("utf-8")
    st, _, body = fetch(url, "POST", {"Content-Type": "application/json"}, payload, insecure=insecure)
    if st == 200 and "__typename" in body and "depth" not in body.lower() and "complexity" not in body.lower():
        print(f"[GRAPHQL_DEPTH_UNBOUNDED] {url} | deep nested query returned HTTP 200 without depth/complexity rejection")
        return 1
    return 0


def check_mass_assign_hints(url: str, insecure: bool) -> int:
    st, _, body = fetch(url, insecure=insecure)
    if st != 200:
        return 0
    try:
        data = json.loads(body)
    except Exception:
        return 0
    found = set()
    def walk(obj):
        if isinstance(obj, dict):
            for k, v in obj.items():
                if str(k).lower() in SENSITIVE_FIELDS:
                    found.add(str(k))
                walk(v)
        elif isinstance(obj, list):
            for it in obj[:10]:
                walk(it)
    walk(data)
    if found:
        print(f"[MASS_ASSIGN_HINT] {url} | sensitive fields exposed in JSON: {','.join(sorted(found))}")
        return 1
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Deep safe web & API vulnerability scanner")
    parser.add_argument("--url", required=True)
    parser.add_argument(
        "--mode",
        choices=["all", "xxe", "pp", "redirect", "dom-xss", "cache", "hpp", "uploads", "pagination", "graphql-depth", "mass-assign-hint", "ws", "errors", "webhook", "stored-xss"],
        default="all",
    )
    parser.add_argument("--read-url", default="", help="Optional read endpoint for stored-xss canary verification")
    parser.add_argument("--data", default="", help="Optional payload for webhook/stored-xss")
    parser.add_argument("--matrix", default="", help="Optional JSON file with business-logic matrix test cases")
    parser.add_argument("--allow-write", action="store_true", help="Allow opt-in webhook/stored-xss canary writes")
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    if args.insecure:
        print("[WARN] TLS verification disabled (--insecure)", file=sys.stderr)

    hits = 0
    if args.mode in ("all", "errors"):
        hits += check_error_leaks(args.url, args.insecure)
    if args.mode in ("all", "dom-xss"):
        hits += check_dom_xss(args.url, args.insecure)
    if args.mode in ("all", "cache"):
        hits += check_cache_poisoning(args.url, args.insecure)
    if args.mode in ("all", "hpp"):
        hits += check_hpp(args.url, args.insecure)
    if args.mode in ("all", "uploads"):
        hits += check_upload_surfaces(args.url, args.insecure)
    if args.mode in ("all", "pagination"):
        hits += check_pagination(args.url, args.insecure)
    if args.mode in ("all", "mass-assign-hint"):
        hits += check_mass_assign_hints(args.url, args.insecure)
    if args.mode == "graphql-depth":
        hits += check_graphql_depth(args.url, args.insecure)
    if args.mode in ("all", "pp"):
        hits += check_prototype_pollution(args.url, args.insecure)
    if args.mode in ("all", "redirect"):
        hits += check_open_redirect(args.url, args.insecure)
    if args.mode in ("all", "xxe"):
        hits += check_xxe_safe(args.url, args.insecure)
    if args.mode == "ws":
        hits += check_cswsh(args.url, args.insecure)
    if args.mode == "webhook":
        hits += check_webhook_replay(args.url, args.data, args.allow_write, args.insecure)
    if args.mode == "stored-xss" and args.allow_write and args.read_url:
        canary = f"vulnix_sxss_{uuid.uuid4().hex[:8]}"
        body_tpl = args.data.replace("{{CANARY}}", canary) if "{{CANARY}}" in args.data else json.dumps({"comment": canary})
        fetch(args.url, "POST", {"Content-Type": "application/json"}, body_tpl.encode("utf-8"), insecure=args.insecure)
        st_r, _, body_r = fetch(args.read_url, insecure=args.insecure)
        if st_r == 200 and canary in body_r:
            print(f"[ERROR_LEAK] {args.read_url} | stored-xss canary persisted verbatim (follow up with vuln-verify xss)")
            hits += 1
    if args.matrix and os.path.isfile(args.matrix):
        hits += run_logic_matrix(args.matrix, args.insecure)

    print(f"[SCAN_STATUS] stage=deep-web-audit status=ok exit=0 mode={args.mode} hits={hits}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
