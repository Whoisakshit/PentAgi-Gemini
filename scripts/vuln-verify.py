#!/usr/bin/env python3
"""
vuln-verify: Independent structured proof verifier for Vulnix (R6, R7).

Executes negative-control-backed verification checks and writes a trusted JSON
artifact matching backend/pkg/evidence.VerifierProof (consumed ONLY via the
`import_verifier_proof` tool, never parsed from untrusted target stdout).

Modes:
  xss       Playwright dialog/DOM canary execution vs escaped baseline
  sqli      Boolean true/false differential + SQL error differential
  ssrf      Canary callback check (blocks cloud metadata endpoints by default)
  ssti      Randomized math A*B evaluation vs literal baseline
  redirect  No-follow Location header check
  traversal Normalized path differential vs nonexistent control
  csrf      Cross-origin mutating replay without CSRF token
  idor      Private owner-marker visible across User A vs User B / unauth
  race      Synchronized burst + state before/after invariant check
  replay    Re-runs a previously saved proof JSON for remediation retesting
"""

import argparse
import concurrent.futures
import ipaddress
import json
import os
import random
import re
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Any, Dict, Optional, Tuple


METADATA_HOSTS = {"169.254.169.254", "metadata.google.internal", "fd00:ec2::254"}
SECRET_HDR_RE = re.compile(
    r"(?im)^((?:proxy-)?authorization|cookie|set-cookie|x-api-key|x-auth-token|x-csrf-token)\s*:\s*.*$"
)
BEARER_RE = re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]+")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")


def redact(text: str) -> str:
    if not text:
        return ""
    out = SECRET_HDR_RE.sub(lambda m: f"{m.group(1)}: [REDACTED]", text)
    out = BEARER_RE.sub(r"\1[REDACTED]", out)
    out = JWT_RE.sub("[REDACTED_JWT]", out)
    return out


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def make_ssl_ctx(insecure: bool) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def parse_hdr(raw: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    if not raw:
        return out
    raw = raw.strip()
    if raw.startswith("{"):
        try:
            obj = json.loads(raw)
            if isinstance(obj, dict):
                return {str(k).strip(): str(v).strip() for k, v in obj.items()}
        except Exception:
            pass
    for line in raw.replace("\\n", "\n").splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            out[k.strip()] = v.strip()
    return out


def http_req(
    url: str,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    data: Optional[bytes] = None,
    insecure: bool = False,
    timeout: int = 10,
) -> Tuple[int, Dict[str, str], str]:
    req_headers = {"User-Agent": "Vulnix-Verifier/2.0"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method.upper())
    opener = urllib.request.build_opener(
        NoRedirectHandler(),
        urllib.request.HTTPSHandler(context=make_ssl_ctx(insecure)),
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read(262144).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        body = exc.read(262144).decode("utf-8", errors="replace") if hasattr(exc, "read") else ""
        return exc.code, {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}, body
    except Exception as exc:
        return 0, {}, str(exc)


def inject_param(url: str, param: str, value: str) -> str:
    parsed = urllib.parse.urlparse(url)
    qs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    replaced = False
    new_qs = []
    for k, v in qs:
        if k == param:
            new_qs.append((k, value))
            replaced = True
        else:
            new_qs.append((k, v))
    if not replaced:
        new_qs.append((param, value))
    return urllib.parse.urlunparse(parsed._replace(query=urllib.parse.urlencode(new_qs)))


def is_metadata_url(url: str) -> bool:
    host = (urllib.parse.urlparse(url).hostname or "").lower().strip("[]")
    if host in METADATA_HOSTS:
        return True
    try:
        ip = ipaddress.ip_address(host)
        if ip == ipaddress.ip_address("169.254.169.254"):
            return True
    except ValueError:
        pass
    return False


def build_proof(
    category: str,
    verdict: str,
    target: str,
    summary: str,
    severity: str,
    confidence: float,
    request: str = "",
    response: str = "",
    baseline: str = "",
    negative_control: str = "",
    proof_type: str = "",
    title: str = "",
    repro: str = "",
    exit_code: int = 0,
) -> Dict[str, Any]:
    return {
        "verifier": "vuln-verify",
        "category": category,
        "verdict": verdict,
        "title": title or f"{category.upper()} verification ({verdict}) on {target}",
        "target": target,
        "severity": severity,
        "confidence": confidence,
        "summary": redact(summary),
        "request": redact(request[:1000]),
        "response": redact(response[:1000]),
        "baseline": redact(baseline[:600]),
        "negative_control": redact(negative_control[:600]),
        "reproduction_steps": redact(repro[:800]),
        "proof_type": proof_type,
        "exit_code": exit_code,
    }


def verify_xss(url: str, param: str, insecure: bool, timeout: int) -> Dict[str, Any]:
    token = f"vxss_{uuid.uuid4().hex[:8]}"
    # Benign negative control first
    ctrl_url = inject_param(url, param, token)
    st_c, hdr_c, body_c = http_req(ctrl_url, insecure=insecure, timeout=timeout)
    payload = f"<script>window.__vulnix_xss='{token}';alert('{token}')</script>"
    test_url = inject_param(url, param, payload)

    # Prefer real browser execution via Playwright when available
    try:
        from playwright.sync_api import sync_playwright
        fired = {"dialog": "", "dom": False}
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"])
            try:
                ctx = browser.new_context(ignore_https_errors=insecure)
                page = ctx.new_page()

                def on_dialog(d):
                    if token in d.message:
                        fired["dialog"] = d.message
                    d.dismiss()

                page.on("dialog", on_dialog)
                page.goto(test_url, wait_until="domcontentloaded", timeout=timeout * 1000)
                page.wait_for_timeout(800)
                fired["dom"] = bool(page.evaluate(f"() => window.__vulnix_xss === '{token}'"))
            finally:
                browser.close()
        if fired["dialog"] or fired["dom"]:
            return build_proof(
                category="xss",
                verdict="verified",
                target=test_url,
                summary=f"JavaScript canary executed in headless Chromium (dialog={bool(fired['dialog'])}, window_flag={fired['dom']})",
                severity="high",
                confidence=0.98,
                request=f"GET {test_url}",
                response=f"dialog={fired['dialog']} dom_flag={fired['dom']}",
                baseline=f"Negative control GET {ctrl_url} status={st_c}",
                negative_control=f"Benign alphanumeric token reflected without execution",
                proof_type="browser_execution",
                repro=f"Open {test_url} in a browser; injected script executes window.__vulnix_xss / alert('{token}').",
            )
        return build_proof(
            category="xss",
            verdict="false_positive",
            target=test_url,
            summary="Playwright loaded payload without script execution (dialog=false, dom_flag=false)",
            severity="info",
            confidence=0.85,
            request=f"GET {test_url}",
            baseline=f"Control status={st_c}",
            negative_control="No JS execution occurred in Chromium",
            proof_type="browser_execution",
        )
    except ImportError:
        # Strict fallback when Playwright is not installed: never auto-verify from raw HTML alone!
        st_t, hdr_t, body_t = http_req(test_url, insecure=insecure, timeout=timeout)
        ctype = hdr_t.get("content-type", "").lower()
        escaped = f"&lt;script&gt;window.__vulnix_xss=" in body_t or "&lt;script&gt;" in body_t.lower()
        unencoded = payload in body_t and ("html" in ctype or not ctype)
        if unencoded and not escaped:
            return build_proof(
                category="xss",
                verdict="reproduced",
                target=test_url,
                summary="Unencoded <script> canary reflected in HTML response (Playwright unavailable; run browser check for full execution proof)",
                severity="high",
                confidence=0.75,
                request=f"GET {test_url}",
                response=body_t[:500],
                baseline=f"Control status={st_c} len={len(body_c)} ctype={hdr_c.get('content-type', '')}",
                negative_control="Payload not HTML-entity-escaped in text/html response",
                proof_type="reflected_unencoded",
            )
        return build_proof(
            category="xss",
            verdict="false_positive",
            target=test_url,
            summary="Payload was HTML-escaped, absent, or served with non-HTML content-type",
            severity="info",
            confidence=0.82,
            request=f"GET {test_url}",
            response=body_t[:300],
            baseline=f"Control status={st_c}",
            negative_control=f"escaped={escaped} ctype={ctype}",
            proof_type="reflected_unencoded",
        )


def verify_sqli(url: str, param: str, insecure: bool, timeout: int) -> Dict[str, Any]:
    base_url = inject_param(url, param, "1")
    true_url = inject_param(url, param, "1' AND '1'='1")
    false_url = inject_param(url, param, "1' AND '1'='2")
    err_url = inject_param(url, param, "1'")

    st_b, _, body_b = http_req(base_url, insecure=insecure, timeout=timeout)
    st_t, _, body_t = http_req(true_url, insecure=insecure, timeout=timeout)
    st_f, _, body_f = http_req(false_url, insecure=insecure, timeout=timeout)
    st_e, _, body_e = http_req(err_url, insecure=insecure, timeout=timeout)

    sql_err_re = re.compile(r"(SQL syntax|mysql_fetch|ORA-\d{5}|psycopg2|SQLite3|sqlite_master|unterminated quoted string|syntax error at or near)", re.I)
    err_hit = sql_err_re.search(body_e) and not sql_err_re.search(body_b)
    bool_diff = (st_t == st_b and body_t == body_b and (st_f != st_t or abs(len(body_t) - len(body_f)) > max(20, int(len(body_t) * 0.1))))

    if err_hit or bool_diff:
        reason = "boolean true/false differential" if bool_diff else f"SQL error signature ({err_hit.group(1)})"
        return build_proof(
            category="sqli",
            verdict="verified" if (err_hit and bool_diff) else "reproduced",
            target=url,
            summary=f"SQL injection indicator via {reason} on parameter '{param}'",
            severity="critical" if (err_hit and bool_diff) else "high",
            confidence=0.95 if (err_hit and bool_diff) else 0.80,
            request=f"GET {true_url} vs {false_url}",
            response=f"true={st_t}({len(body_t)}B) false={st_f}({len(body_f)}B) err={st_e}",
            baseline=f"base={st_b}({len(body_b)}B)",
            negative_control=f"err_hit={bool(err_hit)} bool_diff={bool_diff}",
            proof_type="differential_sqli",
        )
    return build_proof(
        category="sqli",
        verdict="false_positive",
        target=url,
        summary=f"No boolean or SQL error differential detected on parameter '{param}'",
        severity="info",
        confidence=0.75,
        baseline=f"base={st_b}({len(body_b)}B) true={st_t}({len(body_t)}B) false={st_f}({len(body_f)}B)",
        proof_type="differential_sqli",
    )


def verify_ssti(url: str, param: str, insecure: bool, timeout: int) -> Dict[str, Any]:
    a = random.randint(131, 977)
    b = random.randint(131, 977)
    expected = str(a * b)
    base_url = inject_param(url, param, f"plain_{a}_{b}")
    _, _, body_b = http_req(base_url, insecure=insecure, timeout=timeout)

    for expr in (f"{{{{{a}*{b}}}}}", f"${{{a}*{b}}}", f"<%= {a}*{b} %>"):
        t_url = inject_param(url, param, expr)
        st_t, _, body_t = http_req(t_url, insecure=insecure, timeout=timeout)
        if expected in body_t and expected not in body_b and expr not in body_t:
            return build_proof(
                category="ssti",
                verdict="verified",
                target=t_url,
                summary=f"Server evaluated randomized template expression {expr} -> {expected}",
                severity="critical",
                confidence=0.98,
                request=f"GET {t_url}",
                response=body_t[:500],
                baseline=f"Control GET {base_url} did not contain {expected}",
                negative_control=f"Raw expression {expr} was replaced by computed integer {expected}",
                proof_type="template_eval",
            )
    return build_proof(
        category="ssti",
        verdict="false_positive",
        target=url,
        summary="Randomized arithmetic expressions were not evaluated server-side",
        severity="info",
        confidence=0.80,
        proof_type="template_eval",
    )


def verify_redirect(url: str, param: str, insecure: bool, timeout: int) -> Dict[str, Any]:
    canary = f"https://vulnix-redirect-{uuid.uuid4().hex[:6]}.example/landing"
    ctrl_url = inject_param(url, param, "/home")
    t_url = inject_param(url, param, canary)
    st_c, hdr_c, _ = http_req(ctrl_url, insecure=insecure, timeout=timeout)
    st_t, hdr_t, _ = http_req(t_url, insecure=insecure, timeout=timeout)
    loc = hdr_t.get("location", "")
    if st_t in (301, 302, 303, 307, 308) and loc.startswith(canary):
        return build_proof(
            category="redirect",
            verdict="verified",
            target=t_url,
            summary=f"Unvalidated redirect returned HTTP {st_t} with Location: {loc}",
            severity="medium",
            confidence=0.97,
            request=f"GET {t_url}",
            response=f"HTTP {st_t} Location: {loc}",
            baseline=f"Control {ctrl_url} -> HTTP {st_c} Location: {hdr_c.get('location', '')}",
            negative_control="External canary domain accepted verbatim in Location header",
            proof_type="redirect_header",
        )
    return build_proof(
        category="redirect",
        verdict="false_positive",
        target=t_url,
        summary=f"Redirect rejected or sanitized (HTTP {st_t}, Location={loc!r})",
        severity="info",
        confidence=0.85,
        proof_type="redirect_header",
    )


def verify_ssrf(url: str, param: str, canary_url: str, allow_metadata: bool, insecure: bool, timeout: int) -> Dict[str, Any]:
    if not canary_url:
        return build_proof(
            category="ssrf",
            verdict="needs_review",
            target=url,
            summary="SSRF check requires --canary-url (interactsh or controlled listener) to avoid unsafe internal probing",
            severity="medium",
            confidence=0.4,
            proof_type="oob_callback",
        )
    if is_metadata_url(canary_url) and not allow_metadata:
        return build_proof(
            category="ssrf",
            verdict="needs_review",
            target=url,
            summary="Blocked metadata canary URL by default; pass --allow-metadata only in explicit isolated lab authorization",
            severity="info",
            confidence=0.3,
            proof_type="oob_callback",
        )
    t_url = inject_param(url, param, canary_url)
    st_t, _, body_t = http_req(t_url, insecure=insecure, timeout=timeout)
    return build_proof(
        category="ssrf",
        verdict="needs_review",
        target=t_url,
        summary=f"Dispatched SSRF canary ({canary_url}) -> HTTP {st_t}. Confirm callback hit on listener before promoting.",
        severity="high",
        confidence=0.6,
        request=f"GET {t_url}",
        response=body_t[:400],
        proof_type="oob_callback",
    )


def verify_traversal(url: str, param: str, insecure: bool, timeout: int) -> Dict[str, Any]:
    ctrl_url = inject_param(url, param, f"nonexistent_{uuid.uuid4().hex[:8]}.txt")
    test_url = inject_param(url, param, "../../../../etc/passwd")
    st_c, _, body_c = http_req(ctrl_url, insecure=insecure, timeout=timeout)
    st_t, _, body_t = http_req(test_url, insecure=insecure, timeout=timeout)
    if "root:x:0:0:" in body_t and "root:x:0:0:" not in body_c:
        return build_proof(
            category="traversal",
            verdict="verified",
            target=test_url,
            summary="Path traversal exposed /etc/passwd content absent in nonexistent control request",
            severity="high",
            confidence=0.98,
            request=f"GET {test_url}",
            response=body_t[:400],
            baseline=f"Control GET {ctrl_url} status={st_c}",
            negative_control="root:x:0:0: absent from baseline, present in traversal response",
            proof_type="file_read_diff",
        )
    return build_proof(
        category="traversal",
        verdict="false_positive",
        target=test_url,
        summary="Path traversal payload did not expose file content",
        severity="info",
        confidence=0.82,
        proof_type="file_read_diff",
    )


def verify_idor(url: str, auth_a: str, auth_b: str, marker: str, method: str, data: str, insecure: bool, timeout: int) -> Dict[str, Any]:
    if not marker:
        return build_proof(
            category="idor",
            verdict="needs_review",
            target=url,
            summary="IDOR verification requires --marker <User A private data string> to prevent false positives",
            severity="medium",
            confidence=0.4,
            proof_type="state_diff_proof",
        )
    hdr_a = parse_hdr(auth_a)
    hdr_b = parse_hdr(auth_b)
    body_b = data.encode("utf-8") if data else None
    st_a, _, txt_a = http_req(url, method, hdr_a, body_b, insecure=insecure, timeout=timeout)
    if not (200 <= st_a < 300 and marker in txt_a):
        return build_proof(
            category="idor",
            verdict="needs_review",
            target=url,
            summary=f"Baseline User A did not return private marker (status={st_a}); check auth/URL/marker",
            severity="info",
            confidence=0.3,
            proof_type="state_diff_proof",
        )
    st_b, _, txt_b = http_req(url, method, hdr_b, body_b, insecure=insecure, timeout=timeout)
    if 200 <= st_b < 300 and marker in txt_b:
        actor = "secondary user" if hdr_b else "unauthenticated caller"
        return build_proof(
            category="idor",
            verdict="verified",
            target=url,
            summary=f"{actor} retrieved User A's private marker (status={st_b})",
            severity="high",
            confidence=0.98,
            request=f"{method.upper()} {url}\n" + "\n".join(f"{k}: {v}" for k, v in hdr_b.items()),
            response=txt_b[:600],
            baseline=f"User A authorized status={st_a} contains marker",
            negative_control=f"{actor} received identical owner marker",
            proof_type="state_diff_proof",
        )
    return build_proof(
        category="idor",
        verdict="false_positive",
        target=url,
        summary=f"Access control enforced: User B/unauth denied marker (status={st_b})",
        severity="info",
        confidence=0.92,
        baseline=f"User A status={st_a} has marker",
        negative_control=f"User B status={st_b} lacks marker",
        proof_type="state_diff_proof",
    )


def verify_csrf(url: str, auth_a: str, method: str, data: str, insecure: bool, timeout: int) -> Dict[str, Any]:
    hdr = parse_hdr(auth_a)
    cookie_only = {k: v for k, v in hdr.items() if k.lower() == "cookie"}
    if not cookie_only:
        return build_proof(
            category="csrf",
            verdict="needs_review",
            target=url,
            summary="CSRF verification requires Cookie authentication header",
            severity="info",
            confidence=0.3,
            proof_type="csrf_replay",
        )
    cookie_only["Origin"] = "https://evil.example"
    if data:
        cookie_only.setdefault("Content-Type", "application/json")
    st, _, resp_txt = http_req(url, method, cookie_only, data.encode("utf-8") if data else None, insecure=insecure, timeout=timeout)
    if 200 <= st < 300:
        return build_proof(
            category="csrf",
            verdict="verified",
            target=url,
            summary=f"State-changing {method.upper()} succeeded with foreign Origin and no CSRF token (HTTP {st})",
            severity="medium",
            confidence=0.90,
            request=f"{method.upper()} {url}\nOrigin: https://evil.example\nCookie: [REDACTED]",
            response=resp_txt[:400],
            negative_control="Request omitted anti-CSRF token and used cross-origin Origin",
            proof_type="csrf_replay",
        )
    return build_proof(
        category="csrf",
        verdict="false_positive",
        target=url,
        summary=f"Cross-origin request rejected (HTTP {st})",
        severity="info",
        confidence=0.88,
        proof_type="csrf_replay",
    )


def _extract_key(text: str, key: str) -> Optional[float]:
    try:
        obj = json.loads(text)
        cur: Any = obj
        for part in key.split("."):
            cur = cur[part]
        return float(cur)
    except Exception:
        m = re.search(rf"{re.escape(key)}[\"']?\s*[:=]\s*(-?\d+(?:\.\d+)?)", text)
        return float(m.group(1)) if m else None


def verify_race(
    url: str,
    verify_url: str,
    state_key: str,
    expected_delta: float,
    auth_a: str,
    method: str,
    data: str,
    concurrency: int,
    insecure: bool,
    timeout: int,
) -> Dict[str, Any]:
    hdr = parse_hdr(auth_a)
    if data:
        hdr.setdefault("Content-Type", "application/json")
    payload = data.encode("utf-8") if data else None
    _, _, body_bef = http_req(verify_url, "GET", parse_hdr(auth_a), insecure=insecure, timeout=timeout)
    val_bef = _extract_key(body_bef, state_key)
    if val_bef is None:
        return build_proof(
            category="race",
            verdict="needs_review",
            target=url,
            summary=f"Could not read numeric state key '{state_key}' from --verify-url before burst",
            severity="info",
            confidence=0.3,
            proof_type="state_diff_proof",
        )
    barrier = threading.Barrier(concurrency)

    def send_one(_: int) -> int:
        try:
            barrier.wait(timeout=8)
        except threading.BrokenBarrierError:
            return 0
        st, _, _ = http_req(url, method, hdr, payload, insecure=insecure, timeout=timeout)
        return st

    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
        statuses = list(pool.map(send_one, range(concurrency)))

    ok_count = sum(1 for s in statuses if 200 <= s < 300)
    _, _, body_aft = http_req(verify_url, "GET", parse_hdr(auth_a), insecure=insecure, timeout=timeout)
    val_aft = _extract_key(body_aft, state_key)
    if val_aft is None:
        return build_proof(
            category="race",
            verdict="needs_review",
            target=url,
            summary=f"Could not read numeric state key '{state_key}' after burst",
            severity="info",
            confidence=0.3,
            proof_type="state_diff_proof",
        )
    delta = abs(val_aft - val_bef)
    if delta > expected_delta:
        return build_proof(
            category="race",
            verdict="verified",
            target=url,
            summary=f"TOCTOU/race invariant violated: {state_key} changed {val_bef} -> {val_aft} (delta={delta} > expected={expected_delta}, 2xx={ok_count}/{concurrency})",
            severity="high",
            confidence=0.96,
            request=f"{method.upper()} {url} x{concurrency}",
            response=f"2xx={ok_count}/{concurrency}",
            baseline=f"before={val_bef} expected_max_delta={expected_delta}",
            negative_control=f"after={val_aft} exceeded single-operation bound",
            proof_type="state_diff_proof",
        )
    return build_proof(
        category="race",
        verdict="false_positive",
        target=url,
        summary=f"State invariant held under {concurrency} concurrent requests: {state_key} {val_bef} -> {val_aft} (delta={delta} <= {expected_delta})",
        severity="info",
        confidence=0.92,
        proof_type="state_diff_proof",
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Independent structured vulnerability proof verifier (R6, R7)")
    parser.add_argument("mode", choices=["xss", "sqli", "ssrf", "ssti", "redirect", "traversal", "csrf", "idor", "race", "replay"])
    parser.add_argument("--url", default="", help="Target endpoint URL")
    parser.add_argument("--param", default="q", help="Query parameter name for injection/redirect checks")
    parser.add_argument("--method", default="GET")
    parser.add_argument("--data", default="")
    parser.add_argument("--auth-a", default="")
    parser.add_argument("--auth-b", default="")
    parser.add_argument("--marker", default="", help="Private owner marker for IDOR verification")
    parser.add_argument("--canary-url", default="", help="OOB callback URL for SSRF check")
    parser.add_argument("--allow-metadata", action="store_true", help="Allow cloud metadata canary (explicit lab only)")
    parser.add_argument("--verify-url", default="", help="State read endpoint for race check")
    parser.add_argument("--state-key", default="balance", help="Numeric JSON key/regex for race check")
    parser.add_argument("--expected-delta", type=float, default=1.0, help="Max allowed single-use delta for race check")
    parser.add_argument("--concurrency", type=int, default=10)
    parser.add_argument("--proof-file", default="", help="Saved proof JSON for replay mode")
    parser.add_argument("--out", default="", help="Output path for VerifierProof JSON")
    parser.add_argument("--timeout", type=int, default=10)
    parser.add_argument("--insecure", action="store_true", help="Disable TLS verification (opt-in)")
    args = parser.parse_args()

    if args.insecure:
        print("[WARN] TLS verification disabled (--insecure)", file=sys.stderr)

    if args.mode == "replay":
        if not args.proof_file or not os.path.isfile(args.proof_file):
            print("--proof-file required for replay mode", file=sys.stderr)
            return 2
        with open(args.proof_file, "r", encoding="utf-8") as fh:
            saved = json.load(fh)
        cat = str(saved.get("category", "")).lower()
        target = args.url or str(saved.get("target", ""))
        if cat == "xss":
            res = verify_xss(target, args.param, args.insecure, args.timeout)
        elif cat == "sqli":
            res = verify_sqli(target, args.param, args.insecure, args.timeout)
        elif cat == "ssti":
            res = verify_ssti(target, args.param, args.insecure, args.timeout)
        elif cat == "redirect":
            res = verify_redirect(target, args.param, args.insecure, args.timeout)
        elif cat == "traversal":
            res = verify_traversal(target, args.param, args.insecure, args.timeout)
        elif cat == "idor":
            res = verify_idor(target, args.auth_a, args.auth_b, args.marker, args.method, args.data, args.insecure, args.timeout)
        elif cat == "race" and args.verify_url:
            res = verify_race(target, args.verify_url, args.state_key, args.expected_delta, args.auth_a, args.method, args.data, max(2, min(args.concurrency, 25)), args.insecure, args.timeout)
        else:
            print(json.dumps({"retest_verdict": "inconclusive", "category": cat}))
            return 0
        retest_verdict = "still_vulnerable" if res["verdict"] in ("verified", "reproduced") else ("fixed" if res["verdict"] == "false_positive" else "inconclusive")
        print(json.dumps({"retest_verdict": retest_verdict, "proof": res}, indent=2))
        return 0

    if not args.url:
        print("--url is required", file=sys.stderr)
        return 2

    if args.mode == "xss":
        proof = verify_xss(args.url, args.param, args.insecure, args.timeout)
    elif args.mode == "sqli":
        proof = verify_sqli(args.url, args.param, args.insecure, args.timeout)
    elif args.mode == "ssrf":
        proof = verify_ssrf(args.url, args.param, args.canary_url, args.allow_metadata, args.insecure, args.timeout)
    elif args.mode == "ssti":
        proof = verify_ssti(args.url, args.param, args.insecure, args.timeout)
    elif args.mode == "redirect":
        proof = verify_redirect(args.url, args.param, args.insecure, args.timeout)
    elif args.mode == "traversal":
        proof = verify_traversal(args.url, args.param, args.insecure, args.timeout)
    elif args.mode == "csrf":
        proof = verify_csrf(args.url, args.auth_a, args.method, args.data, args.insecure, args.timeout)
    elif args.mode == "idor":
        proof = verify_idor(args.url, args.auth_a, args.auth_b, args.marker, args.method, args.data, args.insecure, args.timeout)
    elif args.mode == "race":
        if not args.verify_url:
            print("--verify-url is required for race verification", file=sys.stderr)
            return 2
        proof = verify_race(args.url, args.verify_url, args.state_key, args.expected_delta, args.auth_a, args.method, args.data, max(2, min(args.concurrency, 25)), args.insecure, args.timeout)
    else:
        return 2

    out_path = args.out
    if not out_path:
        base_dir = "/work/proofs" if (os.path.isdir("/work") and os.access("/work", os.W_OK)) else "/tmp/vulnix-proofs"
        os.makedirs(base_dir, exist_ok=True)
        out_path = os.path.join(base_dir, f"{args.mode}-{int(time.time())}-{uuid.uuid4().hex[:6]}.json")
    else:
        os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)

    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(proof, fh, indent=2)

    # Deliberately emit [PROOF_WRITTEN] instead of [VERIFIED_*] (R6): only import_verifier_proof promotes status.
    print(f"[PROOF_WRITTEN] path={out_path} category={proof['category']} verdict={proof['verdict']} confidence={proof['confidence']}")
    print(f"[SCAN_STATUS] stage=vuln-verify status=ok exit=0 mode={args.mode} verdict={proof['verdict']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
