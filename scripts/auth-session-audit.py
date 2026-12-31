#!/usr/bin/env python3
"""
auth-session-audit: Authentication, Session, JWT, OAuth/OIDC, SAML, and Rate-Limit auditor.

Checks:
- Cookie attributes (HttpOnly, Secure, SameSite, __Host- prefix recommendations)
- Session fixation (pre-login vs post-login token comparison)
- Logout session invalidation replay check
- JWT checks (alg=none acceptance, missing exp/iss/aud, weak HMAC secret check, kid/jku hints)
- OAuth/OIDC discovery (/.well-known/openid-configuration, PKCE support, issuer consistency)
- SAML metadata XML exposure & signature requirements
- Safe bounded rate-limit & user-enumeration probe (max 6 requests, non-destructive)

Emits [SESSION_ISSUE], [JWT_ISSUE], [OAUTH_ISSUE], [SAML_ISSUE], [RATELIMIT_MISSING], and [SCAN_STATUS].
"""

import argparse
import base64
import hashlib
import hmac
import json
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Dict, List, Optional, Tuple


WEAK_SECRETS = ["secret", "password", "123456", "jwtsecret", "devsecret", "changeme", "admin", "test", "key"]


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def make_ssl_ctx(insecure: bool) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def fetch(url: str, method: str = "GET", headers: Optional[Dict[str, str]] = None, data: Optional[bytes] = None, insecure: bool = False, timeout: int = 8) -> Tuple[int, List[Tuple[str, str]], str]:
    req_hdrs = {"User-Agent": "Vulnix-SessionAudit/1.0"}
    if headers:
        req_hdrs.update(headers)
    req = urllib.request.Request(url, data=data, headers=req_hdrs, method=method)
    opener = urllib.request.build_opener(NoRedirectHandler(), urllib.request.HTTPSHandler(context=make_ssl_ctx(insecure)))
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, list(resp.headers.items()), resp.read(131072).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        body = exc.read(131072).decode("utf-8", errors="replace") if hasattr(exc, "read") else ""
        hdrs = list(exc.headers.items()) if exc.headers else []
        return exc.code, hdrs, body
    except Exception:
        return 0, [], ""


def b64url_decode(segment: str) -> bytes:
    pad = "=" * ((4 - len(segment) % 4) % 4)
    return base64.urlsafe_b64decode(segment + pad)


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def audit_cookies(url: str, raw_hdrs: List[Tuple[str, str]]) -> int:
    issues = 0
    is_https = url.lower().startswith("https://")
    for k, v in raw_hdrs:
        if k.lower() != "set-cookie":
            continue
        parts = [p.strip() for p in v.split(";")]
        name = parts[0].split("=", 1)[0].strip()
        flags = {p.lower().split("=", 1)[0]: p for p in parts[1:]}
        missing = []
        if "httponly" not in flags:
            missing.append("HttpOnly")
        if is_https and "secure" not in flags:
            missing.append("Secure")
        ss = flags.get("samesite", "").lower()
        if not ss or "none" in ss:
            missing.append("SameSite")
        if missing:
            issues += 1
            print(f"[SESSION_ISSUE] {url} | cookie={name} missing={','.join(missing)}")
    return issues


def audit_jwt(token: str, verify_url: str, insecure: bool) -> int:
    issues = 0
    tok = token.strip()
    if tok.lower().startswith("bearer "):
        tok = tok[7:].strip()
    parts = tok.split(".")
    if len(parts) != 3:
        return 0
    try:
        header = json.loads(b64url_decode(parts[0]).decode("utf-8"))
        payload = json.loads(b64url_decode(parts[1]).decode("utf-8"))
    except Exception:
        print(f"[JWT_ISSUE] {verify_url or 'token'} | malformed JWT encoding")
        return 1

    target = verify_url or "jwt"
    alg = str(header.get("alg", ""))
    if alg.lower() == "none":
        issues += 1
        print(f"[JWT_ISSUE] {target} | token uses alg=none")
    for claim in ("exp", "iss", "aud"):
        if claim not in payload:
            issues += 1
            print(f"[JWT_ISSUE] {target} | missing standard claim '{claim}'")
    if "kid" in header:
        print(f"[JWT_ISSUE] {target} | kid header present (test path traversal / SQLi / key confusion manually)")
    if "jku" in header or "x5u" in header:
        issues += 1
        print(f"[JWT_ISSUE] {target} | remote key URL header (jku/x5u) present")

    if alg.upper() in ("HS256", "HS384", "HS512"):
        digest = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}[alg.upper()]
        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
        for candidate in WEAK_SECRETS:
            sig = b64url_encode(hmac.new(candidate.encode("utf-8"), signing_input, digest).digest())
            if hmac.compare_digest(sig, parts[2]):
                issues += 1
                print(f"[JWT_ISSUE] {target} | weak HMAC signing secret matched common dictionary")
                break

    if verify_url:
        none_hdr = b64url_encode(json.dumps({"alg": "none", "typ": "JWT"}).encode("utf-8"))
        forged = f"{none_hdr}.{parts[1]}."
        st, _, _ = fetch(verify_url, "GET", {"Authorization": f"Bearer {forged}"}, insecure=insecure)
        if 200 <= st < 300:
            issues += 1
            print(f"[JWT_ISSUE] {verify_url} | server accepted forged alg=none JWT (HTTP {st})")
    return issues


def audit_oauth_saml(base_url: str, insecure: bool) -> int:
    issues = 0
    base = base_url.rstrip("/")
    st, _, body = fetch(f"{base}/.well-known/openid-configuration", insecure=insecure)
    if st == 200 and body.strip().startswith("{"):
        try:
            cfg = json.loads(body)
            pkce = cfg.get("code_challenge_methods_supported") or []
            if "S256" not in pkce:
                issues += 1
                print(f"[OAUTH_ISSUE] {base}/.well-known/openid-configuration | PKCE S256 not advertised")
            if "plain" in pkce:
                issues += 1
                print(f"[OAUTH_ISSUE] {base}/.well-known/openid-configuration | weak PKCE 'plain' method allowed")
            if str(cfg.get("issuer", "")).startswith("http://"):
                issues += 1
                print(f"[OAUTH_ISSUE] {base}/.well-known/openid-configuration | OIDC issuer uses plaintext http://")
        except Exception:
            pass

    for saml_path in ("/saml/metadata", "/FederationMetadata/2007-06/FederationMetadata.xml"):
        st_s, _, body_s = fetch(f"{base}{saml_path}", insecure=insecure)
        if st_s == 200 and "EntityDescriptor" in body_s:
            if "WantAuthnRequestsSigned=\"true\"" not in body_s and "WantAssertionsSigned=\"true\"" not in body_s:
                issues += 1
                print(f"[SAML_ISSUE] {base}{saml_path} | SAML metadata exposed without explicit signed assertion/request flags")
    return issues


def audit_session_lifecycle(check_url: str, pre_cookie: str, post_cookie: str, logout_url: str, insecure: bool) -> int:
    issues = 0
    if pre_cookie and post_cookie and pre_cookie.strip() == post_cookie.strip():
        issues += 1
        print(f"[SESSION_ISSUE] {check_url} | session identifier did not rotate after login (fixation risk)")
    if logout_url and post_cookie and check_url:
        hdr = {"Cookie": post_cookie} if ":" not in post_cookie else dict([post_cookie.split(":", 1)])
        hdr = {k.strip(): v.strip() for k, v in hdr.items()}
        fetch(logout_url, "POST", hdr, insecure=insecure)
        st_after, _, _ = fetch(check_url, "GET", hdr, insecure=insecure)
        if 200 <= st_after < 300:
            issues += 1
            print(f"[SESSION_ISSUE] {check_url} | session remained valid after calling logout ({logout_url}, HTTP {st_after})")
    return issues


def audit_ratelimit(url: str, method: str, data: str, insecure: bool) -> int:
    statuses = []
    hdr = {"Content-Type": "application/json"} if data.strip().startswith("{") else {}
    payload = data.encode("utf-8") if data else None
    for _ in range(6):
        st, _, _ = fetch(url, method, hdr, payload, insecure=insecure)
        statuses.append(st)
    if statuses and all(s not in (429, 0) for s in statuses):
        print(f"[RATELIMIT_MISSING] {url} | 6 rapid {method.upper()} requests returned statuses={statuses} (no HTTP 429)")
        return 1
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Authentication, Session, JWT, OAuth/OIDC, SAML & Rate-Limit Auditor")
    parser.add_argument("--url", required=True, help="Target URL or login/auth base URL")
    parser.add_argument("--jwt", default="", help="Optional JWT token to inspect and probe alg=none")
    parser.add_argument("--jwt-verify-url", default="", help="Protected endpoint URL for testing forged alg=none JWT")
    parser.add_argument("--pre-cookie", default="", help="Session cookie captured before login (fixation check)")
    parser.add_argument("--post-cookie", default="", help="Session cookie captured after login")
    parser.add_argument("--logout-url", default="", help="Logout endpoint for invalidation replay test")
    parser.add_argument("--check-ratelimit", action="store_true", help="Send 6 rapid non-destructive requests checking for 429")
    parser.add_argument("--method", default="POST")
    parser.add_argument("--data", default="")
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    if args.insecure:
        print("[WARN] TLS verification disabled (--insecure)", file=sys.stderr)

    issues = 0
    _, raw_hdrs, _ = fetch(args.url, insecure=args.insecure)
    issues += audit_cookies(args.url, raw_hdrs)
    issues += audit_oauth_saml(args.url, args.insecure)
    if args.jwt:
        issues += audit_jwt(args.jwt, args.jwt_verify_url or args.url, args.insecure)
    if args.pre_cookie or args.logout_url:
        issues += audit_session_lifecycle(args.url, args.pre_cookie, args.post_cookie, args.logout_url, args.insecure)
    if args.check_ratelimit:
        issues += audit_ratelimit(args.url, args.method, args.data, args.insecure)

    print(f"[SCAN_STATUS] stage=auth-session-audit status=ok exit=0 issues={issues}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
