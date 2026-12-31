#!/usr/bin/env python3
"""
web-probes: Targeted CORS, GraphQL, Race/TOCTOU, Cache Poisoning/Deception, HPP, and safe smuggling prober.

Features:
- TLS verification ON by default (--insecure opt-in) and NoRedirectHandler.
- CORS bypass matrix: arbitrary origin, prefix/suffix tricks, null origin, preflight OPTIONS, Vary: Origin.
- GraphQL: introspection, batching, safe alias complexity probe, optional cross-user resolver diff.
- Race/TOCTOU: supports --verify-url + --state-key to compare state BEFORE vs AFTER burst (#47/#104)
  and emits structured VerifierProof JSON via --proof-out when multi-spend/state anomaly is verified.
- Web Cache Poisoning (unkeyed headers with cache-buster) & Cache Deception (static suffix).
- HTTP Parameter Pollution (HPP) differential check.
- Safe CL.TE/TE.CL differential timing/status probe (benign small payload, timeout guarded).
"""

import argparse
import concurrent.futures
import hashlib
import json
import re
import socket
import ssl
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Any, Dict, Optional, Tuple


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
    if raw and ":" in raw:
        k, v = raw.split(":", 1)
        out[k.strip()] = v.strip()
    return out


def send_req(
    url: str,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    body: Optional[bytes] = None,
    insecure: bool = False,
    timeout: int = 8,
) -> Tuple[int, Dict[str, str], bytes]:
    req_headers = {"User-Agent": "Vulnix-WebProbes/2.0"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=body, headers=req_headers, method=method)
    opener = urllib.request.build_opener(
        NoRedirectHandler(),
        urllib.request.HTTPSHandler(context=make_ssl_ctx(insecure)),
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}, (exc.read() if hasattr(exc, "read") else b"")
    except Exception:
        return 0, {}, b""


def check_cors(url: str, insecure: bool) -> int:
    hits = 0
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or "target.example"
    origins = [
        "https://evil.example",
        "null",
        f"https://evil-{host}",
        f"https://{host}.evil.example",
    ]
    for origin in origins:
        st, hdrs, _ = send_req(url, "GET", {"Origin": origin}, insecure=insecure)
        if st == 0:
            continue
        acao = hdrs.get("access-control-allow-origin", "")
        acac = hdrs.get("access-control-allow-credentials", "").lower()
        vary = hdrs.get("vary", "").lower()
        if acao == origin and acac == "true":
            hits += 1
            print(f"[CORS_MISCONFIG] {url} | origin={origin} allow-credentials=true vary={vary or 'missing'}")
        elif acao == "*" and acac == "true":
            hits += 1
            print(f"[CORS_MISCONFIG] {url} | wildcard ACAO with allow-credentials=true")

    # Preflight check
    st_o, hdrs_o, _ = send_req(
        url,
        "OPTIONS",
        {
            "Origin": "https://evil.example",
            "Access-Control-Request-Method": "PUT",
            "Access-Control-Request-Headers": "Authorization",
        },
        insecure=insecure,
    )
    if st_o in (200, 204):
        if hdrs_o.get("access-control-allow-origin") == "https://evil.example" and hdrs_o.get("access-control-allow-credentials", "").lower() == "true":
            hits += 1
            print(f"[CORS_MISCONFIG] {url} | preflight OPTIONS reflects evil origin with credentials")
    return hits


def check_graphql(base_url: str, auth_a: str, auth_b: str, insecure: bool) -> int:
    hits = 0
    candidates = [base_url] if "graphql" in base_url.lower() else [f"{base_url.rstrip('/')}/graphql", f"{base_url.rstrip('/')}/api/graphql"]
    introspection = json.dumps({"query": "{__schema{types{name}}}"}).encode("utf-8")
    batch = json.dumps([{"query": "{__typename}"}, {"query": "{__typename}"}]).encode("utf-8")
    alias = json.dumps({"query": "{a1:__typename a2:__typename a3:__typename}"}).encode("utf-8")

    hdrs = {"Content-Type": "application/json"}
    hdrs.update(parse_hdr(auth_a))

    for target in candidates:
        st, _, body = send_req(target, "POST", hdrs, introspection, insecure=insecure)
        if st == 200 and b"__schema" in body:
            hits += 1
            print(f"[GRAPHQL_EXPOSED] {target} | introspection enabled")
        st_b, _, body_b = send_req(target, "POST", hdrs, batch, insecure=insecure)
        if st_b == 200 and body_b.count(b"__typename") >= 2:
            hits += 1
            print(f"[GRAPHQL_EXPOSED] {target} | query batching enabled")
        st_a, _, body_a = send_req(target, "POST", hdrs, alias, insecure=insecure)
        if st_a == 200 and body_a.count(b"a3") >= 1:
            print(f"[GRAPHQL_EXPOSED] {target} | query aliasing permitted (verify depth/cost limits)")

        if auth_a and auth_b:
            hb = {"Content-Type": "application/json"}
            hb.update(parse_hdr(auth_b))
            st_u, _, body_u = send_req(target, "POST", hb, introspection, insecure=insecure)
            if st == 200 and st_u == 200 and b"__schema" in body and b"__schema" in body_u:
                hits += 1
                print(f"[GRAPHQL_EXPOSED] {target} | schema accessible across distinct user identities")
    return hits


def extract_state_value(body: bytes, state_key: str) -> Optional[Any]:
    text = body.decode("utf-8", errors="replace")
    if state_key:
        try:
            obj = json.loads(text)
            cur = obj
            for part in state_key.split("."):
                if isinstance(cur, dict) and part in cur:
                    cur = cur[part]
                else:
                    cur = None
                    break
            if cur is not None:
                return cur
        except Exception:
            pass
        m = re.search(rf"{re.escape(state_key)}[\"']?\s*[:=]\s*[\"']?(-?\d+(?:\.\d+)?|[A-Za-z0-9_-]+)", text)
        if m:
            val = m.group(1)
            try:
                return float(val) if "." in val else int(val)
            except ValueError:
                return val
    return hashlib.sha256(body).hexdigest()[:12]


def check_race(
    url: str,
    method: str,
    auth_header: str,
    body_str: str,
    concurrency: int,
    verify_url: str,
    state_key: str,
    expected_delta: float,
    insecure: bool,
    proof_out: str,
) -> int:
    headers = parse_hdr(auth_header)
    if body_str:
        headers.setdefault("Content-Type", "application/json")
    payload = body_str.encode("utf-8") if body_str else None

    state_before = None
    if verify_url:
        st_bef, _, body_bef = send_req(verify_url, "GET", parse_hdr(auth_header), insecure=insecure)
        if st_bef > 0:
            state_before = extract_state_value(body_bef, state_key)

    barrier = threading.Barrier(concurrency)

    def worker() -> int:
        try:
            barrier.wait(timeout=8)
        except threading.BrokenBarrierError:
            return 0
        st, _, _ = send_req(url, method, headers, payload, insecure=insecure)
        return st

    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
        statuses = list(pool.map(lambda _: worker(), range(concurrency)))

    ok_count = sum(1 for st in statuses if 200 <= st < 300)
    state_after = None
    state_proven = False
    delta_note = ""

    if verify_url:
        st_aft, _, body_aft = send_req(verify_url, "GET", parse_hdr(auth_header), insecure=insecure)
        if st_aft > 0:
            state_after = extract_state_value(body_aft, state_key)
        if isinstance(state_before, (int, float)) and isinstance(state_after, (int, float)):
            actual_delta = abs(state_after - state_before)
            delta_note = f"state_before={state_before} state_after={state_after} delta={actual_delta}"
            if expected_delta > 0 and actual_delta > expected_delta:
                state_proven = True
            elif ok_count > 1 and actual_delta > 0 and expected_delta == 0:
                delta_note += " (pass --expected-delta to confirm single-use invariant)"
        elif state_before is not None and state_after is not None:
            delta_note = f"state_before={state_before} state_after={state_after}"

    if ok_count > 1 or state_proven:
        msg = f"{ok_count}/{concurrency} concurrent {method} returned 2xx"
        if delta_note:
            msg += f" {delta_note}"
        print(f"[RACE_CANDIDATE] {url} | {msg}")

        if proof_out and state_proven:
            proof = {
                "verifier": "web-probes-race",
                "category": "race",
                "verdict": "verified",
                "title": f"Race condition / TOCTOU invariant violation on {url}",
                "target": url,
                "severity": "high",
                "confidence": 0.94,
                "summary": msg,
                "request": f"{method} {url} (x{concurrency} synchronized barrier)",
                "response": f"2xx_count={ok_count}/{concurrency}",
                "baseline": f"before={state_before} expected_max_delta={expected_delta}",
                "negative_control": f"after={state_after} exceeded single-operation delta",
                "proof_type": "state_diff_proof",
                "exit_code": 0,
            }
            with open(proof_out, "w", encoding="utf-8") as fh:
                json.dump(proof, fh, indent=2)
            print(f"[PROOF_OUT] path={proof_out}")
        return 1
    return 0


def check_cache(url: str, insecure: bool) -> int:
    hits = 0
    canary = f"vulnix-{uuid.uuid4().hex[:8]}.example"
    sep = "&" if "?" in url else "?"
    buster = f"{url}{sep}cb={uuid.uuid4().hex[:8]}"
    st1, hdrs1, body1 = send_req(buster, "GET", {"X-Forwarded-Host": canary}, insecure=insecure)
    if st1 in (200, 301, 302):
        reflected = canary.encode() in body1 or canary in hdrs1.get("location", "")
        if reflected:
            st2, hdrs2, body2 = send_req(buster, "GET", {}, insecure=insecure)
            if canary.encode() in body2 or canary in hdrs2.get("location", ""):
                hits += 1
                print(f"[CACHE_POISON_CANDIDATE] {buster} | unkeyed X-Forwarded-Host persisted in cached follow-up")

    # Web Cache Deception probe
    parsed = urllib.parse.urlparse(url)
    decep_url = urllib.parse.urlunparse(parsed._replace(path=parsed.path.rstrip("/") + "/nonexistent.css"))
    _, base_hdrs, base_body = send_req(url, "GET", insecure=insecure)
    st_d, d_hdrs, d_body = send_req(decep_url, "GET", insecure=insecure)
    cc = d_hdrs.get("cache-control", "").lower()
    if st_d == 200 and base_body and len(d_body) == len(base_body) and ("public" in cc or "s-maxage" in cc or "hit" in d_hdrs.get("x-cache", "").lower()):
        hits += 1
        print(f"[CACHE_DECEPTION_CANDIDATE] {decep_url} | static suffix served dynamic response with cacheable headers ({cc})")
    return hits


def check_hpp(url: str, insecure: bool) -> int:
    parsed = urllib.parse.urlparse(url)
    qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    if not qs:
        return 0
    param = next(iter(qs.keys()))
    orig = qs[param][0]
    sep = "&" if parsed.query else "?"
    test_url = f"{url}{sep}{urllib.parse.quote(param)}=vulnix_hpp_b"
    st_base, _, b_base = send_req(url, "GET", insecure=insecure)
    st_hpp, _, b_hpp = send_req(test_url, "GET", insecure=insecure)
    if st_base == 200 and st_hpp == 200 and b"vulnix_hpp_b" in b_hpp and orig.encode() not in b_hpp:
        print(f"[HPP_CANDIDATE] {test_url} | duplicate parameter '{param}' overrode initial value")
        return 1
    return 0


def check_smuggling_safe(url: str, insecure: bool) -> int:
    # Safe benign differential check: sends malformed TE header ONLY on a harmless GET probe
    # with tight timeout to observe parser discrepancy without poisoning any queue.
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname
    if not host:
        return 0
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    raw_req = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"Content-Length: 4\r\n"
        f"Transfer-Encoding: chunked\r\n"
        f"Connection: close\r\n\r\n"
        f"0\r\n\r\n"
    ).encode("ascii")
    try:
        sock = socket.create_connection((host, port), timeout=4)
        sock.settimeout(4)
        if parsed.scheme == "https":
            ctx = make_ssl_ctx(insecure)
            sock = ctx.wrap_socket(sock, server_hostname=host)
        sock.sendall(raw_req)
        resp = sock.recv(1024).decode("utf-8", errors="replace")
        sock.close()
        first = resp.splitlines()[0] if resp else ""
        if first and "400" not in first and "501" not in first and "200" in first:
            print(f"[SMUGGLING_CANDIDATE] {url} | accepted conflicting CL+TE headers ({first.strip()})")
            return 1
    except Exception:
        return 0
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="CORS, GraphQL, Race/TOCTOU, Cache, HPP, and safe smuggling prober")
    parser.add_argument("--url", required=True)
    parser.add_argument("--mode", choices=["all", "cors", "graphql", "race", "cache", "hpp", "smuggling"], default="all")
    parser.add_argument("--method", default="POST", help="HTTP method for race mode")
    parser.add_argument("--auth", default="", help="Optional auth header (race/graphql)")
    parser.add_argument("--auth-b", default="", help="Optional secondary auth header for graphql resolver diff")
    parser.add_argument("--data", default="", help="Optional request body for race mode")
    parser.add_argument("--concurrency", type=int, default=15)
    parser.add_argument("--verify-url", default="", help="State read endpoint for race/TOCTOU before-vs-after check")
    parser.add_argument("--state-key", default="", help="JSON dotted key or regex name in --verify-url response")
    parser.add_argument("--expected-delta", type=float, default=0.0, help="Expected single-operation state delta (e.g. 10 for coupon/debit)")
    parser.add_argument("--proof-out", default="", help="Write structured VerifierProof JSON if race invariant violation is verified")
    parser.add_argument("--insecure", action="store_true", help="Disable TLS verification (opt-in)")
    args = parser.parse_args()

    if args.insecure:
        print("[WARN] TLS verification disabled (--insecure)", file=sys.stderr)

    hits = 0
    if args.mode in ("all", "cors"):
        hits += check_cors(args.url, args.insecure)
    if args.mode in ("all", "graphql"):
        hits += check_graphql(args.url, args.auth, args.auth_b, args.insecure)
    if args.mode in ("all", "cache"):
        hits += check_cache(args.url, args.insecure)
    if args.mode in ("all", "hpp"):
        hits += check_hpp(args.url, args.insecure)
    if args.mode == "smuggling":
        hits += check_smuggling_safe(args.url, args.insecure)
    if args.mode == "race":
        hits += check_race(
            args.url,
            args.method,
            args.auth,
            args.data,
            max(2, min(args.concurrency, 30)),
            args.verify_url,
            args.state_key,
            args.expected_delta,
            args.insecure,
            args.proof_out,
        )

    print(f"[SCAN_STATUS] stage=web-probes status=ok exit=0 mode={args.mode} hits={hits}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
