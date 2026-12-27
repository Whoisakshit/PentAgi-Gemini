#!/usr/bin/env python3
"""
web-probes: Targeted CORS, GraphQL introspection/batching, and race-condition prober.

Emits `[CORS_MISCONFIG]`, `[GRAPHQL_EXPOSED]`, and `[RACE_CANDIDATE]` lines
auto-captured by pkg/evidence/extractor.go.
"""

import argparse
import concurrent.futures
import json
import ssl
import threading
import urllib.error
import urllib.request
from typing import Dict, Optional, Tuple


def make_ssl_ctx() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def send_req(
    url: str,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    body: Optional[bytes] = None,
    timeout: int = 8,
) -> Tuple[int, Dict[str, str], bytes]:
    req_headers = {"User-Agent": "PentAGI-WebProbes/1.0"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=body, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, context=make_ssl_ctx(), timeout=timeout) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read()
    except Exception:
        return 0, {}, b""


def check_cors(url: str) -> None:
    for origin in ("https://evil.example", "null"):
        status, hdrs, _ = send_req(url, "GET", {"Origin": origin})
        if status == 0:
            continue
        acao = hdrs.get("access-control-allow-origin", "")
        acac = hdrs.get("access-control-allow-credentials", "").lower()
        if acao == origin and acac == "true":
            print(f"[CORS_MISCONFIG] {url} | origin={origin} allow-credentials=true")


def check_graphql(base_url: str) -> None:
    candidates = [base_url] if "graphql" in base_url.lower() else [f"{base_url.rstrip('/')}/graphql", f"{base_url.rstrip('/')}/api/graphql"]
    introspection = json.dumps({"query": "{__schema{types{name}}}"}).encode("utf-8")
    batch = json.dumps([{"query": "{__typename}"}, {"query": "{__typename}"}]).encode("utf-8")

    for target in candidates:
        st, _, body = send_req(target, "POST", {"Content-Type": "application/json"}, introspection)
        if st == 200 and b"__schema" in body:
            print(f"[GRAPHQL_EXPOSED] {target} | introspection enabled")
        st_b, _, body_b = send_req(target, "POST", {"Content-Type": "application/json"}, batch)
        if st_b == 200 and body_b.count(b"__typename") >= 2:
            print(f"[GRAPHQL_EXPOSED] {target} | query batching enabled")


def check_race(url: str, method: str, auth_header: str, body_str: str, concurrency: int) -> None:
    headers: Dict[str, str] = {}
    if ":" in auth_header:
        k, v = auth_header.split(":", 1)
        headers[k.strip()] = v.strip()
    if body_str:
        headers.setdefault("Content-Type", "application/json")
    payload = body_str.encode("utf-8") if body_str else None

    barrier = threading.Barrier(concurrency)

    def worker() -> int:
        barrier.wait(timeout=5)
        st, _, _ = send_req(url, method, headers, payload)
        return st

    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
        statuses = list(pool.map(lambda _: worker(), range(concurrency)))

    ok_count = sum(1 for st in statuses if 200 <= st < 300)
    if ok_count > 1:
        print(f"[RACE_CANDIDATE] {url} | {ok_count}/{concurrency} concurrent {method} requests returned 2xx")


def main() -> int:
    parser = argparse.ArgumentParser(description="CORS, GraphQL, and Race-Condition Prober")
    parser.add_argument("--url", required=True)
    parser.add_argument("--mode", choices=["all", "cors", "graphql", "race"], default="all")
    parser.add_argument("--method", default="POST", help="HTTP method for race mode")
    parser.add_argument("--auth", default="", help="Optional auth header for race mode")
    parser.add_argument("--data", default="", help="Optional request body for race mode")
    parser.add_argument("--concurrency", type=int, default=15)
    args = parser.parse_args()

    if args.mode in ("all", "cors"):
        check_cors(args.url)
    if args.mode in ("all", "graphql"):
        check_graphql(args.url)
    if args.mode == "race":
        check_race(args.url, args.method, args.auth, args.data, max(2, min(args.concurrency, 30)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
