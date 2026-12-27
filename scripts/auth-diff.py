#!/usr/bin/env python3
"""
auth-diff: Lightweight IDOR / BOLA & Broken Access Control differential prober.

Replays a list of URLs across User A (authorized baseline), User B (cross-tenant),
and Unauthenticated contexts, flagging potential access-control bypasses.
"""

import argparse
import hashlib
import ssl
import sys
import urllib.error
import urllib.request
from typing import Optional, Tuple


def parse_header(raw: str) -> Optional[Tuple[str, str]]:
    if not raw or ":" not in raw:
        return None
    k, v = raw.split(":", 1)
    return k.strip(), v.strip()


def fetch(url: str, method: str, header: Optional[Tuple[str, str]], timeout: int = 10) -> Tuple[int, int, str]:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    headers = {"User-Agent": "PentAGI-AuthDiff/1.0"}
    if header:
        headers[header[0]] = header[1]

    req = urllib.request.Request(url, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as resp:
            body = resp.read()
            return resp.status, len(body), hashlib.sha256(body).hexdigest()[:12]
    except urllib.error.HTTPError as exc:
        body = exc.read()
        return exc.code, len(body), hashlib.sha256(body).hexdigest()[:12]
    except Exception:
        return 0, 0, "err"


def main() -> int:
    parser = argparse.ArgumentParser(description="Replay URLs across auth contexts to detect IDOR / Broken Access Control")
    parser.add_argument("--url", help="Single URL to probe")
    parser.add_argument("--urls", help="File containing URLs (one per line), or '-' for stdin")
    parser.add_argument("--auth-a", required=True, help="Baseline authorized header, e.g. 'Authorization: Bearer <token>'")
    parser.add_argument("--auth-b", default="", help="Secondary user header for horizontal IDOR/BOLA testing")
    parser.add_argument("--method", default="GET", help="HTTP method (default: GET)")
    args = parser.parse_args()

    urls = []
    if args.url:
        urls.append(args.url.strip())
    if args.urls:
        lines = sys.stdin.read().splitlines() if args.urls == "-" else open(args.urls, encoding="utf-8").read().splitlines()
        urls.extend(line.strip() for line in lines if line.strip())

    if not urls:
        print("No URLs provided.", file=sys.stderr)
        return 2

    hdr_a = parse_header(args.auth_a)
    hdr_b = parse_header(args.auth_b)

    for url in urls[:100]:
        st_a, len_a, hash_a = fetch(url, args.method, hdr_a)
        st_u, len_u, hash_u = fetch(url, args.method, None)

        if 200 <= st_a < 300 and 200 <= st_u < 300 and (hash_u == hash_a or abs(len_a - len_u) <= 32):
            print(f"[UNAUTH_ACCESS] {url} | A={st_a}({len_a}B) Unauth={st_u}({len_u}B)")

        if hdr_b:
            st_b, len_b, hash_b = fetch(url, args.method, hdr_b)
            if 200 <= st_a < 300 and 200 <= st_b < 300 and (hash_b == hash_a or abs(len_a - len_b) <= 32):
                print(f"[IDOR_CANDIDATE] {url} | A={st_a}({len_a}B) B={st_b}({len_b}B)")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
