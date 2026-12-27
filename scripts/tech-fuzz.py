#!/usr/bin/env python3
"""
tech-fuzz: Tech-aware micro-fuzzer for PentAGI 2.0.

Probes high-signal endpoints tailored to the target technology stack while
filtering soft-404 responses against a randomized baseline path.
Emits `[TECH_HIT] <url> (<status>) (<len>B)` lines auto-parsed by pkg/evidence.
"""

import argparse
import concurrent.futures
import ssl
import urllib.error
import urllib.request
import uuid
from typing import Dict, List, Tuple

MICRO_LISTS: Dict[str, List[str]] = {
    "common": [
        "/.env", "/.git/HEAD", "/.git/config", "/robots.txt", "/sitemap.xml",
        "/swagger.json", "/swagger-ui.html", "/openapi.json", "/api-docs",
        "/graphql", "/api/graphql", "/api/health", "/health", "/metrics",
        "/admin", "/login", "/backup.zip", "/.well-known/security.txt",
    ],
    "spring": [
        "/actuator", "/actuator/health", "/actuator/env", "/actuator/beans",
        "/actuator/mappings", "/actuator/heapdump", "/v3/api-docs", "/v2/api-docs",
    ],
    "nextjs": [
        "/_next/static/", "/api/auth/session", "/api/auth/providers", "/api/trpc",
    ],
    "laravel": [
        "/_ignition/health-check", "/telescope", "/horizon", "/storage/logs/laravel.log",
    ],
    "django": [
        "/admin/login/", "/__debug__/", "/api/schema/", "/static/admin/",
    ],
    "wordpress": [
        "/wp-json/wp/v2/users", "/wp-login.php", "/xmlrpc.php", "/wp-content/debug.log",
    ],
    "nginx": [
        "/nginx_status", "/stub_status", "/status",
    ],
}


def probe(url: str, timeout: int = 6) -> Tuple[str, int, int]:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(url, headers={"User-Agent": "PentAGI-TechFuzz/1.0"})
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as resp:
            return url, resp.status, len(resp.read())
    except urllib.error.HTTPError as exc:
        return url, exc.code, len(exc.read())
    except Exception:
        return url, 0, 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Tech-aware micro-fuzzer for high-signal endpoints")
    parser.add_argument("--url", required=True, help="Base target URL, e.g. https://target.local")
    parser.add_argument("--tech", default="common", help="Comma-separated stacks: common,spring,nextjs,laravel,django,wordpress,nginx")
    parser.add_argument("--threads", type=int, default=10)
    args = parser.parse_args()

    base = args.url.rstrip("/")
    stacks = [s.strip().lower() for s in args.tech.split(",") if s.strip()]
    if "common" not in stacks:
        stacks.insert(0, "common")

    paths: List[str] = []
    seen = set()
    for stack in stacks:
        for p in MICRO_LISTS.get(stack, []):
            if p not in seen:
                seen.add(p)
                paths.append(p)

    # Baseline soft-404 calibration
    _, base_status, base_len = probe(f"{base}/nonexistent-{uuid.uuid4().hex[:10]}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.threads)) as pool:
        futures = [pool.submit(probe, f"{base}{p}") for p in paths]
        for fut in concurrent.futures.as_completed(futures):
            url, status, length = fut.result()
            if status in (200, 201, 204, 301, 302, 401, 403):
                if status == base_status and abs(length - base_len) <= 24:
                    continue
                print(f"[TECH_HIT] {url} ({status}) ({length}B)")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
