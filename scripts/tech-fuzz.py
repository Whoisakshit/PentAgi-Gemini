#!/usr/bin/env python3
"""
tech-fuzz: Tech-aware micro-fuzzer for Vulnix.

Probes high-signal endpoints tailored to detected technology stacks while
filtering soft-404 responses against a randomized baseline path.
Enforces TLS verification by default (--insecure opt-in), does not blindly
follow redirects, detects verbose error/stack-trace leaks, and emits
[TECH_HIT], [ERROR_LEAK], and [SCAN_STATUS] lines parsed by pkg/evidence.
"""

import argparse
import concurrent.futures
import re
import ssl
import sys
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
        "/.well-known/openid-configuration", "/.well-known/jwks.json",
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
    "flask": [
        "/console", "/openapi.json", "/static/", "/api/v1/health",
    ],
    "fastapi": [
        "/docs", "/redoc", "/openapi.json", "/api/v1/openapi.json",
    ],
    "node": [
        "/package.json", "/debug", "/api/config", "/api/debug", "/_status",
    ],
    "express": [
        "/api-docs", "/api-docs.json", "/healthz", "/graphql", "/debug/vars",
    ],
    "rails": [
        "/rails/info/properties", "/rails/info/routes", "/sidekiq", "/assets/",
    ],
    "php": [
        "/phpinfo.php", "/info.php", "/composer.json", "/config.php.bak",
    ],
    "aspnet": [
        "/swagger/v1/swagger.json", "/elmah.axd", "/trace.axd", "/web.config",
    ],
    "api-versions": [
        "/api/v1", "/api/v2", "/api/v3", "/v1/users", "/v2/users", "/internal/health",
    ],
    "wordpress": [
        "/wp-json/wp/v2/users", "/wp-login.php", "/xmlrpc.php", "/wp-content/debug.log",
    ],
    "nginx": [
        "/nginx_status", "/stub_status", "/status",
    ],
}

ERROR_SIGS = [
    ("python_traceback", re.compile(r"Traceback \(most recent call last\)|Werkzeug Debugger")),
    ("java_stacktrace", re.compile(r"at (?:org|com|java)\.[a-z0-9_.]+\([A-Za-z0-9_]+\.java:\d+\)|Whitelabel Error Page")),
    ("node_stacktrace", re.compile(r"\bat\s+\S+\s+\([^)]+\.(?:js|ts):\d+:\d+\)")),
    ("php_error", re.compile(r"(?:Fatal error|Warning|Notice):.*in\s+/\S+\.php\s+on\s+line\s+\d+")),
    ("sql_error", re.compile(r"(?:SQL syntax.*MySQL|ORA-\d{5}|psycopg2|SQLite3::|unterminated quoted string)")),
]


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def probe(url: str, insecure: bool = False, timeout: int = 6) -> Tuple[str, int, int, str]:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(url, headers={"User-Agent": "Vulnix-TechFuzz/2.0"})
    opener = urllib.request.build_opener(NoRedirectHandler(), urllib.request.HTTPSHandler(context=ctx))
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(65536)
            return url, resp.status, len(raw), raw.decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        raw = exc.read(65536) if hasattr(exc, "read") else b""
        return url, exc.code, len(raw), raw.decode("utf-8", errors="replace")
    except Exception:
        return url, 0, 0, ""


def main() -> int:
    parser = argparse.ArgumentParser(description="Tech-aware micro-fuzzer for high-signal endpoints")
    parser.add_argument("--url", required=True, help="Base target URL, e.g. https://target.local")
    parser.add_argument("--tech", default="common", help="Comma-separated stacks")
    parser.add_argument("--threads", type=int, default=10)
    parser.add_argument("--timeout", type=int, default=6)
    parser.add_argument("--insecure", action="store_true", help="Disable TLS verification (opt-in)")
    args = parser.parse_args()

    if args.insecure:
        print("[WARN] TLS verification disabled (--insecure)", file=sys.stderr)

    base = args.url.rstrip("/")
    stacks = [s.strip().lower() for s in args.tech.split(",") if s.strip()]
    for req_stack in ("common", "api-versions"):
        if req_stack not in stacks:
            stacks.append(req_stack)

    paths: List[str] = []
    seen = set()
    for stack in stacks:
        for p in MICRO_LISTS.get(stack, []):
            if p not in seen:
                seen.add(p)
                paths.append(p)

    # Baseline soft-404 calibration
    _, base_status, base_len, _ = probe(f"{base}/nonexistent-{uuid.uuid4().hex[:10]}", args.insecure, args.timeout)

    hits = 0
    leaks = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(args.threads, 25))) as pool:
        futures = [pool.submit(probe, f"{base}{p}", args.insecure, args.timeout) for p in paths]
        for fut in concurrent.futures.as_completed(futures):
            url, status, length, body = fut.result()
            if status in (200, 201, 204, 301, 302, 307, 401, 403, 500):
                if status == base_status and abs(length - base_len) <= 24:
                    continue
                if status != 500:
                    hits += 1
                    print(f"[TECH_HIT] {url} ({status}) ({length}B)")
                for sig_name, pattern in ERROR_SIGS:
                    if pattern.search(body):
                        leaks += 1
                        print(f"[ERROR_LEAK] {url} | status={status} signature={sig_name}")
                        break

    print(f"[SCAN_STATUS] stage=tech-fuzz status=ok exit=0 hits={hits} error_leaks={leaks} stacks={','.join(stacks)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
