#!/usr/bin/env python3
"""
auth-diff: Multi-identity IDOR / BOLA, RBAC, CSRF, Mass-Assignment & Pagination prober.

Features:
- Multi-identity support (--auth-a, --auth-b, --admin-auth, or --identities JSON file).
- TLS verification ON by default (--insecure opt-in).
- NoRedirectHandler + --allowed-scope validation prevents off-scope redirect leaks.
- Structural JSON diffing & explicit owner-marker matching (--owner-marker-a / --owner-marker-b).
- ID swap (--id-swap old:new), pagination check (--pagination-check), CSRF replay (--csrf-check),
  and opt-in mass-assignment probe (--mass-assign --allow-write).
- Never prints [VERIFIED_*] stdout tags (R6); writes structured VerifierProof JSON via --proof-out
  when ownership-marker proof is unambiguously demonstrated.
- Redacts credentials/tokens from all printed output and proof artifacts.
"""

import argparse
import hashlib
import json
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple


SECRET_HDR_RE = re.compile(
    r"(?im)^((?:proxy-)?authorization|cookie|set-cookie|x-api-key|x-auth-token|x-csrf-token|x-xsrf-token)\s*:\s*.*$"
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


def parse_header_input(raw: str) -> Dict[str, str]:
    raw = (raw or "").strip()
    if not raw:
        return {}
    if raw.startswith("{"):
        try:
            obj = json.loads(raw)
            if isinstance(obj, dict):
                return {str(k).strip(): str(v).strip() for k, v in obj.items() if str(k).strip()}
        except Exception:
            pass
    headers: Dict[str, str] = {}
    for line in raw.replace("\\n", "\n").splitlines():
        line = line.strip()
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip()] = v.strip()
    return headers


def load_identities(args: argparse.Namespace) -> List[Dict[str, Any]]:
    identities: List[Dict[str, Any]] = []
    if args.identities:
        with open(args.identities, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, list):
            for entry in data:
                if isinstance(entry, dict) and entry.get("name"):
                    hdrs = entry.get("headers") or {}
                    if isinstance(hdrs, str):
                        hdrs = parse_header_input(hdrs)
                    identities.append({
                        "name": str(entry["name"]),
                        "role": str(entry.get("role", "user")),
                        "headers": hdrs,
                        "owner_marker": str(entry.get("owner_marker", "")),
                    })
    if args.auth_a:
        identities.insert(0, {
            "name": "user_a",
            "role": "user",
            "headers": parse_header_input(args.auth_a),
            "owner_marker": args.owner_marker_a or "",
        })
    if args.auth_b:
        identities.append({
            "name": "user_b",
            "role": "user",
            "headers": parse_header_input(args.auth_b),
            "owner_marker": args.owner_marker_b or "",
        })
    if args.admin_auth:
        identities.append({
            "name": "admin",
            "role": "admin",
            "headers": parse_header_input(args.admin_auth),
            "owner_marker": "",
        })
    return identities


def host_in_scope(url: str, allowed_scope: List[str]) -> bool:
    if not allowed_scope:
        return True
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").lower()
    if not host:
        return False
    for rule in allowed_scope:
        r = rule.strip().lower()
        if not r:
            continue
        if r.startswith("*."):
            suffix = r[1:]
            if host == r[2:] or host.endswith(suffix):
                return True
        elif host == r:
            return True
    return False


def make_ssl_ctx(insecure: bool) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def fetch(
    url: str,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    data: Optional[bytes] = None,
    insecure: bool = False,
    allowed_scope: Optional[List[str]] = None,
    timeout: int = 10,
) -> Dict[str, Any]:
    if allowed_scope and not host_in_scope(url, allowed_scope):
        return {"status": 0, "len": 0, "hash": "out_of_scope", "body": "", "headers": {}, "redirect": ""}

    req_headers = {"User-Agent": "Vulnix-AuthDiff/2.0"}
    if headers:
        req_headers.update(headers)
    if data is not None and "Content-Type" not in req_headers and "content-type" not in {k.lower() for k in req_headers}:
        req_headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=data, headers=req_headers, method=method.upper())
    opener = urllib.request.build_opener(
        NoRedirectHandler(),
        urllib.request.HTTPSHandler(context=make_ssl_ctx(insecure)),
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read()
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return {
                "status": resp.status,
                "len": len(raw),
                "hash": hashlib.sha256(raw).hexdigest()[:12],
                "body": raw.decode("utf-8", errors="replace"),
                "headers": hdrs,
                "redirect": "",
            }
    except urllib.error.HTTPError as exc:
        raw = exc.read() if hasattr(exc, "read") else b""
        hdrs = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
        loc = hdrs.get("location", "")
        if loc:
            resolved = urllib.parse.urljoin(url, loc)
            if allowed_scope and not host_in_scope(resolved, allowed_scope):
                print(f"[WARN] Blocked out-of-scope redirect target: {resolved}", file=sys.stderr)
        return {
            "status": exc.code,
            "len": len(raw),
            "hash": hashlib.sha256(raw).hexdigest()[:12],
            "body": raw.decode("utf-8", errors="replace"),
            "headers": hdrs,
            "redirect": loc,
        }
    except Exception as exc:
        return {"status": 0, "len": 0, "hash": "err", "body": str(exc), "headers": {}, "redirect": ""}


def json_keys(body: str) -> Optional[List[str]]:
    try:
        parsed = json.loads(body)
    except Exception:
        return None
    keys: List[str] = []

    def walk(obj: Any, prefix: str = "") -> None:
        if isinstance(obj, dict):
            for k in sorted(obj.keys()):
                path = f"{prefix}.{k}" if prefix else str(k)
                keys.append(path)
                walk(obj[k], path)
        elif isinstance(obj, list) and obj:
            walk(obj[0], f"{prefix}[]")

    walk(parsed)
    return keys[:120]


def structurally_similar(res_a: Dict[str, Any], res_b: Dict[str, Any]) -> Tuple[bool, str]:
    if res_a["status"] != res_b["status"]:
        if not (200 <= res_a["status"] < 300 and 200 <= res_b["status"] < 300):
            return False, "status_diff"
    if res_a["hash"] == res_b["hash"]:
        return True, "exact_hash"
    ka, kb = json_keys(res_a["body"]), json_keys(res_b["body"])
    if ka is not None and kb is not None:
        set_a, set_b = set(ka), set(kb)
        if not set_a and not set_b:
            return True, "empty_json"
        overlap = len(set_a & set_b) / max(1, len(set_a | set_b))
        if overlap >= 0.75:
            return True, f"json_schema_overlap={overlap:.2f}"
        return False, f"json_schema_diff={overlap:.2f}"
    if res_a["len"] > 0 and abs(res_a["len"] - res_b["len"]) <= max(32, int(res_a["len"] * 0.05)):
        return True, "body_len_close"
    return False, "body_diff"


def format_req_summary(method: str, url: str, headers: Dict[str, str], body: str = "") -> str:
    lines = [f"{method.upper()} {url}"]
    for k, v in headers.items():
        lines.append(f"{k}: {v}")
    if body:
        lines.append("")
        lines.append(body[:600])
    return redact("\n".join(lines))


def analyze_url(
    url: str,
    method: str,
    data_str: str,
    identities: List[Dict[str, Any]],
    insecure: bool,
    allowed_scope: List[str],
    id_swap: str,
    pagination_check: bool,
    csrf_check: bool,
    mass_assign: bool,
    allow_write: bool,
    timeout: int,
) -> List[Dict[str, Any]]:
    proofs: List[Dict[str, Any]] = []
    body_bytes = data_str.encode("utf-8") if data_str else None
    primary = identities[0]
    res_a = fetch(url, method, primary["headers"], body_bytes, insecure, allowed_scope, timeout)
    if res_a["status"] == 0:
        return proofs

    # 1. Unauthenticated differential
    res_u = fetch(url, method, None, body_bytes, insecure, allowed_scope, timeout)
    if 200 <= res_a["status"] < 300 and 200 <= res_u["status"] < 300:
        sim, reason = structurally_similar(res_a, res_u)
        marker_a = primary.get("owner_marker", "")
        marker_leak = bool(marker_a and marker_a in res_u["body"])
        if sim or marker_leak:
            detail = f"A={res_a['status']}({res_a['len']}B) Unauth={res_u['status']}({res_u['len']}B) match={reason}"
            if marker_leak:
                detail += " owner_marker_exposed=true"
            print(f"[UNAUTH_ACCESS] {url} | {detail}")
            if marker_leak:
                proofs.append({
                    "verifier": "auth-diff",
                    "category": "auth",
                    "verdict": "verified",
                    "title": f"Unauthenticated access exposes User A data on {url}",
                    "target": url,
                    "severity": "high",
                    "confidence": 0.96,
                    "summary": detail,
                    "request": format_req_summary(method, url, {}, data_str),
                    "response": redact(res_u["body"][:800]),
                    "baseline": f"Authenticated {res_a['status']} len={res_a['len']}",
                    "negative_control": f"Unauthenticated request returned owner marker ({reason})",
                    "proof_type": "state_diff_proof",
                    "exit_code": 0,
                })

    # 2. Cross-identity (horizontal IDOR/BOLA + vertical RBAC)
    target_url = url
    target_body = data_str
    if id_swap and ":" in id_swap:
        old_id, new_id = id_swap.split(":", 1)
        target_url = url.replace(old_id, new_id)
        target_body = data_str.replace(old_id, new_id)

    for other in identities[1:]:
        probe_bytes = target_body.encode("utf-8") if target_body else None
        res_b = fetch(target_url, method, other["headers"], probe_bytes, insecure, allowed_scope, timeout)
        if not (200 <= res_a["status"] < 300 and 200 <= res_b["status"] < 300):
            continue
        sim, reason = structurally_similar(res_a, res_b)
        marker_a = primary.get("owner_marker", "")
        marker_leak = bool(marker_a and marker_a in res_b["body"] and marker_a != other.get("owner_marker", ""))

        if primary.get("role") == "admin" and other.get("role") != "admin" and (sim or marker_leak):
            detail = f"Admin={res_a['status']}({res_a['len']}B) {other['name']}={res_b['status']}({res_b['len']}B) match={reason}"
            print(f"[VERTICAL_PRIVESC] {target_url} | {detail}")
            if marker_leak or res_a["hash"] == res_b["hash"]:
                proofs.append({
                    "verifier": "auth-diff",
                    "category": "auth",
                    "verdict": "verified" if marker_leak else "reproduced",
                    "title": f"Vertical privilege escalation on {target_url}",
                    "target": target_url,
                    "severity": "critical",
                    "confidence": 0.95 if marker_leak else 0.78,
                    "summary": detail,
                    "request": format_req_summary(method, target_url, other["headers"], target_body),
                    "response": redact(res_b["body"][:800]),
                    "baseline": f"Admin returned {res_a['status']} len={res_a['len']}",
                    "negative_control": f"Low-privilege identity '{other['name']}' matched admin response ({reason})",
                    "proof_type": "state_diff_proof",
                    "exit_code": 0,
                })
        elif sim or marker_leak:
            detail = f"{primary['name']}={res_a['status']}({res_a['len']}B) {other['name']}={res_b['status']}({res_b['len']}B) match={reason}"
            if marker_leak:
                detail += " owner_marker_exposed=true"
            print(f"[IDOR_CANDIDATE] {target_url} | {detail}")
            if marker_leak:
                proofs.append({
                    "verifier": "auth-diff",
                    "category": "idor",
                    "verdict": "verified",
                    "title": f"Cross-tenant IDOR/BOLA exposes {primary['name']} record to {other['name']}",
                    "target": target_url,
                    "severity": "high",
                    "confidence": 0.97,
                    "summary": detail,
                    "request": format_req_summary(method, target_url, other["headers"], target_body),
                    "response": redact(res_b["body"][:800]),
                    "baseline": f"{primary['name']} authorized {res_a['status']} len={res_a['len']} contains owner marker",
                    "negative_control": f"{other['name']} fetched {primary['name']} object and received owner marker",
                    "proof_type": "state_diff_proof",
                    "exit_code": 0,
                })

    # 3. Pagination excessive data exposure check
    if pagination_check and method.upper() == "GET":
        sep = "&" if "?" in url else "?"
        pg_url = f"{url}{sep}limit=1000&page=1"
        res_pg = fetch(pg_url, "GET", primary["headers"], None, insecure, allowed_scope, timeout)
        if 200 <= res_pg["status"] < 300 and res_pg["len"] > max(res_a["len"] * 2, res_a["len"] + 500):
            print(f"[PAGINATION_EXPOSURE] {pg_url} | base_len={res_a['len']}B high_limit_len={res_pg['len']}B")

    # 4. CSRF check on mutating methods with cookie auth
    if csrf_check and method.upper() in ("POST", "PUT", "PATCH", "DELETE"):
        cookie_only = {k: v for k, v in primary["headers"].items() if k.lower() == "cookie"}
        if cookie_only:
            csrf_hdrs = dict(cookie_only)
            csrf_hdrs["Origin"] = "https://evil.example"
            res_csrf = fetch(url, method, csrf_hdrs, body_bytes, insecure, allowed_scope, timeout)
            if 200 <= res_csrf["status"] < 300:
                print(f"[CSRF_MISSING] {url} | mutating {method.upper()} accepted without CSRF token and with cross-origin Origin (status={res_csrf['status']})")

    # 5. Opt-in non-destructive mass assignment check
    if mass_assign and allow_write and method.upper() in ("POST", "PUT", "PATCH") and data_str.strip().startswith("{"):
        try:
            obj = json.loads(data_str)
            if isinstance(obj, dict):
                mutated = dict(obj)
                mutated["role"] = "admin"
                mutated["isAdmin"] = True
                ma_bytes = json.dumps(mutated).encode("utf-8")
                res_ma = fetch(url, method, primary["headers"], ma_bytes, insecure, allowed_scope, timeout)
                if 200 <= res_ma["status"] < 300 and ('"admin"' in res_ma["body"].lower() or '"isadmin":true' in res_ma["body"].lower().replace(" ", "")):
                    if '"admin"' not in res_a["body"].lower():
                        print(f"[MASS_ASSIGN_CANDIDATE] {url} | server reflected elevated role/isAdmin after request mutation")
        except Exception:
            pass

    return proofs


def main() -> int:
    parser = argparse.ArgumentParser(description="Multi-identity IDOR / BOLA & Broken Access Control prober")
    parser.add_argument("--url", help="Single URL to probe")
    parser.add_argument("--urls", help="File containing URLs (one per line), or '-' for stdin")
    parser.add_argument("--auth-a", default="", help="Baseline authorized header(s), e.g. 'Authorization: Bearer <tok>'")
    parser.add_argument("--auth-b", default="", help="Secondary user header(s) for horizontal IDOR/BOLA")
    parser.add_argument("--admin-auth", default="", help="Admin header(s) for vertical RBAC checks")
    parser.add_argument("--identities", default="", help="JSON file describing [{name, role, headers, owner_marker}]")
    parser.add_argument("--owner-marker-a", default="", help="Private marker string owned by User A (proves cross-tenant leak)")
    parser.add_argument("--owner-marker-b", default="", help="Private marker string owned by User B")
    parser.add_argument("--method", default="GET", help="HTTP method (GET, POST, PUT, PATCH, DELETE)")
    parser.add_argument("--data", default="", help="Optional request body (JSON or form string)")
    parser.add_argument("--id-swap", default="", help="Optional old_id:new_id replacement when probing secondary identities")
    parser.add_argument("--pagination-check", action="store_true", help="Probe high limit=1000 pagination exposure")
    parser.add_argument("--csrf-check", action="store_true", help="Probe missing CSRF protection on mutating cookie-auth routes")
    parser.add_argument("--mass-assign", action="store_true", help="Probe role/isAdmin mass assignment (requires --allow-write)")
    parser.add_argument("--allow-write", action="store_true", help="Explicitly permit mutating mass-assignment test payloads")
    parser.add_argument("--allowed-scope", default="", help="Comma-separated allowed hosts/wildcards for redirect enforcement")
    parser.add_argument("--proof-out", default="", help="Write structured VerifierProof JSON when marker-verified proof is found")
    parser.add_argument("--timeout", type=int, default=10)
    parser.add_argument("--insecure", action="store_true", help="Disable TLS certificate verification (opt-in)")
    args = parser.parse_args()

    if args.insecure:
        print("[WARN] TLS verification disabled (--insecure)", file=sys.stderr)

    identities = load_identities(args)
    if not identities:
        print("At least one identity (--auth-a or --identities) is required.", file=sys.stderr)
        return 2

    urls: List[str] = []
    if args.url:
        urls.append(args.url.strip())
    if args.urls:
        lines = sys.stdin.read().splitlines() if args.urls == "-" else open(args.urls, encoding="utf-8").read().splitlines()
        urls.extend(line.strip() for line in lines if line.strip())

    if not urls:
        print("No URLs provided.", file=sys.stderr)
        return 2

    allowed_scope = [h.strip() for h in args.allowed_scope.split(",") if h.strip()]
    all_proofs: List[Dict[str, Any]] = []
    for url in urls[:100]:
        all_proofs.extend(
            analyze_url(
                url=url,
                method=args.method,
                data_str=args.data,
                identities=identities,
                insecure=args.insecure,
                allowed_scope=allowed_scope,
                id_swap=args.id_swap,
                pagination_check=args.pagination_check,
                csrf_check=args.csrf_check,
                mass_assign=args.mass_assign,
                allow_write=args.allow_write,
                timeout=args.timeout,
            )
        )

    if args.proof_out and all_proofs:
        payload = all_proofs[0] if len(all_proofs) == 1 else all_proofs
        with open(args.proof_out, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
        print(f"[PROOF_OUT] path={args.proof_out} count={len(all_proofs)}")

    print(f"[SCAN_STATUS] stage=auth-diff status=ok exit=0 urls={min(len(urls), 100)} proofs={len(all_proofs)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
