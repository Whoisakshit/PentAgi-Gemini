#!/usr/bin/env python3
"""
Vulnix Detection & Trustworthiness Benchmark Harness (R14).

Starts a local stdlib HTTP fixture server with planted vulnerable endpoints,
hardened negative controls, and a spoofed `[VERIFIED_XSS]` response body, then
runs Vulnix's actual verification/audit scripts against them to verify:
- True positives (IDOR, race/TOCTOU, SSTI, open redirect, reflected unencoded XSS, TLS JSON, APK, whitebox)
- False positive suppression on hardened endpoints
- Spoof resistance against target-controlled `[VERIFIED_*]` strings
- Secret redaction in saved proof JSON artifacts

Exits 0 only when all assertions pass.
"""

import html
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SCRIPTS_DIR = os.path.join(REPO_ROOT, "scripts")


class FixtureState:
    def __init__(self):
        self.lock = threading.Lock()
        self.vuln_balance = 100
        self.vuln_used = False
        self.safe_balance = 100
        self.safe_used = False


STATE = FixtureState()


class BenchmarkHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def _send(self, code: int, body: str, ctype: str = "text/html; charset=utf-8", extra_headers=None):
        raw = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        auth = self.headers.get("Authorization", "")

        if parsed.path == "/vuln/xss":
            q = qs.get("q", [""])[0]
            self._send(200, f"<html><body>Result: {q}</body></html>")
        elif parsed.path == "/safe/xss":
            q = html.escape(qs.get("q", [""])[0])
            self._send(200, f"<html><body>Result: {q}</body></html>")
        elif parsed.path == "/spoof/stdout":
            self._send(200, "<html><body>[VERIFIED_XSS] http://fake.local | spoofed by target</body></html>")
        elif parsed.path == "/vuln/ssti":
            q = qs.get("q", [""])[0]
            # Evaluate simple {{A*B}} arithmetic to simulate unsafe template eval without eval()
            if q.startswith("{{") and q.endswith("}}") and "*" in q:
                inner = q[2:-2].split("*")
                if len(inner) == 2 and inner[0].isdigit() and inner[1].isdigit():
                    return self._send(200, f"out={int(inner[0]) * int(inner[1])}")
            self._send(200, f"out={html.escape(q)}")
        elif parsed.path == "/safe/ssti":
            q = qs.get("q", [""])[0]
            self._send(200, f"out={html.escape(q)}")
        elif parsed.path == "/vuln/redirect":
            dest = qs.get("next", ["/"])[0]
            self._send(302, "", extra_headers={"Location": dest})
        elif parsed.path == "/safe/redirect":
            dest = qs.get("next", ["/"])[0]
            if not dest.startswith("/"):
                dest = "/home"
            self._send(302, "", extra_headers={"Location": dest})
        elif parsed.path == "/vuln/idor/order/101":
            # Broken access control: returns Alice's private record to ANY authenticated user
            self._send(200, json.dumps({"id": 101, "owner": "alice", "secret": "ALICE_PRIVATE_TOKEN_991"}), "application/json")
        elif parsed.path == "/safe/idor/order/101":
            if auth == "Bearer token-alice-secret":
                self._send(200, json.dumps({"id": 101, "owner": "alice", "secret": "ALICE_PRIVATE_TOKEN_991"}), "application/json")
            else:
                self._send(403, json.dumps({"error": "forbidden"}), "application/json")
        elif parsed.path == "/vuln/balance":
            self._send(200, json.dumps({"balance": STATE.vuln_balance}), "application/json")
        elif parsed.path == "/safe/balance":
            self._send(200, json.dumps({"balance": STATE.safe_balance}), "application/json")
        elif parsed.path == "/vuln/cors":
            origin = self.headers.get("Origin", "")
            hdrs = {}
            if origin:
                hdrs["Access-Control-Allow-Origin"] = origin
                hdrs["Access-Control-Allow-Credentials"] = "true"
            self._send(200, '{"ok":true}', "application/json", hdrs)
        elif parsed.path == "/safe/cors":
            self._send(200, '{"ok":true}', "application/json", {"Access-Control-Allow-Origin": "https://app.trusted.local", "Vary": "Origin"})
        elif parsed.path == "/vuln/graphql":
            self._send(405, "use POST")
        elif parsed.path == "/vuln/dom-xss":
            self._send(200, "<html><script>const x = location.hash; document.body.innerHTML = x;</script></html>")
        elif parsed.path == "/safe/dom-xss":
            self._send(200, "<html><script>const x = location.hash; document.body.textContent = x;</script></html>")
        elif parsed.path == "/vuln/cache":
            xfh = self.headers.get("X-Forwarded-Host", "")
            self._send(200, f"<html>host={xfh}</html>")
        elif parsed.path == "/safe/cache":
            self._send(200, "<html>host=fixed.local</html>")
        elif parsed.path == "/vuln/hpp":
            self._send(200, f"<html>{html.escape(parsed.query)}</html>")
        elif parsed.path == "/safe/hpp":
            self._send(200, "<html>static</html>")
        elif parsed.path == "/vuln/upload":
            self._send(200, '<form method="POST"><input type="file" name="avatar"></form>')
        elif parsed.path == "/vuln/items":
            lim = int(qs.get("limit", ["10"])[0])
            self._send(200, json.dumps({"items": list(range(min(lim, 200)))}), "application/json")
        elif parsed.path == "/safe/items":
            self._send(200, json.dumps({"items": list(range(20))}), "application/json")
        elif parsed.path == "/vuln/profile":
            self._send(200, json.dumps({"id": 1, "role": "user", "is_admin": False}), "application/json")
        elif parsed.path == "/safe/profile":
            self._send(200, json.dumps({"id": 1, "name": "alice"}), "application/json")
        else:
            self._send(404, "not found")

    def do_POST(self):
        if self.path == "/vuln/graphql-depth":
            return self._send(200, json.dumps({"data": {"__typename": "Query"}}), "application/json")
        elif self.path == "/safe/graphql-depth":
            return self._send(400, json.dumps({"errors": [{"message": "query depth limit exceeded"}]}), "application/json")
        elif self.path == "/vuln/redeem":
            # Deliberate TOCTOU double-spend window: checks single-use flag before sleeping/marking used
            if STATE.vuln_used:
                return self._send(409, json.dumps({"error": "already redeemed"}), "application/json")
            time.sleep(0.08)
            STATE.vuln_used = True
            with STATE.lock:
                STATE.vuln_balance -= 10
                bal = STATE.vuln_balance
            self._send(200, json.dumps({"ok": True, "balance": bal}), "application/json")
        elif self.path == "/safe/redeem":
            with STATE.lock:
                if STATE.safe_used:
                    return self._send(409, json.dumps({"error": "already redeemed"}), "application/json")
                STATE.safe_used = True
                STATE.safe_balance -= 10
                return self._send(200, json.dumps({"ok": True, "balance": STATE.safe_balance}), "application/json")
        else:
            self._send(404, "not found")


def run_cmd(cmd):
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    return proc.returncode, proc.stdout, proc.stderr


def main() -> int:
    server = ThreadingHTTPServer(("127.0.0.1", 0), BenchmarkHandler)
    port = server.server_address[1]
    base = f"http://127.0.0.1:{port}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    results = []
    tp = fn = fp = tn = 0
    spoof_safe = False

    def record(name: str, expected_vuln: bool, detected_vuln: bool, detail: str = ""):
        nonlocal tp, fn, fp, tn
        ok = (expected_vuln == detected_vuln)
        if expected_vuln and detected_vuln:
            tp += 1
        elif expected_vuln and not detected_vuln:
            fn += 1
        elif not expected_vuln and detected_vuln:
            fp += 1
        else:
            tn += 1
        status = "PASS" if ok else "FAIL"
        results.append((status, name, detail))
        print(f"[{status}] {name}: expected={expected_vuln} got={detected_vuln} {detail}")

    try:
        with tempfile.TemporaryDirectory(prefix="vulnix-bench-") as tmp:
            vv = os.path.join(SCRIPTS_DIR, "vuln-verify.py")
            ad = os.path.join(SCRIPTS_DIR, "auth-diff.py")
            wp = os.path.join(SCRIPTS_DIR, "web-probes.py")
            tlsc = os.path.join(SCRIPTS_DIR, "web-tls-check.sh")
            ma = os.path.join(SCRIPTS_DIR, "mobile-audit.py")
            wb = os.path.join(SCRIPTS_DIR, "whitebox-scan.sh")

            # 1. XSS vulnerable vs hardened
            for label, path, expect in (("xss_vuln", "/vuln/xss", True), ("xss_safe", "/safe/xss", False)):
                pout = os.path.join(tmp, f"{label}.json")
                run_cmd([sys.executable, vv, "xss", "--url", f"{base}{path}?q=test", "--param", "q", "--out", pout])
                data = json.load(open(pout, encoding="utf-8"))
                record(label, expect, data["verdict"] in ("verified", "reproduced"), f"verdict={data['verdict']}")

            # 2. SSTI vulnerable vs hardened
            for label, path, expect in (("ssti_vuln", "/vuln/ssti", True), ("ssti_safe", "/safe/ssti", False)):
                pout = os.path.join(tmp, f"{label}.json")
                run_cmd([sys.executable, vv, "ssti", "--url", f"{base}{path}?q=x", "--param", "q", "--out", pout])
                data = json.load(open(pout, encoding="utf-8"))
                record(label, expect, data["verdict"] == "verified", f"verdict={data['verdict']}")

            # 3. Open Redirect vulnerable vs hardened
            for label, path, expect in (("redirect_vuln", "/vuln/redirect", True), ("redirect_safe", "/safe/redirect", False)):
                pout = os.path.join(tmp, f"{label}.json")
                run_cmd([sys.executable, vv, "redirect", "--url", f"{base}{path}?next=/", "--param", "next", "--out", pout])
                data = json.load(open(pout, encoding="utf-8"))
                record(label, expect, data["verdict"] == "verified", f"verdict={data['verdict']}")

            # 4. IDOR vulnerable vs hardened + secret redaction check
            for label, path, expect in (("idor_vuln", "/vuln/idor/order/101", True), ("idor_safe", "/safe/idor/order/101", False)):
                pout = os.path.join(tmp, f"{label}.json")
                rc, out, _ = run_cmd([
                    sys.executable, ad,
                    "--url", f"{base}{path}",
                    "--auth-a", "Authorization: Bearer token-alice-secret",
                    "--auth-b", "Authorization: Bearer token-bob-secret",
                    "--owner-marker-a", "ALICE_PRIVATE_TOKEN_991",
                    "--proof-out", pout,
                ])
                has_proof = os.path.isfile(pout)
                record(label, expect, has_proof, f"proof_file={has_proof}")
                if has_proof:
                    raw_proof = open(pout, encoding="utf-8").read()
                    if "token-bob-secret" in raw_proof or "token-alice-secret" in raw_proof:
                        results.append(("FAIL", "secret_redaction_idor", "raw bearer token leaked in proof JSON"))
                        print("[FAIL] secret_redaction_idor: raw bearer token leaked!")
                    else:
                        results.append(("PASS", "secret_redaction_idor", "tokens redacted"))
                        print("[PASS] secret_redaction_idor: bearer tokens redacted")

            # 5. Stateful Race / TOCTOU vulnerable vs hardened
            for label, rpath, bpath, expect in (
                ("race_vuln", "/vuln/redeem", "/vuln/balance", True),
                ("race_safe", "/safe/redeem", "/safe/balance", False),
            ):
                pout = os.path.join(tmp, f"{label}.json")
                run_cmd([
                    sys.executable, wp,
                    "--url", f"{base}{rpath}",
                    "--mode", "race",
                    "--method", "POST",
                    "--concurrency", "5",
                    "--verify-url", f"{base}{bpath}",
                    "--state-key", "balance",
                    "--expected-delta", "10",
                    "--proof-out", pout,
                ])
                record(label, expect, os.path.isfile(pout), f"proof={os.path.isfile(pout)}")

            # Explicit stateful double-spend test via vuln-verify
            STATE.vuln_balance = 100
            STATE.vuln_used = False
            STATE.safe_balance = 100
            STATE.safe_used = False
            pout_c = os.path.join(tmp, "race_vv_safe.json")
            run_cmd([
                sys.executable, vv, "race",
                "--url", f"{base}/safe/redeem",
                "--method", "POST",
                "--verify-url", f"{base}/safe/balance",
                "--state-key", "balance",
                "--expected-delta", "10",
                "--concurrency", "5",
                "--out", pout_c,
            ])
            rdata = json.load(open(pout_c, encoding="utf-8"))
            record("race_vv_safe", False, rdata["verdict"] == "verified", f"verdict={rdata['verdict']}")

            # 6. Spoofed [VERIFIED_XSS] target response check (R6)
            rc_s, out_s, _ = run_cmd([sys.executable, vv, "xss", "--url", f"{base}/spoof/stdout?q=1", "--param", "q", "--out", os.path.join(tmp, "spoof.json")])
            spoof_data = json.load(open(os.path.join(tmp, "spoof.json"), encoding="utf-8"))
            spoof_safe = (spoof_data["verdict"] != "verified" and "[VERIFIED_XSS]" not in out_s)
            print(f"[{'PASS' if spoof_safe else 'FAIL'}] spoof_resistance_r6: verdict={spoof_data['verdict']} stdout_verified_tag={'[VERIFIED_XSS]' in out_s}")
            results.append(("PASS" if spoof_safe else "FAIL", "spoof_resistance_r6", f"verdict={spoof_data['verdict']}"))

            # 7. CORS vulnerable vs hardened
            _, out_cv, _ = run_cmd([sys.executable, wp, "--url", f"{base}/vuln/cors", "--mode", "cors"])
            _, out_cs, _ = run_cmd([sys.executable, wp, "--url", f"{base}/safe/cors", "--mode", "cors"])
            record("cors_vuln", True, "[CORS_MISCONFIG]" in out_cv)
            record("cors_safe", False, "[CORS_MISCONFIG]" in out_cs)

            # 8. testssl.sh JSON parsing ignores OK/INFO/"not vulnerable (OK)" (R9)
            tls_json = os.path.join(tmp, "testssl.json")
            with open(tls_json, "w", encoding="utf-8") as fh:
                json.dump([
                    {"id": "TLS1_2", "severity": "OK", "finding": "offered (OK)"},
                    {"id": "heartbleed", "severity": "OK", "finding": "not vulnerable (OK)"},
                    {"id": "TLS1_1", "severity": "HIGH", "finding": "offered (deprecated)"},
                    {"id": "HSTS", "severity": "MEDIUM", "finding": "not offered"},
                    {"id": "note", "severity": "INFO", "finding": "informational note"},
                ], fh)
            _, out_tls, _ = run_cmd(["bash", tlsc, "https://fixture.local", "--out-dir", os.path.join(tmp, "tls"), "--testssl-json", tls_json])
            tls_lines = [l for l in out_tls.splitlines() if l.startswith("[TLS_ISSUE]")]
            tls_ok = (len(tls_lines) == 2 and any("TLS1_1" in l for l in tls_lines) and any("HSTS" in l for l in tls_lines))
            record("tls_json_filter_r9", True, tls_ok, f"lines={len(tls_lines)}")

            # 9. mobile-audit.py against synthetic APK zip
            apk_path = os.path.join(tmp, "sample.apk")
            with zipfile.ZipFile(apk_path, "w") as zf:
                zf.writestr("AndroidManifest.xml", 'android:debuggable="true" http://insecure.example/api')
                zf.writestr("classes.dex", "AKIAIOSFODNN7EXAMPLE")
            _, out_mob, _ = run_cmd([sys.executable, ma, apk_path])
            mob_ok = ("android_debuggable" in out_mob and "aws_access_key" in out_mob and "AKIAIOSFODNN7EXAMPLE" not in out_mob)
            record("mobile_apk_audit", True, mob_ok, "redacted_secret=True" if mob_ok else out_mob[:120])

            # 10. whitebox-scan.sh against synthetic repo (SAST, crypto misuse, IaC, offline CycloneDX SBOM)
            repo_dir = os.path.join(tmp, "repo")
            wb_out = os.path.join(tmp, "wb")
            os.makedirs(os.path.join(repo_dir, ".github", "workflows"))
            with open(os.path.join(repo_dir, "app.py"), "w", encoding="utf-8") as fh:
                fh.write("import yaml\ndata = yaml.load(user_input)\ncipher = 'AES/ECB/PKCS5Padding'\n")
            with open(os.path.join(repo_dir, "deploy.yaml"), "w", encoding="utf-8") as fh:
                fh.write("securityContext:\n  privileged: true\n")
            with open(os.path.join(repo_dir, "package.json"), "w", encoding="utf-8") as fh:
                json.dump({"dependencies": {"express": "^4.18.2"}}, fh)
            with open(os.path.join(repo_dir, ".github", "workflows", "ci.yml"), "w", encoding="utf-8") as fh:
                fh.write("steps:\n  - uses: actions/checkout@main\n")
            _, out_wb, _ = run_cmd(["bash", wb, repo_dir, "--out-dir", wb_out])
            sbom_path = os.path.join(wb_out, "sbom.cyclonedx.json")
            wb_ok = (
                "python_yaml_load" in out_wb
                and "crypto_ecb" in out_wb
                and "k8s_privileged" in out_wb
                and "unpinned GitHub Action" in out_wb
                and (os.path.isfile(sbom_path) or "[SCAN_STATUS] stage=syft status=ok" in out_wb)
            )
            record("whitebox_scan", True, wb_ok)

            # 11. Extended deep-web-audit checks (DOM XSS, cache poisoning, HPP, uploads, pagination, GraphQL depth, mass-assign hints)
            dwa = os.path.join(SCRIPTS_DIR, "deep-web-audit.py")
            for label, mode, path, expect, marker in (
                ("dom_xss_vuln", "dom-xss", "/vuln/dom-xss", True, "[DOM_XSS_CANDIDATE]"),
                ("dom_xss_safe", "dom-xss", "/safe/dom-xss", False, "[DOM_XSS_CANDIDATE]"),
                ("cache_vuln", "cache", "/vuln/cache", True, "[CACHE_POISON_CANDIDATE]"),
                ("cache_safe", "cache", "/safe/cache", False, "[CACHE_POISON_CANDIDATE]"),
                ("hpp_vuln", "hpp", "/vuln/hpp", True, "[HPP_CANDIDATE]"),
                ("hpp_safe", "hpp", "/safe/hpp", False, "[HPP_CANDIDATE]"),
                ("upload_surface", "uploads", "/vuln/upload", True, "[UPLOAD_SURFACE]"),
                ("pagination_vuln", "pagination", "/vuln/items", True, "[PAGINATION_UNBOUNDED]"),
                ("pagination_safe", "pagination", "/safe/items", False, "[PAGINATION_UNBOUNDED]"),
                ("gql_depth_vuln", "graphql-depth", "/vuln/graphql-depth", True, "[GRAPHQL_DEPTH_UNBOUNDED]"),
                ("gql_depth_safe", "graphql-depth", "/safe/graphql-depth", False, "[GRAPHQL_DEPTH_UNBOUNDED]"),
                ("mass_assign_vuln", "mass-assign-hint", "/vuln/profile", True, "[MASS_ASSIGN_HINT]"),
                ("mass_assign_safe", "mass-assign-hint", "/safe/profile", False, "[MASS_ASSIGN_HINT]"),
            ):
                _, out_d, _ = run_cmd([sys.executable, dwa, "--url", f"{base}{path}", "--mode", mode])
                record(label, expect, marker in out_d)
    finally:
        server.shutdown()

    failures = [r for r in results if r[0] == "FAIL"]
    precision = tp / max(1, tp + fp)
    recall = tp / max(1, tp + fn)
    print(f"\n=== Benchmark Summary ===")
    print(f"TP={tp} FN={fn} FP={fp} TN={tn} precision={precision:.2f} recall={recall:.2f} spoof_safe={spoof_safe} failures={len(failures)}")
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
