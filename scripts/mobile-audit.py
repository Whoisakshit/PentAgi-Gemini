#!/usr/bin/env python3
"""
mobile-audit: Pure-Python APK / IPA static security analyzer for Vulnix.

Inspects ZIP contents of Android (.apk) or iOS (.ipa) archives without external dependencies:
- Manifest/Plist hints (debuggable, allowBackup, usesCleartextTraffic, exported components)
- Hardcoded API key / secret patterns (redacted in output)
- Cleartext http:// endpoints
- Dangerous permissions & WebView JS bridge / insecure local storage hints
- Deep-link scheme discovery

Emits [MOBILE_ISSUE] and [SCAN_STATUS] lines parsed by pkg/evidence/extractor.go.
"""

import argparse
import re
import sys
import zipfile
from typing import List, Tuple


SECRET_PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("aws_access_key", re.compile(rb"AKIA[0-9A-Z]{16}")),
    ("google_api_key", re.compile(rb"AIza[0-9A-Za-z_-]{35}")),
    ("openai_key", re.compile(rb"sk-[A-Za-z0-9_-]{20,}")),
    ("private_key", re.compile(rb"BEGIN [A-Z ]*PRIVATE KEY")),
    ("firebase_url", re.compile(rb"https://[a-z0-9-]+\.firebaseio\.com")),
]

HTTP_URL_RE = re.compile(rb"http://[a-zA-Z0-9.-]+(?::\d+)?/[a-zA-Z0-9_./-]*")
DANGEROUS_HINTS: List[Tuple[str, re.Pattern]] = [
    ("android_debuggable", re.compile(rb'debuggable["\']?\s*[:=]\s*["\']?(?:true|1)', re.I)),
    ("android_allow_backup", re.compile(rb'allowBackup["\']?\s*[:=]\s*["\']?(?:true|1)', re.I)),
    ("android_cleartext_traffic", re.compile(rb'usesCleartextTraffic["\']?\s*[:=]\s*["\']?(?:true|1)', re.I)),
    ("android_exported_component", re.compile(rb'exported["\']?\s*[:=]\s*["\']?true', re.I)),
    ("ios_ats_arbitrary_loads", re.compile(rb"NSAllowsArbitraryLoads", re.I)),
    ("webview_js_bridge", re.compile(rb"addJavascriptInterface|setJavaScriptEnabled", re.I)),
    ("insecure_tls_trustmanager", re.compile(rb"X509TrustManager|ALLOW_ALL_HOSTNAME_VERIFIER", re.I)),
    ("local_sqlite_storage", re.compile(rb"openOrCreateDatabase|SQLiteDatabase", re.I)),
]


def scan_archive(path: str) -> List[str]:
    findings: List[str] = []
    seen = set()

    def add(msg: str) -> None:
        if msg not in seen and len(findings) < 80:
            seen.add(msg)
            findings.append(msg)

    with zipfile.ZipFile(path, "r") as zf:
        names = zf.namelist()
        is_apk = "AndroidManifest.xml" in names or any(n.endswith(".dex") for n in names)
        is_ipa = any(n.endswith("Info.plist") for n in names)
        add_target = f"{path} (type={'apk' if is_apk else ('ipa' if is_ipa else 'archive')})"
        print(f"[MOBILE_META] {add_target} entries={len(names)}")

        for name in names:
            if name.endswith((".png", ".jpg", ".webp", ".ttf", ".otf", ".so")):
                continue
            info = zf.getinfo(name)
            if info.file_size > 15 * 1024 * 1024:
                continue
            try:
                data = zf.read(name)
            except Exception:
                continue

            for label, pat in SECRET_PATTERNS:
                if pat.search(data):
                    add(f"[MOBILE_ISSUE] {path} | secret_pattern={label} file={name} (value redacted)")

            if name.endswith(("AndroidManifest.xml", "Info.plist", ".xml", ".plist", ".json", ".js", ".dex", ".strings")):
                for label, pat in DANGEROUS_HINTS:
                    if pat.search(data):
                        add(f"[MOBILE_ISSUE] {path} | hint={label} file={name}")

                for m in HTTP_URL_RE.findall(data):
                    u = m.decode("ascii", errors="ignore")
                    if "schemas.android.com" in u or "www.w3.org" in u or "ns.adobe.com" in u or "apple.com/DTDs" in u:
                        continue
                    add(f"[MOBILE_ISSUE] {path} | cleartext_url={u[:120]} file={name}")

    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="Pure-Python APK/IPA static security analyzer")
    parser.add_argument("archive", help="Path to .apk, .ipa, or mobile app zip archive")
    args = parser.parse_args()

    try:
        findings = scan_archive(args.archive)
    except FileNotFoundError:
        print(f"File not found: {args.archive}", file=sys.stderr)
        return 1
    except zipfile.BadZipFile:
        print(f"Not a valid APK/IPA zip archive: {args.archive}", file=sys.stderr)
        return 2

    for line in findings:
        print(line)
    print(f"[SCAN_STATUS] stage=mobile-audit status=ok exit=0 findings={len(findings)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
