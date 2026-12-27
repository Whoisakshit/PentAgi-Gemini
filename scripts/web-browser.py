#!/usr/bin/env python3
"""
Single-command, low-RAM Playwright browser helper for PentAGI agents.
- Reuses the live noVNC Chromium (CDP 127.0.0.1:9222) if running so the user can watch live.
- Otherwise launches a lean temporary headless Chromium and guarantees clean shutdown (no zombies).
- Optional --ocr runs local Tesseract OCR on the captured screenshot with zero LLM image tokens.
"""
import argparse
import json
import subprocess
import sys
import urllib.request

LOW_RAM_ARGS = [
    "--no-sandbox",
    "--disable-setuid-sandbox",
    "--disable-dev-shm-usage",
    "--disable-gpu",
    "--disable-extensions",
    "--disable-background-networking",
    "--mute-audio",
    "--renderer-process-limit=2",
    "--js-flags=--max-old-space-size=512",
]


def cdp_available(port: int) -> bool:
    try:
        urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version", timeout=1)
        return True
    except Exception:
        return False


def main() -> int:
    parser = argparse.ArgumentParser(description="Optimized Playwright browser tool for PentAGI")
    parser.add_argument("--url", required=True, help="Target URL to open")
    parser.add_argument("--wait-ms", type=int, default=1500, help="Extra wait after DOM load in ms")
    parser.add_argument("--timeout", type=int, default=20000, help="Navigation timeout in ms")
    parser.add_argument("--screenshot", default="", help="Save PNG screenshot to this path")
    parser.add_argument("--ocr", action="store_true", help="Run local Tesseract OCR on screenshot")
    parser.add_argument("--links", action="store_true", help="List unique discovered links (max 50)")
    parser.add_argument("--forms", action="store_true", help="List HTML forms and input fields")
    parser.add_argument("--eval", dest="eval_js", default="", help="Evaluate JavaScript expression")
    parser.add_argument("--max-chars", type=int, default=4000, help="Max text output chars")
    parser.add_argument("--cdp-port", type=int, default=9222, help="Live browser CDP port")
    args = parser.parse_args()

    from playwright.sync_api import sync_playwright

    reused_live = cdp_available(args.cdp_port)
    shot_path = args.screenshot or ("/tmp/web-browser-shot.png" if args.ocr else "")
    network_reqs = []

    with sync_playwright() as p:
        browser = None
        try:
            if reused_live:
                browser = p.chromium.connect_over_cdp(f"http://127.0.0.1:{args.cdp_port}")
                context = browser.contexts[0] if browser.contexts else browser.new_context(ignore_https_errors=True)
                page = context.pages[0] if context.pages else context.new_page()
            else:
                browser = p.chromium.launch(headless=True, args=LOW_RAM_ARGS)
                context = browser.new_context(
                    ignore_https_errors=True,
                    viewport={"width": 1280, "height": 720},
                )
                page = context.new_page()

            def on_req(req):
                if req.resource_type in ("xhr", "fetch") and len(network_reqs) < 30:
                    network_reqs.append(f"{req.method} {req.url}")

            page.on("request", on_req)
            resp = page.goto(args.url, wait_until="domcontentloaded", timeout=args.timeout)
            if args.wait_ms > 0:
                page.wait_for_timeout(args.wait_ms)

            status = resp.status if resp else 0
            title = page.title() or ""
            print(f"[BROWSER] status={status} url={page.url} title={title!r} live={reused_live}")

            if network_reqs:
                print("=== XHR/FETCH ===")
                for r in network_reqs:
                    print(r)

            if args.forms:
                forms = page.evaluate("""() => Array.from(document.forms).slice(0, 15).map(f => ({
                    action: f.action, method: (f.method || 'GET').toUpperCase(),
                    inputs: Array.from(f.querySelectorAll('input,select,textarea')).map(i => i.name || i.id || i.type)
                }))""")
                print("=== FORMS ===")
                print(json.dumps(forms, indent=2))

            if args.links:
                links = page.evaluate("""() => Array.from(new Set(
                    Array.from(document.querySelectorAll('a[href]')).map(a => a.href)
                )).slice(0, 50)""")
                print("=== LINKS ===")
                for link in links:
                    print(link)

            if args.eval_js:
                print("=== EVAL ===")
                print(json.dumps(page.evaluate(args.eval_js), default=str)[: args.max_chars])

            text = page.evaluate("() => (document.body && document.body.innerText) ? document.body.innerText.trim() : ''")
            if text:
                print("=== TEXT ===")
                print(text[: args.max_chars])

            if shot_path:
                page.screenshot(path=shot_path, full_page=False)
                print(f"[SCREENSHOT] saved={shot_path}")
                if args.ocr:
                    print("=== OCR ===")
                    out = subprocess.check_output(
                        ["ocr-read", shot_path, "--max-chars", str(args.max_chars)],
                        stderr=subprocess.DEVNULL,
                        timeout=30,
                    )
                    print(out.decode("utf-8", errors="replace").strip())
        finally:
            if browser is not None and not reused_live:
                try:
                    browser.close()
                except Exception:
                    pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
