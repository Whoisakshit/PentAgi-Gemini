#!/usr/bin/env python3
"""
Single-command, low-RAM Playwright browser helper for PentAGI agents.
- Reuses the live noVNC Chromium (CDP 127.0.0.1:9222) if running so the user can watch live.
- Otherwise launches a lean temporary headless Chromium and guarantees clean shutdown (no zombies).
- Optional --ocr runs local Tesseract OCR on the captured screenshot with zero LLM image tokens.
"""
import argparse
import json
import os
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
    parser.add_argument("--post-wait-ms", type=int, default=2000, help="Extra wait after fill/click/enter in ms")
    parser.add_argument("--timeout", type=int, default=20000, help="Navigation/action timeout in ms")
    parser.add_argument("--fill", action="append", default=[], help="Fill field as CSS_SELECTOR=VALUE (repeatable)")
    parser.add_argument("--click", default="", help="Click CSS selector after filling fields")
    parser.add_argument("--press-enter", action="store_true", help="Press Enter on the last filled field")
    parser.add_argument("--cookies-in", default="", help="Load cookies from JSON file")
    parser.add_argument("--cookies-out", default="", help="Save cookies to JSON file")
    parser.add_argument("--cookies-header", action="store_true", help="Print Cookie header summary")
    parser.add_argument("--save-state", default="", help="Save Playwright storage_state JSON")
    parser.add_argument("--load-state", default="", help="Load Playwright storage_state JSON (headless mode)")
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
                ctx_kwargs = {
                    "ignore_https_errors": True,
                    "viewport": {"width": 1280, "height": 720},
                }
                if args.load_state and os.path.isfile(args.load_state):
                    ctx_kwargs["storage_state"] = args.load_state
                context = browser.new_context(**ctx_kwargs)
                page = context.new_page()

            if args.cookies_in and os.path.isfile(args.cookies_in):
                with open(args.cookies_in, "r", encoding="utf-8") as cf:
                    cookies = json.load(cf)
                if isinstance(cookies, list) and cookies:
                    context.add_cookies(cookies)

            def on_resp(resp):
                req = resp.request
                if (req.resource_type in ("xhr", "fetch") or req.method != "GET") and len(network_reqs) < 40:
                    network_reqs.append(f"{req.method} {resp.status} {req.url}")

            page.on("response", on_resp)
            resp = page.goto(args.url, wait_until="domcontentloaded", timeout=args.timeout)
            if args.wait_ms > 0:
                page.wait_for_timeout(args.wait_ms)

            did_action = False
            last_selector = ""
            for pair in args.fill:
                if "=" not in pair:
                    continue
                sel, val = pair.split("=", 1)
                sel = sel.strip()
                page.locator(sel).first.fill(val, timeout=args.timeout)
                last_selector = sel
                did_action = True

            if args.click:
                page.locator(args.click.strip()).first.click(timeout=args.timeout)
                did_action = True
            elif args.press_enter and last_selector:
                page.locator(last_selector).first.press("Enter", timeout=args.timeout)
                did_action = True

            if did_action and args.post_wait_ms > 0:
                try:
                    page.wait_for_load_state("domcontentloaded", timeout=min(args.timeout, 8000))
                except Exception:
                    pass
                page.wait_for_timeout(args.post_wait_ms)

            if args.cookies_out:
                cookies = context.cookies()
                with open(args.cookies_out, "w", encoding="utf-8") as cf:
                    json.dump(cookies, cf, indent=2)
                print(f"[COOKIES] saved={args.cookies_out} count={len(cookies)}")

            if args.save_state:
                context.storage_state(path=args.save_state)
                print(f"[STATE] saved={args.save_state}")

            status = resp.status if resp else 0
            title = page.title() or ""
            print(f"[BROWSER] status={status} url={page.url} title={title!r} live={reused_live}")

            if args.cookies_header:
                cookies = context.cookies()
                hdr = "; ".join(f"{c['name']}={c['value']}" for c in cookies if c.get("name"))
                print("=== COOKIE HEADER ===")
                print(f"Cookie: {hdr[: args.max_chars]}")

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
