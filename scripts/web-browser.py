#!/usr/bin/env python3
"""
Hardened, low-RAM Playwright browser helper for Vulnix agents.
- Reuses live noVNC Chromium (CDP 127.0.0.1:9222) if running so the operator can watch live.
- Otherwise launches a lean temporary headless Chromium and guarantees clean shutdown.
- TLS verification ON by default (--insecure opt-in).
- Captures redacted XHR/fetch + WebSocket frames, dialog/console/pageerror events,
  cookie security flags (HttpOnly/Secure/SameSite), CSRF form checks, JS sink audit,
  expired-session detection with optional --reauth-cmd, and multi-identity contexts.
- Optional --har-out / --report-out JSON artifacts correlating OCR + DOM + network.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import urllib.request
from typing import Any, Dict, List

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

SECRET_HDR_RE = re.compile(
    r"(?i)^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token)$"
)
BEARER_RE = re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]+")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")


def redact_text(s: str) -> str:
    if not s:
        return ""
    out = BEARER_RE.sub(r"\1[REDACTED]", s)
    out = JWT_RE.sub("[REDACTED_JWT]", out)
    return out


def redact_headers(headers: Dict[str, str]) -> Dict[str, str]:
    clean: Dict[str, str] = {}
    for k, v in (headers or {}).items():
        if SECRET_HDR_RE.match(k.strip()):
            clean[k] = "[REDACTED]"
        else:
            clean[k] = redact_text(str(v))
    return clean


def cdp_available(port: int) -> bool:
    try:
        urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version", timeout=1)
        return True
    except Exception:
        return False


def audit_cookies(cookies: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    issues: List[Dict[str, Any]] = []
    for c in cookies:
        name = c.get("name", "")
        if not name:
            continue
        missing = []
        if not c.get("httpOnly"):
            missing.append("HttpOnly")
        if not c.get("secure"):
            missing.append("Secure")
        samesite = str(c.get("sameSite", "")).strip()
        if not samesite or samesite.lower() == "none":
            missing.append(f"SameSite={samesite or 'missing'}")
        if missing:
            issues.append({"name": name, "domain": c.get("domain", ""), "flags": missing})
    return issues


def is_session_expired(page_url: str, body_text: str, status: int) -> bool:
    if status in (401, 403):
        return True
    low_url = page_url.lower()
    if any(tok in low_url for tok in ("/login", "/signin", "/auth/login", "session_expired")):
        return True
    low_body = body_text.lower()
    if "session expired" in low_body or "please log in again" in low_body:
        return True
    return False


def run_dom_sink_audit(page) -> Dict[str, Any]:
    return page.evaluate("""() => {
        const sinks = [];
        const html = document.documentElement ? document.documentElement.outerHTML : '';
        const patterns = [
            ['innerHTML', /\\.innerHTML\\s*=/i],
            ['outerHTML', /\\.outerHTML\\s*=/i],
            ['document_write', /document\\.write\\s*\\(/i],
            ['eval', /\\beval\\s*\\(/i],
            ['dangerouslySetInnerHTML', /dangerouslySetInnerHTML/i],
            ['proto_pollution_hint', /(__proto__|constructor\\.prototype)/i],
            ['postMessage_listener', /addEventListener\\s*\\(\\s*['"]message['"]/i]
        ];
        for (const [name, re] of patterns) {
            if (re.test(html)) sinks.push(name);
        }
        const csrfMissingForms = [];
        for (const f of Array.from(document.forms)) {
            const method = (f.method || 'GET').toUpperCase();
            if (method === 'POST' || method === 'PUT' || method === 'DELETE') {
                const inputs = Array.from(f.querySelectorAll('input[type="hidden"]'))
                    .map(i => (i.name || i.id || '').toLowerCase());
                const hasCsrf = inputs.some(n => n.includes('csrf') || n.includes('xsrf') || n.includes('token'));
                if (!hasCsrf) {
                    csrfMissingForms.push(f.action || window.location.href);
                }
            }
        }
        return { sinks, csrfMissingForms };
    }""")


def main() -> int:
    parser = argparse.ArgumentParser(description="Hardened Playwright browser tool for Vulnix")
    parser.add_argument("--url", default="", help="Target URL to open (optional when reusing live page)")
    parser.add_argument("--profile", choices=["a", "b"], default="a", help="Live Browser profile: a (9222) or b (9223)")
    parser.add_argument("--wait-ms", type=int, default=1500)
    parser.add_argument("--post-wait-ms", type=int, default=2000)
    parser.add_argument("--timeout", type=int, default=20000)
    parser.add_argument("--fill", action="append", default=[], help="CSS_SELECTOR=VALUE (repeatable)")
    parser.add_argument("--click", default="", help="Click CSS selector after filling fields")
    parser.add_argument("--click-text", dest="click_text", default="", help="Click visible button/link by text")
    parser.add_argument("--scroll", default="", help="Scroll pixels (e.g. 600), 'bottom', or 'top'")
    parser.add_argument("--actions", default="", help="JSON array of navigation actions (goto/click/click_text/fill/press/select/scroll/wait_ms/wait_for)")
    parser.add_argument("--snapshot", action="store_true", help="Print compact numbered interactive element map")
    parser.add_argument("--press-enter", action="store_true")
    parser.add_argument("--cookies-in", default="")
    parser.add_argument("--cookies-out", default="")
    parser.add_argument("--cookies-header", action="store_true", help="Print redacted cookie names & flags")
    parser.add_argument("--save-state", default="")
    parser.add_argument("--load-state", default="")
    parser.add_argument("--state-a", default="", help="Optional isolated context A storage_state JSON")
    parser.add_argument("--state-b", default="", help="Optional isolated context B storage_state JSON")
    parser.add_argument("--reauth-cmd", default="", help="Optional shell command to refresh expired session state")
    parser.add_argument("--screenshot", default="")
    parser.add_argument("--ocr", action="store_true")
    parser.add_argument("--links", action="store_true")
    parser.add_argument("--forms", action="store_true")
    parser.add_argument("--audit", action="store_true", help="Audit cookie flags, CSRF forms, and DOM sinks")
    parser.add_argument("--eval", dest="eval_js", default="")
    parser.add_argument("--har-out", default="", help="Save redacted XHR/fetch + WebSocket capture JSON")
    parser.add_argument("--report-out", default="", help="Save correlated JSON report (DOM + OCR + network + audit)")
    parser.add_argument("--max-chars", type=int, default=4000)
    parser.add_argument("--cdp-port", type=int, default=0, help="Override CDP port (default: 9222 for profile a, 9223 for b)")
    parser.add_argument("--insecure", action="store_true", help="Disable TLS certificate verification (opt-in)")
    args = parser.parse_args()

    if args.cdp_port <= 0:
        args.cdp_port = 9223 if args.profile == "b" else 9222

    if args.insecure:
        print("[WARN] TLS verification disabled (--insecure)", file=sys.stderr)

    from playwright.sync_api import sync_playwright

    reused_live = cdp_available(args.cdp_port) and not (args.state_a or args.state_b)
    shot_path = args.screenshot or ("/tmp/web-browser-shot.png" if args.ocr else "")
    network_reqs: List[Dict[str, Any]] = []
    ws_events: List[Dict[str, Any]] = []
    dialogs: List[str] = []
    console_msgs: List[str] = []
    page_errors: List[str] = []
    report: Dict[str, Any] = {"url": args.url, "live": reused_live}

    with sync_playwright() as p:
        browser = None
        try:
            if reused_live:
                browser = p.chromium.connect_over_cdp(f"http://127.0.0.1:{args.cdp_port}")
                context = browser.contexts[0] if browser.contexts else browser.new_context(ignore_https_errors=args.insecure)
                page = context.pages[0] if context.pages else context.new_page()
            else:
                browser = p.chromium.launch(headless=True, args=LOW_RAM_ARGS)
                ctx_kwargs: Dict[str, Any] = {
                    "ignore_https_errors": args.insecure,
                    "viewport": {"width": 1280, "height": 720},
                }
                load_path = args.state_a or args.load_state
                if load_path and os.path.isfile(load_path):
                    ctx_kwargs["storage_state"] = load_path
                context = browser.new_context(**ctx_kwargs)
                page = context.new_page()

            if args.cookies_in and os.path.isfile(args.cookies_in):
                with open(args.cookies_in, "r", encoding="utf-8") as cf:
                    cookies = json.load(cf)
                if isinstance(cookies, list) and cookies:
                    context.add_cookies(cookies)

            def on_resp(resp):
                req = resp.request
                if (req.resource_type in ("xhr", "fetch", "websocket") or req.method != "GET") and len(network_reqs) < 80:
                    network_reqs.append({
                        "method": req.method,
                        "status": resp.status,
                        "url": redact_text(req.url),
                        "type": req.resource_type,
                        "req_headers": redact_headers(req.headers),
                        "resp_headers": redact_headers(resp.headers),
                    })

            def on_ws(ws):
                if len(ws_events) < 30:
                    ws_events.append({"event": "open", "url": redact_text(ws.url)})
                ws.on("framesent", lambda payload: len(ws_events) < 60 and ws_events.append({"event": "sent", "payload": redact_text(str(payload)[:240])}))
                ws.on("framereceived", lambda payload: len(ws_events) < 60 and ws_events.append({"event": "recv", "payload": redact_text(str(payload)[:240])}))

            page.on("response", on_resp)
            page.on("websocket", on_ws)
            page.on("dialog", lambda d: (dialogs.append(f"{d.type}: {redact_text(d.message)}"), d.dismiss()))
            page.on("console", lambda m: len(console_msgs) < 40 and console_msgs.append(f"[{m.type}] {redact_text(m.text[:240])}"))
            page.on("pageerror", lambda err: len(page_errors) < 20 and page_errors.append(redact_text(str(err)[:300])))

            resp = None
            if args.url:
                resp = page.goto(args.url, wait_until="domcontentloaded", timeout=args.timeout)
                if args.wait_ms > 0:
                    page.wait_for_timeout(args.wait_ms)
            elif not reused_live:
                raise SystemExit("--url is required when Live Browser CDP is not running")

            status = resp.status if resp else 0
            body_text = page.evaluate("() => (document.body && document.body.innerText) ? document.body.innerText.trim() : ''")
            if args.reauth_cmd and args.url and is_session_expired(page.url, body_text, status):
                print("[SESSION] Expired session detected; running --reauth-cmd", file=sys.stderr)
                subprocess.run(args.reauth_cmd, shell=True, timeout=60, check=False)
                if args.load_state and os.path.isfile(args.load_state):
                    context.close()
                    context = browser.new_context(
                        ignore_https_errors=args.insecure,
                        viewport={"width": 1280, "height": 720},
                        storage_state=args.load_state,
                    )
                    page = context.new_page()
                    resp = page.goto(args.url, wait_until="domcontentloaded", timeout=args.timeout)
                    status = resp.status if resp else 0
                    body_text = page.evaluate("() => (document.body && document.body.innerText) ? document.body.innerText.trim() : ''")

            did_action = False
            last_selector = ""

            if args.actions:
                steps = json.loads(args.actions)
                if not isinstance(steps, list):
                    raise SystemExit("--actions must be a JSON array")
                for idx, step in enumerate(steps[:20], 1):
                    if not isinstance(step, dict):
                        continue
                    if "goto" in step:
                        page.goto(str(step["goto"]), wait_until="domcontentloaded", timeout=args.timeout)
                    elif "fill" in step:
                        page.locator(str(step["fill"])).first.fill(str(step.get("value", "")), timeout=args.timeout)
                        last_selector = str(step["fill"])
                    elif "click" in step:
                        page.locator(str(step["click"])).first.click(timeout=args.timeout)
                    elif "click_text" in step:
                        page.get_by_text(str(step["click_text"]), exact=False).first.click(timeout=args.timeout)
                    elif "select" in step:
                        page.locator(str(step["select"])).first.select_option(str(step.get("value", "")), timeout=args.timeout)
                    elif "press" in step:
                        target_sel = str(step.get("selector", last_selector))
                        if target_sel:
                            page.locator(target_sel).first.press(str(step["press"]), timeout=args.timeout)
                        else:
                            page.keyboard.press(str(step["press"]))
                    elif "scroll" in step:
                        sc = str(step["scroll"]).lower()
                        if sc == "bottom":
                            page.evaluate("() => window.scrollTo(0, document.body.scrollHeight)")
                        elif sc == "top":
                            page.evaluate("() => window.scrollTo(0, 0)")
                        else:
                            page.evaluate(f"() => window.scrollBy(0, {int(step['scroll'])})")
                    elif "wait_for" in step:
                        page.locator(str(step["wait_for"])).first.wait_for(timeout=args.timeout)
                    elif "wait_ms" in step:
                        page.wait_for_timeout(min(int(step["wait_ms"]), 10000))
                    print(f"[ACTION {idx}] done: {list(step.keys())}")
                    did_action = True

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
            elif args.click_text:
                page.get_by_text(args.click_text.strip(), exact=False).first.click(timeout=args.timeout)
                did_action = True
            elif args.press_enter and last_selector:
                page.locator(last_selector).first.press("Enter", timeout=args.timeout)
                did_action = True

            if args.scroll:
                sc = args.scroll.strip().lower()
                if sc == "bottom":
                    page.evaluate("() => window.scrollTo(0, document.body.scrollHeight)")
                elif sc == "top":
                    page.evaluate("() => window.scrollTo(0, 0)")
                else:
                    page.evaluate(f"() => window.scrollBy(0, {int(sc)})")
                did_action = True

            if did_action and args.post_wait_ms > 0:
                try:
                    page.wait_for_load_state("domcontentloaded", timeout=min(args.timeout, 8000))
                except Exception:
                    pass
                page.wait_for_timeout(args.post_wait_ms)
                body_text = page.evaluate("() => (document.body && document.body.innerText) ? document.body.innerText.trim() : ''")

            if args.snapshot:
                elems = page.evaluate("""() => {
                    const out = [];
                    const els = document.querySelectorAll('a[href], button, input, select, textarea, [role="button"]');
                    for (const el of Array.from(els).slice(0, 60)) {
                        const rect = el.getBoundingClientRect();
                        if (rect.width === 0 && rect.height === 0) continue;
                        const tag = el.tagName.toLowerCase();
                        const text = (el.innerText || el.value || el.getAttribute('aria-label') || el.getAttribute('placeholder') || '').replace(/\\s+/g, ' ').trim().slice(0, 60);
                        const name = el.getAttribute('name') || el.id || '';
                        const type = el.getAttribute('type') || '';
                        const href = tag === 'a' ? (el.getAttribute('href') || '').slice(0, 80) : '';
                        out.push({ tag, type, name, text, href });
                    }
                    return out;
                }""")
                print("=== INTERACTIVE SNAPSHOT ===")
                for i, el in enumerate(elems, 1):
                    parts = [f"[{i}] <{el['tag']}>"]
                    if el.get("type"):
                        parts.append(f"type={el['type']}")
                    if el.get("name"):
                        parts.append(f"name={el['name']}")
                    if el.get("text"):
                        parts.append(f"text={el['text']!r}")
                    if el.get("href"):
                        parts.append(f"href={el['href']}")
                    print(" ".join(parts))

            if args.cookies_out:
                cookies = context.cookies()
                with open(args.cookies_out, "w", encoding="utf-8") as cf:
                    json.dump(cookies, cf, indent=2)
                try:
                    os.chmod(args.cookies_out, 0o600)
                except OSError:
                    pass
                print(f"[COOKIES] saved={args.cookies_out} count={len(cookies)} (mode 0600)")

            if args.save_state:
                context.storage_state(path=args.save_state)
                try:
                    os.chmod(args.save_state, 0o600)
                except OSError:
                    pass
                print(f"[STATE] saved={args.save_state} (mode 0600)")

            title = page.title() or ""
            print(f"[BROWSER] status={status} url={redact_text(page.url)} title={title!r} live={reused_live}")
            report.update({"status": status, "final_url": redact_text(page.url), "title": title})

            cookies = context.cookies()
            cookie_issues = audit_cookies(cookies)
            report["cookie_issues"] = cookie_issues
            if args.cookies_header:
                names = [c.get("name", "") for c in cookies if c.get("name")]
                print(f"=== COOKIES (VALUES REDACTED) ===\n{', '.join(names) or '(none)'}")

            if args.audit:
                sink_audit = run_dom_sink_audit(page)
                report["dom_audit"] = sink_audit
                for ci in cookie_issues:
                    print(f"[SESSION_ISSUE] {page.url} | cookie={ci['name']} missing={','.join(ci['flags'])}")
                for fm in sink_audit.get("csrfMissingForms", []):
                    print(f"[CSRF_MISSING] {fm} | state-changing HTML form lacks hidden CSRF token field")
                if sink_audit.get("sinks"):
                    print(f"=== DOM SINKS ===\n{', '.join(sink_audit['sinks'])}")

            if dialogs:
                print("=== DIALOGS ===")
                for d in dialogs:
                    print(d)
                report["dialogs"] = dialogs
            if page_errors:
                print("=== PAGE ERRORS ===")
                for pe in page_errors:
                    print(pe)
                report["page_errors"] = page_errors
            if console_msgs:
                report["console"] = console_msgs
            if network_reqs:
                print("=== XHR/FETCH ===")
                for r in network_reqs[:40]:
                    print(f"{r['method']} {r['status']} {r['url']}")
                report["network"] = network_reqs
            if ws_events:
                print(f"=== WEBSOCKETS ({len(ws_events)} events) ===")
                for ev in ws_events[:10]:
                    print(json.dumps(ev))
                report["websockets"] = ws_events

            if args.forms:
                forms = page.evaluate("""() => Array.from(document.forms).slice(0, 15).map(f => ({
                    action: f.action, method: (f.method || 'GET').toUpperCase(),
                    inputs: Array.from(f.querySelectorAll('input,select,textarea')).map(i => i.name || i.id || i.type)
                }))""")
                print("=== FORMS ===")
                print(json.dumps(forms, indent=2))
                report["forms"] = forms

            if args.links:
                links = page.evaluate("""() => Array.from(new Set(
                    Array.from(document.querySelectorAll('a[href]')).map(a => a.href)
                )).slice(0, 50)""")
                print("=== LINKS ===")
                for link in links:
                    print(redact_text(link))
                report["links"] = [redact_text(l) for l in links]

            if args.eval_js:
                val = json.dumps(page.evaluate(args.eval_js), default=str)[: args.max_chars]
                print("=== EVAL ===")
                print(redact_text(val))

            # Optional isolated secondary context comparison (state-b)
            if args.state_b and os.path.isfile(args.state_b):
                ctx_b = browser.new_context(
                    ignore_https_errors=args.insecure,
                    viewport={"width": 1280, "height": 720},
                    storage_state=args.state_b,
                )
                try:
                    page_b = ctx_b.new_page()
                    rb = page_b.goto(args.url, wait_until="domcontentloaded", timeout=args.timeout)
                    page_b.wait_for_timeout(max(500, args.wait_ms))
                    text_b = page_b.evaluate("() => (document.body && document.body.innerText) ? document.body.innerText.trim() : ''")
                    report["context_b"] = {
                        "status": rb.status if rb else 0,
                        "url": redact_text(page_b.url),
                        "text_len": len(text_b),
                    }
                    print(f"[CONTEXT_B] status={rb.status if rb else 0} url={redact_text(page_b.url)} text_len={len(text_b)}")
                finally:
                    ctx_b.close()

            if body_text:
                print("=== TEXT ===")
                print(redact_text(body_text[: args.max_chars]))
                report["text_excerpt"] = redact_text(body_text[: args.max_chars])

            if shot_path:
                page.screenshot(path=shot_path, full_page=False)
                print(f"[SCREENSHOT] saved={shot_path}")
                report["screenshot"] = shot_path
                if args.ocr:
                    print("=== OCR ===")
                    out = subprocess.check_output(
                        ["ocr-read", shot_path, "--max-chars", str(args.max_chars)],
                        stderr=subprocess.DEVNULL,
                        timeout=30,
                    )
                    ocr_text = redact_text(out.decode("utf-8", errors="replace").strip())
                    print(ocr_text)
                    report["ocr"] = ocr_text

            if args.har_out:
                with open(args.har_out, "w", encoding="utf-8") as hf:
                    json.dump({"network": network_reqs, "websockets": ws_events}, hf, indent=2)
                print(f"[HAR] saved={args.har_out}")

            if args.report_out:
                with open(args.report_out, "w", encoding="utf-8") as rf:
                    json.dump(report, rf, indent=2)
                print(f"[REPORT] saved={args.report_out}")
        finally:
            if browser is not None and not reused_live:
                try:
                    browser.close()
                except Exception:
                    pass

    print("[SCAN_STATUS] stage=web-browser status=ok exit=0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
