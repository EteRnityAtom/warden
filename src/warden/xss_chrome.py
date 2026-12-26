"""Confirm XSS with a real headless Chrome popup instead of a reflection guess.

The scanner sends one unique canary per parameter, reads the served HTML to
decide which context the value lands in, and then tries the payloads that
PortSwigger publishes for that context. A payload counts only when Chrome
opens a JavaScript dialog whose text carries this run's token. A page that
merely contains the payload is not reported.

Every request is bounded: one browser, one page per payload, third-party
requests aborted and same-origin navigation only. ``--proxy`` sends the
browser and the canary fetch through Warden's shared HTTP meter.

Output is one JSON record per confirmed parameter on stdout, so Warden's
normal scope gate and candidate store stay the only path into a workspace.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import sys
import threading
import time
from html import escape as html_escape
from importlib.util import find_spec
from pathlib import Path
from urllib.parse import parse_qsl, quote, urljoin, urlsplit, urlunsplit

DEFAULT_TIMEOUT = 0
PAYLOAD_FILE = Path(__file__).with_name("data") / "xss_payloads.json"
CONTEXTS = ("html", "attr_dq", "attr_sq", "attr_unquoted", "js_dq", "js_sq",
            "js_template", "js_code", "comment", "url_attr")
# A control that submits the form is not an injectable field.
FORM_SKIP_TYPES = frozenset({"submit", "button", "image", "reset", "file"})


def new_token() -> str:
    return "WX" + secrets.token_hex(4).upper()


def browser_status() -> str:
    """Empty when Playwright and a Chromium build are both present.

    Readiness calls this from inside the daemon's event loop, and Playwright's
    sync API refuses to start there, so the probe runs in its own thread.
    """
    try:
        available = find_spec("playwright.sync_api") is not None
    except (ImportError, ValueError):
        available = False
    if not available:
        return ("playwright is not installed; pip install playwright and run "
                "playwright install chromium")
    answer: list[str] = []

    def run():
        try:
            from playwright.sync_api import sync_playwright

            with sync_playwright() as playwright:
                path = playwright.chromium.executable_path
        except Exception as exc:  # noqa: BLE001 - any launch gap is the same answer
            answer.append(f"Chromium check failed: {type(exc).__name__}")
            return
        if not path or not Path(path).is_file():
            answer.append("Chromium is not installed; run playwright install chromium")
        else:
            answer.append("")

    thread = threading.Thread(target=run, name="xss-browser-check", daemon=True)
    thread.start()
    thread.join(120)
    return answer[0] if answer else "Chromium check timed out"


def load_payloads(path: str | None = None) -> dict[str, list[dict]]:
    source = Path(path) if path else PAYLOAD_FILE
    try:
        document = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise SystemExit(f"xss-chrome: cannot read payload file {source}: {exc}") from exc
    contexts = document.get("contexts")
    if not isinstance(contexts, dict):
        raise SystemExit("xss-chrome: payload file has no contexts object")
    library = {}
    for name, entries in contexts.items():
        if name not in CONTEXTS or not isinstance(entries, list):
            continue
        rows = [{"payload": entry["payload"],
                 "source": str(entry.get("source", ""))[:300]}
                for entry in entries
                if isinstance(entry, dict) and isinstance(entry.get("payload"), str)]
        if rows:
            library[name] = rows
    if not library:
        raise SystemExit("xss-chrome: payload file has no usable entries")
    return library


def _script_open(text: str) -> int:
    """End index of the last unclosed <script> in ``text``, or -1."""
    last_open = last_close = -1
    for match in re.finditer(r"<script\b|</script\s*>", text, re.IGNORECASE):
        if match.group(0).startswith("</"):
            last_close = match.end()
        else:
            last_open = match.end()
    return last_open if last_open > last_close else -1


def _open_quote(text: str) -> str:
    """Quote character of the string literal still open at the end, or ""."""
    state = ""
    index = 0
    while index < len(text):
        char = text[index]
        if char == "\\":
            index += 2
            continue
        if state and char == state:
            state = ""
        elif not state and char in "\"'`":
            state = char
        index += 1
    return state


def classify(body: str, canary: str) -> tuple[str, str]:
    """Name the context the canary landed in and return a short snippet."""
    index = body.find(canary)
    if index < 0:
        return "absent", ""
    snippet = body[max(0, index - 100):index + len(canary) + 100]
    before = body[:index]
    script = _script_open(before)
    if script >= 0:
        return {"\"": "js_dq", "'": "js_sq", "`": "js_template"}.get(
            _open_quote(before[script:]), "js_code"), snippet
    if before.rfind("<!--") > before.rfind("-->"):
        return "comment", snippet
    if before.rfind("<") > before.rfind(">"):
        markup = before[before.rfind("<"):]
        attribute = markup.rfind("=")
        if attribute < 0:
            return "attr_unquoted", snippet
        value = markup[attribute + 1:].lstrip()
        if re.search(r"(?:href|src|action|formaction)\s*=", markup, re.IGNORECASE):
            return "url_attr", snippet
        return {"\"": "attr_dq", "'": "attr_sq"}.get(value[:1], "attr_unquoted"), snippet
    return "html", snippet


def payloads_for(context: str, library: dict[str, list[dict]]) -> list[dict]:
    """Ordered payloads for a context; an unknown context falls back to HTML."""
    chosen = list(library.get(context, []))
    seen = {entry["payload"] for entry in chosen}
    for entry in library.get("html", []):
        if entry["payload"] not in seen:
            chosen.append(entry)
            seen.add(entry["payload"])
    return chosen


def encodings(context: str, payload: str) -> list[tuple[str, str]]:
    """Payload variants with the same action and a different encoding.

    A JS unicode escape keeps the identifier readable to the engine and hides
    it from a naive text filter; the record names the variant that fired.
    """
    variants = [("raw", payload)]
    # Only JavaScript parses \u0061lert as the identifier alert; in markup the
    # escape stays literal text and never runs.
    if context in {"js_dq", "js_sq", "js_template", "js_code"} and "alert(" in payload:
        variants.append(("js_unicode", payload.replace("alert(", "\\u0061lert(")))
    return variants


def with_param(url: str, name: str, value: str, double: bool) -> str:
    parts = urlsplit(url)
    pairs = [(key, item) for key, item in parse_qsl(parts.query, keep_blank_values=True)
             if key != name]
    pairs.append((name, value))
    encoded = quote(value, safe="")
    if double:
        encoded = quote(encoded, safe="")
    query = "&".join(
        f"{quote(key, safe='')}={encoded if key == name else quote(item, safe='')}"
        for key, item in pairs)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, ""))


def _fetch_same_origin(url: str, args, timeout: float, *, fields: dict[str, str] | None = None) -> str:
    """Fetch a URL, following only same-origin redirects."""
    import httpx

    origin = _url_origin(url)
    if origin is None:
        raise ValueError("target URL is not an HTTP(S) URL")
    with httpx.Client(follow_redirects=False, timeout=None if timeout <= 0 else timeout,
                      proxy=args.proxy or None, verify=not args.insecure) as client:
        current = url
        pending = fields
        for _ in range(5):
            if _url_origin(current) != origin:
                raise ValueError("redirect left the target origin")
            response = (client.post(current, data=pending) if pending is not None
                        else client.get(current))
            if response.status_code not in {301, 302, 303, 307, 308}:
                return response.text[:2_000_000]
            location = response.headers.get("location", "")
            if not location:
                return response.text[:2_000_000]
            current = urljoin(current, location)
            if response.status_code == 303 or (
                    pending is not None and response.status_code in {301, 302}):
                pending = None
        raise ValueError("too many redirects")


def canary_fetch(url: str, args, timeout: float) -> str:
    return _fetch_same_origin(url, args, timeout)


def form_fetch(action: str, fields: dict[str, str], args, timeout: float) -> str:
    """POST one form field set and return the served HTML."""
    return _fetch_same_origin(action, args, timeout, fields=fields)


def _form_attribute(attributes: str, name: str) -> str:
    match = re.search(rf"\b{name}\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s\"'>]+))",
                      attributes, re.IGNORECASE)
    if match is None:
        return ""
    return next(group for group in match.groups() if group is not None)


def discover_forms(body: str, page_url: str) -> list[dict]:
    """POST forms on the page: the action URL and the fields worth testing."""
    page_origin = _url_origin(page_url)
    forms: list[dict] = []
    for match in re.finditer(r"<form\b([^>]*)>(.*?)</form\s*>", body,
                             re.IGNORECASE | re.DOTALL):
        attributes, inner = match.group(1), match.group(2)
        method = (_form_attribute(attributes, "method") or "get").lower()
        if method != "post":
            continue
        names = []
        for field in re.finditer(r"<(input|textarea)\b([^>]*)>", inner, re.IGNORECASE):
            tag, field_attributes = field.group(1).lower(), field.group(2)
            if tag == "input" and (_form_attribute(field_attributes, "type") or "text").lower() in FORM_SKIP_TYPES:
                continue
            name = _form_attribute(field_attributes, "name")
            if name:
                names.append(name)
        if names:
            action = urljoin(page_url, _form_attribute(attributes, "action") or page_url)
            if _url_origin(action) != page_origin:
                continue
            forms.append({"action": action, "names": list(dict.fromkeys(names))})
    return forms


def _url_origin(url: str) -> tuple[str, str, int] | None:
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        return None
    return (parts.scheme, parts.hostname.lower(),
            port or (443 if parts.scheme == "https" else 80))


def install_route_guard(page, url: str) -> None:
    """Abort every request that is not inline or same-origin with ``url``."""
    allowed = _url_origin(url)
    if allowed is None:
        return

    def handle(route):
        request_url = route.request.url
        scheme = request_url.split(":", 1)[0].lower()
        if scheme in {"data", "blob", "about"} or _url_origin(request_url) == allowed:
            route.continue_()
        else:
            route.abort()

    page.route("**/*", handle)


def browser_arguments(proxy: str | None, *, root: bool | None = None) -> list[str]:
    """Chromium flags; the sandbox is disabled only when root requires it."""
    if root is None:
        root = hasattr(os, "geteuid") and os.geteuid() == 0
    arguments = ["--disable-dev-shm-usage"]
    if root:
        arguments.append("--no-sandbox")
    if proxy:
        # The request meter terminates HTTPS with its own ephemeral CA, which the
        # browser cannot trust in advance. Without this, every HTTPS page behind
        # the meter is an ERR_CERT_AUTHORITY_INVALID page and no payload runs.
        arguments.append("--ignore-certificate-errors")
    return arguments


def probe(page, url: str, canary: str, timeout_ms: int, *, action: str | None = None,
          fields: dict[str, str] | None = None) -> dict:
    """Open one payload URL, or submit one POST form, and report our dialog."""
    dialogs: list[str] = []
    install_route_guard(page, action if action is not None else url)

    def on_dialog(dialog):
        dialogs.append(dialog.message or "")
        try:
            dialog.dismiss()
        except Exception:  # noqa: BLE001 - the dialog may already be closed
            pass

    page.on("dialog", on_dialog)

    def close_popup(popup):
        try:
            popup.close()
        except Exception:  # noqa: BLE001 - the popup may already be closed
            pass

    page.on("popup", close_popup)
    try:
        if action is not None:
            # Chromium cannot navigate with a POST, so build a real form and
            # submit it. The served response then runs its scripts normally.
            inputs = "".join(
                f'<input type="hidden" name="{html_escape(name)}" value="{html_escape(value)}">'
                for name, value in (fields or {}).items())
            markup = (f'<form method="post" action="{html_escape(action)}">{inputs}</form>'
                      '<script>document.forms[0].submit()</script>')
            page.set_content(markup, wait_until="load", timeout=timeout_ms)
        else:
            page.goto(url, wait_until="load", timeout=timeout_ms)
    except Exception:  # noqa: BLE001 - a slow page is not a result
        pass
    for selector in ("#x", "[autofocus]", "a[href^='javascript:']"):
        try:
            page.click(selector, timeout=400, force=True, no_wait_after=True)
        except Exception:  # noqa: BLE001 - the element may not exist
            pass
    try:
        page.mouse.move(5, 5)
        page.mouse.move(40, 40)
        page.wait_for_timeout(600)
    except Exception:  # noqa: BLE001 - a navigation may have replaced the page
        pass
    return {"proof": next((message for message in dialogs if canary in message), ""),
            "dialogs": len(dialogs)}


def confirm(browser, name: str, canary: str, args, library: dict, *, tested: int,
            url: str = "", action: str = "") -> tuple[dict | None, int]:
    """Try payloads for one parameter on the GET query or a POST form."""
    try:
        body = (form_fetch(action, {name: canary}, args, args.timeout) if action
                else canary_fetch(with_param(url, name, canary, False), args, args.timeout))
    except Exception as exc:  # noqa: BLE001 - one dead parameter is not fatal
        print(f"xss-chrome: canary request failed for {name}: "
              f"{type(exc).__name__}", file=sys.stderr)
        return None, tested
    context, snippet = classify(body, canary)
    if context == "absent":
        print(f"xss-chrome: {name} does not reflect; skipped", file=sys.stderr)
        return None, tested
    print(f"xss-chrome: {name} reflects in {context}" + (" (POST)" if action else ""),
          file=sys.stderr)
    for entry in payloads_for(context, library):
        if args.max_payloads and tested >= args.max_payloads:
            print("xss-chrome: payload budget reached", file=sys.stderr)
            break
        for encoding, variant in encodings(context, entry["payload"]):
            # A form field is sent raw; double URL encoding describes a query value.
            for double in ((False,) if action else (False, True)):
                if args.max_payloads and tested >= args.max_payloads:
                    break
                payload = variant.replace("{{T}}", canary)
                target = action if action else with_param(url, name, payload, double)
                tested += 1
                browser_context = browser.new_context()
                try:
                    page = browser_context.new_page()
                    # The page guard covers this page; the context guard also
                    # bounds popups the payload might open.
                    install_route_guard(browser_context, target)
                    result = probe(page, target, canary, int(args.timeout * 1000),
                                   action=action or None,
                                   fields={name: payload} if action else None)
                finally:
                    browser_context.close()
                if result["proof"]:
                    record = {
                        "type": "FINDING",
                        "url": target,
                        "parameter": name,
                        "payload": payload,
                        "context": context,
                        "encoding": encoding + ("+double-url" if double else ""),
                        "proof": "dialog:alert(" + canary + ")",
                        "dialogs": result["dialogs"],
                        "source": entry["source"],
                        "confidence": "confirmed",
                        "snippet": snippet,
                        "method": "POST" if action else "GET",
                    }
                    if action:
                        record["form_action"] = action
                    return record, tested
    print(f"xss-chrome: {name} never executed a payload", file=sys.stderr)
    return None, tested


def scan(browser, target: str, args, library: dict) -> None:
    canary = new_token()
    parts = urlsplit(target)
    names = [name for name, _value in parse_qsl(parts.query, keep_blank_values=True)]
    if args.params:
        names = list(dict.fromkeys(names + [name.strip() for name in args.params.split(",")
                                            if name.strip()]))
    names = names if args.max_params == 0 else names[:args.max_params]
    budget = None if args.max_params == 0 else max(0, args.max_params - len(names))
    confirmed = tested = 0
    for name in names:
        record, tested = confirm(browser, name, canary, args, library,
                                 tested=tested, url=target)
        if record is None:
            continue
        confirmed += 1
        print(json.dumps(record, separators=(",", ":")), flush=True)
        if args.stop_after_first:
            print(f"xss-chrome: {tested} payload(s) tried, {confirmed} confirmed", file=sys.stderr)
            return
    forms = []
    if not args.skip_forms:
        try:
            forms = discover_forms(canary_fetch(target, args, args.timeout), target)
        except Exception as exc:  # noqa: BLE001 - a page that will not load has no forms
            print(f"xss-chrome: form discovery failed: {type(exc).__name__}", file=sys.stderr)
    if not names and not forms:
        print("xss-chrome: target URL has no query parameter and no POST form to test",
              file=sys.stderr)
    seen = set()
    for form in forms:
        for name in form["names"]:
            if budget is not None and budget <= 0:
                print(f"xss-chrome: {args.max_params} parameter budget reached", file=sys.stderr)
                break
            key = (form["action"], name)
            if key in seen:
                continue
            seen.add(key)
            if budget is not None:
                budget -= 1
            record, tested = confirm(browser, name, canary, args, library, tested=tested,
                                     action=form["action"])
            if record is None:
                continue
            confirmed += 1
            print(json.dumps(record, separators=(",", ":")), flush=True)
            if args.stop_after_first:
                break
        if args.stop_after_first and confirmed:
            break
    print(f"xss-chrome: {tested} payload(s) tried, {confirmed} confirmed", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Confirm XSS with headless Chrome")
    parser.add_argument("--url", required=True, help="HTTP(S) URL with query parameters")
    parser.add_argument("--params", help="extra names to add and test, comma separated")
    parser.add_argument("--payload-file", help="JSON payload library to use instead")
    parser.add_argument("--max-params", type=int, default=0,
                        help="maximum parameters tested (0 = no limit)")
    parser.add_argument("--max-payloads", type=int, default=0,
                        help="maximum payload attempts in total (0 = no limit)")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT,
                        help="page load timeout in seconds (0 = no timeout)")
    parser.add_argument("--proxy", help="HTTP proxy for the browser and the canary fetch")
    parser.add_argument("--insecure", action="store_true", help="skip TLS verification")
    parser.add_argument("--headful", action="store_true", help="show the browser window")
    parser.add_argument("--stop-after-first", action="store_true",
                        help="stop after the first confirmed parameter")
    parser.add_argument("--skip-forms", action="store_true",
                        help="do not discover and test POST forms on the page")
    args = parser.parse_args(argv)
    if args.max_params < 0:
        parser.error("--max-params must be 0 or more")
    if args.max_payloads < 0:
        parser.error("--max-payloads must be 0 or more")
    if args.timeout < 0:
        parser.error("--timeout must be 0 or more")
    parts = urlsplit(args.url)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        parser.error("--url must be an HTTP(S) URL")
    if (args.skip_forms and not (parse_qsl(parts.query, keep_blank_values=True)
                                 or (args.params or "").strip())):
        # With form discovery off, a bare endpoint has nothing to inject into.
        parser.error("--url must carry a query parameter or --params must name one "
                     "when --skip-forms is set")
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        print("xss-chrome: playwright is not installed; run "
              "'pip install playwright && playwright install chromium'", file=sys.stderr)
        return 127
    library = load_payloads(args.payload_file)
    launch_args = browser_arguments(args.proxy)
    started = time.time()
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                headless=not args.headful,
                proxy={"server": args.proxy} if args.proxy else None,
                args=launch_args)
            try:
                scan(browser, args.url, args, library)
            finally:
                browser.close()
    except Exception as exc:  # noqa: BLE001 - a missing browser is a setup gap
        print(f"xss-chrome: cannot start Chromium: {type(exc).__name__}: {exc}",
              file=sys.stderr)
        return 127
    print(f"xss-chrome: finished in {time.time() - started:.1f}s", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
