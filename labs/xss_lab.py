"""A deliberately vulnerable page set for checking ``warden.xss_chrome``.

Every endpoint below is a real injection sink: the query value is written into
the response with no encoding. ``/escaped`` is the control page and does encode.

Run it:

    python labs/xss_lab.py --port 8899

Then point the scanner at one page:

    warden-xss-chrome --url "http://127.0.0.1:8899/html?q=1"

The scanner adds its own parameters. Do not expose this server to a network.
"""

from __future__ import annotations

import argparse
import html
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

PAGES = {
    "html": "<p>{v}</p>",
    "attr-dq": '<input name="q" value="{v}">',
    "attr-sq": "<input name='q' value='{v}'>",
    "attr-bare": "<input name=q value={v}>",
    "js-dq": '<script>var q = "{v}";</script>',
    "js-sq": "<script>var q = '{v}';</script>",
    "js-template": "<script>var q = `{v}`;</script>",
    "href": '<a href="{v}">link</a>',
    "comment": "<!-- {v} -->",
    "escaped": "<p>{v}</p>",
}


def render(name: str, value: str) -> str:
    if name == "escaped":
        value = html.escape(value, quote=True)
    body = PAGES[name].format(v=value)
    return ("<!doctype html><html><head><title>xss lab</title></head>"
            f"<body><h1>{name}</h1>{body}</body></html>")


class Handler(BaseHTTPRequestHandler):
    server_version = "xss-lab"

    def do_GET(self):  # noqa: N802 - the server calls this name
        parts = urlsplit(self.path)
        name = parts.path.strip("/") or "index"
        query = parse_qs(parts.query, keep_blank_values=True)
        value = (query.get("q") or [""])[0]
        self.server.seen.append((name, value))
        if name == "index":
            links = "".join(f'<li><a href="/{page}?q=1">{page}</a></li>' for page in PAGES)
            body = f"<!doctype html><html><body><ul>{links}</ul></body></html>".encode()
        elif name in PAGES:
            body = render(name, value).encode()
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        sys.stderr.write("xss-lab: " + (fmt % args) + "\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Vulnerable XSS pages for scanner checks")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8899)
    args = parser.parse_args(argv)
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    server.seen = []
    print(f"xss-lab: http://{args.host}:{server.server_port}/", flush=True)
    for page in PAGES:
        print(f"xss-lab:   /{page}?q=1", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
