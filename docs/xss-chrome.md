# xss-chrome: a confirmed-popup XSS stage

## Why

Dalfox and similar tools report a reflected payload. A reflection is not
execution: the browser may escape it, a CSP may block it, or the sink may never
run. `xss-chrome` drives a real Chromium and reports a parameter only when a
dialog whose text carries this run's token actually opens.

## How the tool works

1. **Canary.** Send one request per parameter with `WX<8 hex>` as the value.
   If the canary is absent, the parameter cannot be reflected; skip it.
2. **Context.** Read the served HTML and name where the canary landed:
   HTML text, double/single/unquoted attribute, `href`/`src` URL, JS double
   quote, JS single quote, JS template literal, raw JS code or HTML comment.
   The context chooses the payload family, so a payload is never used outside
   the shape it was published for.
3. **Payload.** Each family is a short ordered list of PortSwigger payloads
   (`src/warden/data/xss_payloads.json`). Every entry names its source page.
   Encoding variants: raw, `\u0061lert` (JS contexts only, because markup
   keeps the escape as literal text), and double URL encoding at the transport
   level. A single-quoted attribute payload uses double quotes for its JS, so
   the template's own quote closes the attribute.
4. **Proof.** Open the URL in headless Chromium, dismiss-and-record every
   dialog, then try a click/focus pass for payloads that need interaction.
   A payload counts only when a dialog message contains the run token.
5. **Record.** One JSON line per confirmed parameter:
   `url`, `parameter`, `payload`, `context`, `encoding`, `proof`, `source`,
   `confidence=confirmed`. A reflection that never executed prints nothing on
   stdout, only a stderr note.

Bounds: one browser, one page per payload, third-party requests aborted,
same-origin navigation only, `--max-params` (default 20; `0` = no limit),
`--max-payloads` (default 60; `0` = no limit) and a page-load timeout. The
workflows set both budgets to `0` so every query/form parameter and every
payload encoding for each reflected parameter is tried. `--proxy` sends both the canary fetch and the browser
through Warden's shared HTTP meter, so requests stay measured. Behind the
meter the browser runs with `--ignore-certificate-errors`, because the meter
re-signs each HTTPS origin with its own ephemeral CA.

## POST forms

One page URL is enough. The scanner reads the page once, and every `<form>`
with `method="post"` contributes its action URL and its named input and
textarea fields. Each field gets the same canary, context and payload loop as a
query parameter. Chromium cannot navigate with a POST, so the browser builds a
hidden form and submits it; the served response then runs its scripts normally.
The record carries `method: POST` and `form_action`. `--skip-forms` disables
this step. The parameter budget is shared between GET and POST.

Use `warden xss URL` (CLI), `xss URL` (TUI) or the xss-chrome validator card
(web console) to run this tool without other flags. `warden xss URL` waits for
the job and prints one JSON line per confirmed finding; progress and the final
count go to stderr.

## Lab site

`labs/xss_lab.py` serves one page per context on `127.0.0.1:8899`. Every page
is a real sink; `/escaped` is the control page and encodes the value. Run it
with `python labs/xss_lab.py`, then point Warden at a page, for example
`warden run xss-chrome "http://127.0.0.1:8899/attr-dq?q=1"`. All ten in-scope
contexts confirm a dialog; `/escaped` reports nothing. `/post` serves a GET page
with a POST form, and a POST of `q` is written back unencoded:
`warden xss "http://127.0.0.1:8899/post"`. Keep the lab on loopback
and add `127.0.0.1` to the daemon scope file for the test.

## How it fits Warden

- Adapter: `ToolSpec("xss-chrome", ...)` in `src/warden/adapters/attack.py`
  runs `python -m warden.xss_chrome`, parses only `FINDING` lines, accepts a
  proxy flag and rejects a URL with no query parameter (like dalfox/sqlmap).
- Readiness: `planning.readiness` adds a reason when Playwright or Chromium is
  missing, so a card never says ready for a browser that is not there.
- Workflow: it is a parameter-only validation stage, so the builder marks
  handoffs from `dalfox`-class stages the same way.
- Setup: `pip install "warden-recon[xss]"` and `playwright install chromium`.
  Readiness checks the interpreter that runs the module and the browser; the
  `warden-xss-chrome` console script also lets an operator run it by hand.

## Tests

- Context classifier for every named context, including comment before tag.
- Payload library: every context has entries, each has `{{T}}` and a
  portswigger.net source.
- Encoding variants keep the action and record the variant name; an HTML
  context gets no variant.
- End-to-end against a local HTTP server, skipped without Playwright and
  Chromium: HTML text, double-quoted attribute and single-quoted attribute
  each give one confirmed `dialog:` record; a double-quoted JS string gives
  one record; a page that HTML-escapes the value gives no record.
- Through Warden's real `RequestMeter` over HTTP and HTTPS: the page still
  confirms, and the meter admits the canary fetch plus every browser request.

## Not done yet

- JSON bodies, path segments and multipart uploads are not tested.
- Same-origin links on the page are not crawled; Warden's crawlers hand
  endpoints to this stage instead.
- Dialog-based proof cannot see a cross-origin iframe (Chrome blocks those
  dialogs); a `print()` probe is the documented next step.
- No CSP bypass work: a blocked payload simply does not fire and is not
  reported.
