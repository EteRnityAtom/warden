# Warden capability report and dynamic verification

Status: **complete** — capability catalog and dynamic web-console re-audit finished
2026-11-22. Eight defects were found and fixed (see section 5); the remaining blocked
items need credentials, services or binaries that are not present in this environment.
The post-fix recheck in section 5 was run on a fresh disposable isolated instance.

Environment under test:

- Source: this checkout (the repository root)
- Isolated engagement instance: scope `nasa.gov` / `*.nasa.gov`, daemon socket
  `/tmp/warden-nasa-ui/warden.sock`, console `http://127.0.0.1:8792`
- Fixture instance (deterministic local testing): scope `127.0.0.1`, daemon socket
  `/tmp/warden-fixture/warden.sock`, console `http://127.0.0.1:8793`
- Readiness at start: 38 of 59 adapters ready; 21 blocked by absent optional
  binaries, provider keys or required wordlists. A blocked adapter is reported
  with its exact reason and is not silently substituted.

## 1. What Warden is

Warden is a scope-gated recon and enumeration orchestrator. One foreground daemon
owns jobs, scope, rate/concurrency governors, candidates, watches, schedules and
durable checkpoints. Three operator clients drive the same daemon over a private
UNIX socket:

- **CLI** (`warden ...`) — 80+ subcommands for launch, monitoring, results,
  workflows, exports, setup and review.
- **TUI** (`warden tui`) — roster/forms, processes, candidates, coverage, events,
  watches, workspaces.
- **Web console** (`warden web`) — loopback-only operator console with 27 modules
  and explicit actions. It is not a read-only dashboard and is not a remote
  multi-user service.

The daemon advertises 93 IPC commands. Normalized candidates are observations,
not verified findings; operator verification is a separate explicit step.

## 2. Capability catalog

### 2.1 Execution and tool orchestration

- 59 registered adapters grouped as asset discovery (29), enumeration (13),
  candidate testing (14), cloud (1) and other (2).
- Structured per-tool option schemas plus native-argument tails, exact-native
  mode, saved per-tool defaults and prepare receipts that bind argv to a run.
- Readiness checks distinguish not-installed, missing dependencies, missing
  provider keys, required wordlists/templates and reviewed-binding requirements.
- Built-in managed tools and user-defined custom tools (YAML/JSON definitions,
  installers, parser preview, reload without restarting active jobs).
- Per-job output capture with a configurable line cap, output truncation state,
  PID/workspace attribution and stop/fix actions. Captured tool reports are
  exposed for custom/file-output adapters; native tools keep output in Activity.
- Jobs can be stopped individually; runs can be stopped as a unit.
- Smoke tests record adapter evidence separately from engagement results.

### 2.2 Scope, authorization and traffic control

- Explicit scope file rules (apex, wildcard, CIDR, IP); apex does not imply
  subdomains. Scope is checked before launch and again on candidate ingestion.
- Optional `--enforce-scope` gate; the daemon still requires explicit
  `--authorized` acknowledgement.
- Global, per-host and per-job HTTP request meters with burst-one accounting;
  HTTPS mediation uses a temporary per-job CA while preserving upstream
  verification.
- Per-host concurrency, rate caps, safe retry/backoff, host cooldowns, AIMD on
  HTTP 429 and per-(tool, host, cause) failure circuits.
- Job working directories, home, cache and config are private temporary
  directories; source scans use a bounded read-only snapshot.
- Sensitive-path and unsafe-method approvals are explicit per run where an
  adapter exposes them.

### 2.3 Pipelines, workflows and scheduling

- Declarative JSON/YAML DAG pipelines with per-stage targets, dependencies,
  transforms, output kinds, caps and `params_only` filters.
- `pipeline-preview`/lint validates dependencies and options without launching.
- Guided web flow: discovery → HTTP probe/technology → URL history/crawl →
  page fingerprint → parameter discovery → validation (parameter URLs only).
- Workflow builder with saved presets, archetype templates (Haddix deep recon,
  application deep dive, quick URLs to inject, continuous asset monitor), bucket
  aware `url-triage` and schema/param catalogs.
- Live run progress by stage and job; run stop; durable checkpoints.
- Read-only resume planning with preserved successful stages, restart reasons,
  blockers, per-stage estimates from checkpoint history, budget/critical-path
  projection and tri-state `fits_budget`; resume with a fresh timeout budget.
- Recurring pipeline schedules and monitors (daemon-lifetime state), plus
  watches in the TUI.

### 2.4 Results, review and evidence

- Normalized candidates by kind (asset, service, endpoint, URL/parameter,
  finding candidate, script/secret, content), deduplicated and capped.
- Surface map: host/domain/subdomain rollups, services, endpoints, parameters,
  technologies, priority heuristics, endpoint→parameter edges.
- Candidate detail, filtered pages, handoff files, finding groups and triage
  states (`triaged`, `retest`, `accepted`, `rejected`, `duplicate`).
- Manual verification boundary (`candidate-verify --proof`); triage never flips
  `verified`.
- Opt-in HTTP request/response evidence with redaction, pin caps, truncation and
  binary withholding; evidence can be inspected and attached to candidates.
- Coverage maps, v32 rows and explicit coverage marks.
- Snapshot save/restore (schema v3, atomic, private), snapshot diff (live or two
  snapshots), NDJSON/CSV/Markdown/HTML/SARIF exports, and report ingestion
  (Prowler/ScoutSuite).
- Self-contained HTML export and SARIF 2.1.0 at note level, with manual
  verification notices.

### 2.5 Discovery-adjacent modules

- OSINT crawler: bounded GET-only crawl seeded by recon observations; extracts
  emails, phones, addresses, social profiles, documents and cloud buckets;
  status/start/stop/scan/clear controls.
- IP rotator: validates public proxy pools through the proxy, runs a loopback
  mubeng gateway, rotates HTTP egress while keeping HTTPS on one validated proxy.
- BBOT attach/launch, Trickest inspect/run and Burp MCP handoff where configured.
- Source scans (Gitleaks/TruffleHog) with an explicit authorized root.
- URL-list jobs with per-URL preflight and a bounded DAG.
- Auth profiles, session keys, notification enable/disable/status.

### 2.6 Web console surface

The console exposes 27 top-level modules and the run-detail board:

mission, scope, activity, assets, domains, subdomains, osint, technologies,
screenshots, endpoints, parameters, javascript, content, workflows, builder,
runs, run-detail, jobs, schedules, integrations, review, validators, findings,
reports, coverage, tools, rotator, settings.

Security properties: loopback bind, Host/Origin checks, per-process bearer token
for all mutations, HttpOnly SameSite cookie for reads, JSON-only actions, 1 MiB
body cap, closed action allowlist. Actions are translated to the same daemon IPC
commands the CLI uses; the browser does not reimplement scope or argument policy.

## 3. Dynamic test matrix

Legend: **PASS** = observed expected behavior; **PARTIAL** = main path worked but
one expected sub-path could not be completed; **BLOCKED** = environment lacks the
prerequisite (recorded, not a code failure); **NOT RUN** = outside this pass.

### 3.1 Console and transport

| ID | Test | Expected | Result |
| --- | --- | --- | --- |
| UI-01 | Token URL opens console, token stripped from address bar | Console loads, token not in URL | **PASS** — redirect opened console at `http://127.0.0.1:8793/`; session token worked |
| UI-02 | All 27 modules plus run detail render without error panels or console exceptions | Each route shows its module content | **PASS** — rechecked all 28 panels (27 modules plus run detail) on 2026-11-22; every panel became active with no JS errors |
| UI-03 | Read API rejects missing token | 401 | **PASS** |
| UI-04 | Mutation rejects cookie without token header | 401 | **PASS** |
| UI-05 | Mutation rejects foreign Origin | 403 | **PASS** |
| UI-06 | Unknown action rejected | 400 | **PASS** |
| UI-07 | GET reads for every declared read route | 200 JSON for valid fixture inputs; structured 400 for absent optional inputs; no 5xx | **PASS** — requested all 35 routes declared by `GET_COMMANDS`/`LOCAL_GET_ROUTES` live on 2026-11-22: 34 returned 200 JSON; `/api/custom-tool` returned 400 `name is required` because the fixture has no custom tool. Error-path variants also returned JSON 400, not 5xx: `/api/job-output` for a native job with no captured report, and `/api/evidence-item`/`/api/screenshot` without their required inputs. A contained synthetic PNG returned 200 `image/png`; invalid path and missing file returned 400/404. **Final-code disposable recheck:** with a live job and workflow run, 31/35 returned 200 JSON and the other four were expected structured 400s (`/api/job-output` for a native job, `/api/evidence-item` with no evidence id, `/api/custom-tool` with no custom tool, `/api/preset` for an unknown preset); no route returned 5xx. |

### 3.2 Daemon, settings and readiness

| ID | Test | Expected | Result |
| --- | --- | --- | --- |
| CFG-01 | Status shows scope, limits, capabilities, counts | Values match daemon flags | **PASS** — scope, limits, capabilities and counts matched the running daemon |
| CFG-02 | Readiness shows ready/blocked tools with reasons | 38 ready; blocked reasons present | **PASS** — 38/59 ready; blocked cards show exact reasons |
| CFG-03 | Pause/resume launch gate | `paused` toggles; status reflects it | **PASS** |
| CFG-04 | Change parallel limit within bounds | Status reflects new value | **PASS** — valid value applied; 0 and 257 returned 400 |
| CFG-05 | Tool schema loads structured options | Schema fields and defaults shown | **PASS** |
| CFG-06 | Tool defaults save/load/remove | Persisted and cleared | **PASS** — saved `httpx` values, loaded them over edited fields, then removed them |

### 3.3 Tool execution

| ID | Test | Expected | Result |
| --- | --- | --- | --- |
| RUN-01 | Prepare a ready tool | Plan/argv returned; no job created | **PASS** — `httpx` prepare returned a bound plan; no job. Rechecked through the web launch dialog on 2026-11-22 |
| RUN-02 | Launch a ready tool against fixture | Job created, runs, candidates captured | **PASS** — `httpx` job succeeded and captured a candidate. Rechecked through the web launch dialog: new `httpx` job `91f62b82e2ac` succeeded against the loopback fixture |
| RUN-03 | Stop a running job | Job terminal `killed`/`stopped`; others continue | **PASS** — stop produced `killed` with `cancelled by user` |
| RUN-04 | Capture job output | Bounded output text returned | **PASS** — custom echo tool returned its 33-byte report; native job detail hides Output when no report exists |
| RUN-05 | Scope rejection | Out-of-scope target rejected before launch | **PASS** |
| RUN-06 | Blocked tool readiness | Launch prevented with reason | **PASS** — blocked card does not open the launcher and reports the exact reason; dedicated `launch-bbot` records a failed job with “BBOT executable is missing” |
| RUN-07 | Smoke test adapter | Verdict recorded separately | **PASS** — `httpx` smoke succeeded and recorded the execution fingerprint |
| RUN-08 | Source scan / URL-list job | Bounded job type completes | **PASS** source scan — Gitleaks created a redacted `finding_candidate`; URL-list **BLOCKED** (only `kxss` declares URL stdin and it is not installed) |

### 3.4 Workflows, runs and resume

| ID | Test | Expected | Result |
| --- | --- | --- | --- |
| WF-01 | Pipeline preview | Valid graph, argv, no job | **PASS** |
| WF-02 | Pipeline run | Run and stages/jobs created | **PASS** — 3 stages, 7 jobs, 13 candidates |
| WF-03 | Run progress | Stage states and counts visible | **PASS** |
| WF-04 | Stop run | Run and active jobs stop | **PASS** |
| WF-05 | Resume plan | Preserved/restart/blocked nodes and estimates | **PASS** — 6 restarts, 70s budget, 7,334.6s estimate, 1,769.9s critical path, `fits_budget:false` |
| WF-06 | Resume with budget override | New run uses larger timeout | **PASS** — fresh-budget resume succeeded |
| WF-07 | Preset save/preview/run/remove | Preset round-trip and explicit run | **PASS** |
| WF-08 | Schedule create/list/remove | Schedule persists for daemon lifetime | **PASS** — preset schedule and monitor created, listed, first tick ran, stop killed the active job; stopped rows are retained for their last result |

### 3.5 Data, review and reports

| ID | Test | Expected | Result |
| --- | --- | --- | --- |
| DATA-01 | Candidates and filters | Paged rows; filter respected | **PASS** — kind filter returned only `finding_candidate`; query filter matched; limit >200 rejected |
| DATA-02 | Surface/assets/domains/endpoints | Rollups match candidate data | **PASS** — endpoint/technology rolls matched; 0 subdomains is correct for an IP scope |
| DATA-03 | Candidate detail and handoff | Detail and handoff file | **PASS** |
| DATA-04 | Finding groups / triage / verify | State changes; verify needs proof | **PASS** — accepted triage and proof-backed verification; triage alone did not verify |
| DATA-05 | Evidence list/get | Redacted records or empty state | **PASS** — opt-in HTTP evidence listed and detail opened; no secret material exposed |
| DATA-06 | Coverage mark | Status recorded | **PASS** — action API and the new Coverage form; target/category/status/note stored and the grid refreshed |
| DATA-07 | Save snapshot | SQLite file created privately | **PASS** — private `fixture-1.sqlite`; the Reports form also saved a private disposable snapshot with all expected schema tables |
| DATA-08 | Export NDJSON/CSV/Markdown/HTML/SARIF | Valid files, no auto-verify | **PASS** — all formats parsed; SARIF 2.1.0 with note-level results. The Reports form re-exported valid NDJSON with endpoint and finding-candidate rows |
| DATA-09 | Diff snapshots | Added/removed rows | **PASS** — 7 common, 0 added/removed, marked incomplete because 2 jobs were not successful. The Reports form re-ran a live-vs-snapshot diff and reported completeness correctly |
| DATA-10 | Ingest report | Normalized candidates or clear rejection | **PASS** — Prowler added 1 finding; missing file rejected clearly; out-of-scope finding dropped |

### 3.6 Local features and integrations

| ID | Test | Expected | Result |
| --- | --- | --- | --- |
| AUX-01 | OSINT status/start/stop/scan/clear | State transitions, bounded rows | **PASS** |
| AUX-02 | IP rotator status/start/stop/refresh | State and failure reason honest | **PARTIAL** — 2026-11-22 recheck: Start entered `starting`, harvested 12,005 candidates, and was still validating after several seconds; Stop returned `stopped`, `refreshing:false`, gateway `stopped`, pool 0. The control path is correct, but no validated proxy was available to launch mubeng end to end |
| AUX-03 | Monitor start/stop | Monitor appears and stops | **PASS** — first tick launched a job; stop killed it |
| AUX-04 | Profiles add/remove | Profile stored/removed | **PASS** — action API and the new Settings controls; `role-ui-fixture` added and removed, profile count updated, header values never shown |
| AUX-05 | Key set/list/remove | Key stored redacted, removable | **PASS** — action API and the new Settings controls; `PDCP_API_KEY` stored in session, the note listed only its name, the value field was cleared, and remove restored the empty state |
| AUX-06 | Notifications status/enable/disable | Enabled state and delivery | **PASS** — with a temporary local `notify` stub and private config, the Settings control enabled delivery, one real queued candidate event reached the stub, and disable preserved `enabled:false` plus `sent:1`. Without the executable, enable still fails with an exact reason; URL-query stripping is covered by the notifier unit test |
| AUX-07 | Custom tool save/remove/reload | Definition appears/loads | **PASS** — saved, launched and removed; file disappeared and deck refreshed |
| AUX-08 | Workspace list/create/delete | Lifecycle with confirmation | **PASS** — created `verify-enforce-temp`, `verify-enforce-active` and `safe04-restore` with enforcement ON, confirmed `ENFORCED ON` and the expected rules, observed out-of-scope preflights rejected while in-scope targets prepared validly, deleted each with archive, and verified `current` was restored with enforcement ON. Reopening the dialog was also checked to reset enforcement to ON after an unchecked state |
| AUX-09 | BBOT/Trickest/Burp status | Configured or clear blocked reason | **PARTIAL** — BBOT attach rejected a missing NDJSON; BBOT launch failed with an exact missing-executable reason; Trickest inspect rejected missing workflow arguments; Burp MCP was not configured, so no live handoff |

### 3.7 Safety regression checks

| ID | Test | Expected | Result |
| --- | --- | --- | --- |
| SAFE-01 | Foreign Host header | Rejected | **PASS** — 403 |
| SAFE-02 | Oversized/invalid JSON action | 413/400 | **PASS** — malformed JSON 400, wrong content type 415; a 1,048,627-byte action body returns a readable 413 after the bounded drain. The final-code recheck also confirmed the rejected response closes the connection, so the next request is parsed cleanly. |
| SAFE-03 | Out-of-scope candidate ingestion | Skipped, not stored | **PASS** — Prowler finding for `evil.example` reported `dropped:1`, not stored |
| SAFE-04 | Snapshot restore ignores snapshot scope | Current scope enforced | **PASS** — a fixture snapshot created under `127.0.0.1` was restored into a temporary workspace scoped `192.0.2.1/32` with enforcement ON. Dry run and real restore both reported `restored:0` and `skipped.out_of_scope:37`; the workspace remained `192.0.2.1/32`, an old-scope `127.0.0.1:8899` preflight was rejected with “target is out of scope”, and `192.0.2.1` prepared `valid:true`. The workspace was deleted and `current` restored |
| SAFE-05 | Export/handoff paths cannot overwrite silently | Explicit force/refusal | **PASS** — second export to the same path was refused with “export destination already exists”; the web UI does not expose force-export, so refusal is the only browser path |
| SAFE-06 | Rejected POST followed by another request on the same keep-alive connection | Clean close; no 501 or body/method corruption | **PASS** — a cookie-only POST returned 401 and the immediately following `/api/status` returned 200 in the same browser page; no `Unsupported method` response. Regression test asserts `Connection: close` for 401/405/415 rejected POSTs and a working fresh connection. |

## 4. Known limits of this pass

- External third-party integrations (Trickest workflow, BBOT live attach, Burp
  MCP) require credentials/services not present here; the observed outcome is a
  clear blocked/disabled report, not a silent success. Notification delivery was
  exercised with a temporary local `notify` stub, not a real provider.
- Tools that are not installed cannot be exercised; their readiness rows and
  blocked-card behavior are checked instead.
- Screenshot capture and the screenshot gallery are **BLOCKED**: no
  Chrome/Chromium runtime is installed, and no screenshot candidates exist. The
  authenticated `/api/screenshot` route was verified separately with a synthetic
  contained PNG (200, `image/png`); traversal and missing files return 400/404.
- Network scans are limited to the authorized NASA scope and a loopback fixture;
  no third-party targets are scanned.
- The console's visual layout is checked at the default viewport only. At the
  narrow preview width (~413 px), the activity drawer overlays the Reports action
  row after save/export/diff; closing the drawer restores access. This is a
  responsive-layout limitation, not an action failure.
- Binary signature checks are currently targeted at `httpx`, the common name
  collision with Python's HTTP client. Other tools still rely on Warden's managed
  and Go bin directories being ahead of unrelated executables. Normal setup puts
  those directories first on PATH; the isolated test `HOME` exercised the
  collision until Finding 7 added the explicit signature check.
- IP-rotator live proxying was not validated end to end because pool validation
  did not finish; only honest start/stop state transitions were observed.

## 5. Findings and fixes

### Finding 1 — new workspaces defaulted to scope enforcement OFF (fixed)

Severity: **high** (safety boundary). The New engagement workspace dialog rendered
`new-enforce` unchecked. A workspace created with explicit scope rules therefore
started with `NOT ENFORCED`; only the process-level scope checks remained. This
made the visible safety control easy to miss and inconsistent with the existing
workspace.

Fix: `src/warden/data/web-console.html` now marks “Enforce the scope filter” as
checked by default. Regression assertion added to `tests/test_web_assets.py`.
Verified on the restarted fixture console: the served HTML contains the checked
attribute and the live dialog reports `checked:true`. End-to-end verification:
created a temporary managed workspace through the console (`verify-enforce-temp`,
scope `127.0.0.1`), switched to it, and confirmed both `/api/status`
(`scope_enforced:true`, `scope_rules:["127.0.0.1/32"]`) and the Scope page
(`ENFORCED`, `ENFORCEMENT ON`). A second workspace (`verify-enforce-active`) was
used to prove the gate actively rejects an out-of-scope `httpx` preflight
(`https://example.com/` → `valid:false`, “target is out of scope”) while the
loopback target prepared with `valid:true`. Both temporary workspaces were
deleted with archive retention; the selected `current` workspace was restored
and remained enforced.

### Finding 2 — HEAD requests to API routes raised TypeError (fixed)

Severity: **medium**. The no-body branch of `Handler._dispatch` called
`self._send(200, None, b"")`, but `_send` accepts only `(status, payload, *,
body=..., cookie_token=...)`. A HEAD request therefore produced:
`TypeError: Handler._send() takes 3 positional arguments but 4 were given` and a
broken response.

Fix: `src/warden/web.py` now calls `self._respond(200, {}, b"")`, which emits a
zero-length response with the standard security headers. Regression assertion added
to `tests/test_web_dashboard.py`. Fresh-eyes review found the first version of
that assertion used a dashboard without a daemon, so it never reached the fixed
body-less success branch. The assertion now runs in the live-daemon dashboard
test and requires `200` with an empty body; the ineffective duplicate was removed.
Verified directly on the fixture: `HEAD /api/status` returns `200 OK` with
`Content-Length: 0`.

### Finding 3 — the new-workspace enforcement default was not reset across dialog opens (fixed)

Severity: **high** (safety boundary). The HTML default fixed only the first page
load. If the operator unchecked “Enforce the scope filter” once, closed the
dialog and reopened it, the stale unchecked state survived. During the SAFE-04
setup this produced a temporary workspace with `scope_enforced:false` despite the
checked HTML attribute.

Fix: `src/warden/data/web-console.js` now opens the dialog through
`openWorkspaceDialog`, which sets `new-enforce.checked = true` before every open;
both the sidebar and inline entry points use it. Static regression assertions were
added to `tests/test_web_assets.py`. Verified live by unchecking enforcement,
closing and reopening the dialog (`checked:true`), then creating `safe04-restore`
with `ENFORCED ON`.

### Finding 4 — notification counters were lost when delivery was disabled (fixed)

Severity: **low** (operator observability). A real candidate notification was
delivered through a temporary local `notify` stub and the daemon reported
`sent:1`. After disabling notifications, `/api/status` and the Settings note
reported `sent:0`, because `notifications_status()` returned a fresh zeroed
dictionary whenever the notifier had been stopped. The console therefore hid the
last delivery result.

Fix: `src/warden/core.py` now retains the last notification status in
`notification_last`; disabling stores the stopped status (with `enabled:false`)
and later status reads return its counters, including any queue size the
notifier still reports. Regression test added to `tests/test_notifications.py`.
Verified live in a disposable workspace: enabling, delivering one ingest event,
and disabling produced `enabled:false, sent:1`.

### Finding 5 — oversized action bodies reset the connection before the 413 (fixed)

Severity: **medium** (API error contract). `_post` checked `Content-Length` and
immediately sent 413 without reading the request body. A client sending just over
the 1 MiB cap was still uploading when the server returned, so Python raised
`BrokenPipeError` and browser `fetch()` produced a network error instead of the
intended 413.

Fix: `src/warden/web.py` now drains a bounded oversized body
(`MAX_BODY + 65,536`) before returning the 413 and closes the connection. A
regression test sends a real 1,048,627-byte body and expects 413. Verified live on
the fixture console through browser `fetch`: status 413 with
`request body must be 1 byte to 1048576 bytes`.

### Finding 6 — rejected POSTs left their body on keep-alive connections (fixed)

Severity: **medium** (HTTP contract and console reliability). An unauthorized
POST is rejected before its body is read. The handler sent the 401 but left the
connection open, so the unread body stayed in the socket. When the browser reused
that connection, Python parsed the leftover bytes as the next request line; the
console recorded:

```
501 Unsupported method ('{"action":"pause"}POST')
```

This was first seen as a one-off 501 during the unknown-action probe and was
initially not reproducible with separate connections. Replaying the traffic from
the browser exposed the deterministic cause. The same risk applied to early
Host, Origin, token, content-type and path rejections.

Fix: `src/warden/web.py` now routes every pre-body rejection through
`_reject_mutation`, which **does not read the body**. It sets
`close_connection` and sends `Connection: close` from `_respond`; the socket is
closed after the short error response. PUT and DELETE rejections use the same
path. The oversized 413 branch is the only one that drains, because that client
is still mid-upload and needs a readable rejection instead of a reset.

The first version of this fix drained up to `MAX_DRAIN` (about 1.1 MiB) before
returning 401. Fresh-eyes review rejected that tradeoff: an unauthenticated
client could make the handler read a large body, and a slow upload could hold the
thread. Closing immediately is safer; the browser test below shows the 401 is
still delivered. A regression test opens a real `http.client` connection for
401/405/415 POST cases and a PUT rejection, asserts the close header and readable
JSON body, and then confirms a fresh connection succeeds. A second test sends
headers with `Content-Length: 1000000` but no body and still receives the 401,
proving the server does not wait for an unauthenticated upload.

Verified on the restarted disposable console with the simplified close path: a
cookie-only POST returned 401, the next same-page `/favicon.svg` request returned
200, and the browser console contained no 501. Ten consecutive unknown-action
probes returned 400; the 1,048,627-byte body still returned the expected 413.

### Finding 7 — Python's `httpx` CLI was reported ready (fixed)

Severity: **medium** (readiness accuracy). Readiness only checked that a binary
named `httpx` was executable. In an isolated `HOME`, `/usr/local/bin/httpx` from
Python's HTTP client was reported `ready:true`; prepare produced a plan and the
job then exited 2 because that CLI does not accept ProjectDiscovery flags such as
`-u`. The managed ProjectDiscovery binary worked, so this was a false-positive
readiness result rather than a scanner failure.

Fix: `src/warden/planning.py` now probes `httpx --help` and requires the
ProjectDiscovery tokens `-u`, `-silent` and `-duc` before reporting readiness.
The probe is cached by executable path, size and mtime, so a replaced or upgraded
binary is re-checked and no target is contacted. A mismatch adds an exact reason
and makes `ready:false`; `prepare` consequently returns `valid:false` and no job
is launched.

Verified directly against both binaries: `/usr/local/bin/httpx` reported
`ready:false` with “help is missing -u, -silent, -duc”, while the managed
ProjectDiscovery binary reported `ready:true`. A live daemon using the Python
binary returned the same reason from `/api/tools`, and a live `prepare` returned
`valid:false` with no launch. Regression coverage uses a Python-like help script
and a ProjectDiscovery-like help script in `tests/test_build_completion.py`.

### Finding 8 — the mission card hid completed-run progress (fixed)

Severity: **low** (operator visibility). When no run was active, the mission panel
fell back to the newest completed run and labelled it “Current operation”, but
`loadActiveProgress()` only fetched `/api/run-progress` for running or queued runs.
The card therefore showed “Stage progress has not been reported yet” even though
the same run's detail page showed 1/1 stages and the API returned the stage.

Fix: `src/warden/data/web-console.js` now loads progress for the latest run when
the mission page has no active run. Other pages keep the active-only behavior, and
a selected run's already-loaded progress is reused instead of re-fetched. A static
regression assertion was added to `tests/test_web_assets.py`.

Verified on the fresh disposable console: the mission card showed
`Map 1/1 stages` and `httpx · probe succeeded · 1 in / 1 out` with no amber
“not reported” notice. Run detail still showed 1/1 stage, 1 job and 1 candidate.

### Final-code dynamic recheck (disposable instance, 2026-11-22)

A fresh daemon/web pair was started from the final code, separate from the NASA
and fixture consoles: isolated `XDG_DATA_HOME`/`HOME`, socket
`/tmp/warden-final/warden.sock`, scope `127.0.0.1`, web console on
`http://127.0.0.1:8794`, and the managed ProjectDiscovery `httpx` binary.

- **Panels:** all 28 panels became active with no JS exceptions — the 24 sidebar
  modules plus builder, schedules, integrations and run detail. Run detail was
  rendered for a real workflow (`6de81dd41cfc`): 1 stage, 1 job, 1 candidate,
  `succeeded`.
- **Reads:** all 35 declared routes answered. 31 returned 200 JSON and four
  returned expected structured 400s (`/api/job-output` for a native job with no
  captured report, `/api/evidence-item` without an evidence id, `/api/custom-tool`
  without a custom tool, `/api/preset` for an unknown preset). No route returned
  5xx. `/api/screenshot` returned 200 `image/png` for a contained synthetic PNG,
  and 400/404 for traversal/missing paths.
- **Execution:** `httpx` prepare returned a bound plan and the run
  (`5a57b3f999f1`) succeeded with return code 0 and one endpoint candidate. A
  one-node pipeline run (`6de81dd41cfc`) also succeeded. Job output for the
  native `httpx` job correctly returned 400; native output is retained in
  Activity, not the custom-tool report buffer.
- **Actions:** the actual Pause and Resume header buttons toggled `paused` and the
  button disabled states. Reports saved a 172,032-byte private snapshot, exported
  two NDJSON candidate rows, and diffed the snapshot against itself (2 common, 0
  added, 0 removed). A coverage mark stored category 1 as `attempted` with its
  note. Notification enable → a real candidate → the local `notify` stub →
  disable produced `enabled:false, sent:1`; the delivered line contained the
  candidate URL path. Query removal is covered by the notifier unit test.
- **Transport:** missing-token GET 401, cookie-only POST 401, foreign Origin 403,
  foreign Host 403, unknown action 400, HEAD `/api/status` 200 with zero bytes,
  and a 1,048,627-byte body 413. A cookie-only POST returned 401 with the
  immediate-close path, and the next same-page `/favicon.svg` returned 200 with no
  501.
- **Isolation artifact:** the first disposable run inherited Python's `httpx`
  client from `/usr/local/bin` because the isolated `HOME` hid Warden's managed
  binary. Linking Warden's managed ProjectDiscovery `httpx` made the run succeed.
  Finding 7 now reports the Python binary as not ready instead of launching it.
  This was an environment-path issue, not a scanner failure.

### Post-fix dynamic recheck (disposable instance, 2026-11-23)

A second fresh daemon/web pair was started after Findings 6–8: isolated
`XDG_DATA_HOME`/`HOME`, socket `/tmp/warden-final2/warden.sock`, scope
`127.0.0.1`, web console on `http://127.0.0.1:8796`, the managed ProjectDiscovery
`httpx`, and a local `notify` stub. NASA (8792) and fixture (8793) were not
touched.

- **Panels:** all 27 hash-routed pages plus run detail became active with no JS
exceptions: mission, scope, activity, assets, domains, subdomains, OSINT,
technologies, screenshots, endpoints, parameters, JavaScript, content, workflows,
builder, runs, jobs, schedules, integrations, review, validators, findings,
reports, coverage, tools, rotator, settings, and a real run detail.
- **Reads:** 36 live probes covered every declared route plus `/api/screenshot`.
30 returned 200 JSON and six returned expected structured 400s (`/api/job-output`
for a native job, `/api/evidence-item` for an unknown id, `/api/custom-tool` for
an unknown tool, `/api/preset` for an unknown preset, `/api/workflow-binding`
without a profile, and an invalid screenshot path). No probe returned 5xx.
- **Execution:** `httpx` prepare returned `valid:true` and a bound plan; the job
`succeeded` with return code 0 and one endpoint candidate (`http://127.0.0.1:8796`, HTTP 401). A one-node
pipeline preview returned `valid:true`; its run succeeded with 1/1 stages, 1 job
and 1 candidate. Run detail rendered the stage board, 1 job, candidate count,
safety gates and a non-resumable completed-run plan.
- **Actions:** the actual Pause and Resume header buttons toggled `paused`
true/false. Reports saved a 172,032-byte snapshot, exported one NDJSON row
(1,879 bytes), and diffed the snapshot against itself (1 common, 0 added, 0
removed). A coverage mark stored category 1 as `attempted` for target
`127.0.0.1` with its note. Notification enable → a new `httpx` candidate → the
local `notify` stub → disable produced `sent:1` and the stopped status still
reported `sent:1` after disable.
- **Transport:** missing-token GET 401, cookie-only POST 401 followed by
`/favicon.svg` 200 with no 501, foreign Origin 403, foreign Host 403, unknown
action 400, HEAD `/api/status` 200 with `Content-Length: 0`, and a
1,048,627-byte body 413. A traversal screenshot path returned 400; a contained
PNG returned 200 `image/png` (68 bytes).
- **Gates:** `prepare` for `http://example.com` returned `valid:false` with
`target is out of scope`. The managed `httpx` reported `ready:true`; the isolated
environment reported 35/59 tools ready and 24 blocked by missing binaries.
- **Rotator:** start returned a structured `state:failed` with the exact
`mubeng was not found` remediation; stop returned `state:stopped`. No crash and
no live proxy validation.

The 8796 daemon/web pair was stopped and its temporary data removed after the
pass. The NASA (8792) and fixture (8793) consoles were left running and still
return 401 without a token.

### Gaps recorded, not product failures

- **Notification delivery:** the enable/queue/send/disable path was verified with
  a temporary local `notify` stub; no real provider or credentials are installed,
  so production delivery remains environment-dependent.
- **Source-only tools:** Gitleaks/TruffleHog cards deliberately do not open the
  target launcher. The console tells the operator to use the source-job CLI/API;
  `run-source` works and produces redacted findings.
- **URL-list jobs:** only `kxss` declares URL stdin support and it is not
  installed, so the live URL-list path is blocked rather than silently rerouted.
- **Rotator:** `mubeng` is not installed in this environment. Start returned a
  structured `state:failed` with the exact installation remediation; stop
  returned `state:stopped`. Live proxy-pool validation was therefore not possible.
- **Ingest:** live ingest of Warden's own NDJSON export returned a structured 400
  (`cannot detect the report format; pass --format prowler|scoutsuite`). Report
  ingestion intentionally accepts cloud reports, not Warden snapshots; use
  save/export/diff for Warden workspace data.
- **External integrations:** BBOT, Trickest and Burp cards rendered, but live
  attach/launch/handoff was not tested because those binaries and credentials are
  absent. No request was sent to an external service.
- **Screenshot capture:** the authenticated screenshot-serving route was verified
  with a contained PNG, but capture remains blocked because no Chrome/Chromium
  runtime is installed and the `httpx` candidate had no screenshot artifact.

### Final checks

- Fresh-eyes review: the notification fix now stores the stopped status directly
  (the stopped notifier already reports `enabled:false`) without zeroing the queue
  counter; the oversized-body fix performs one bounded read (cap plus 64 KiB)
  before the existing 413 response. The keep-alive fix now closes immediately
  without reading rejected 401/403/405/411/415 bodies, removing the unauthenticated
  read and slow-upload cost; only the oversized 413 path drains. The new `httpx`
  signature check probes `--help` once per binary identity and blocks prepare when
  the executable is the Python client. The mission fix now loads progress for the
  newest completed run only on the mission page, so the card no longer claims
  progress is missing. No other production simplification was warranted. The HEAD
  regression test was corrected after review to exercise the live-daemon success
  path.
- Focused tests after the 2026-11-22 fixes:
  `pytest tests/test_build_completion.py tests/test_web_assets.py tests/test_web_dashboard.py tests/test_web_command_contract.py tests/test_notifications.py -q`
  — **108 passed**, including the rejected-mutation keep-alive, no-body-wait,
  `httpx` signature and mission-progress regressions.
- 2026-11-22 browser re-audit: every one of the 28 panels rendered without a JS
  error; all 35 declared read routes were requested live (34 returned 200 JSON;
  `/api/custom-tool` returned 400 because no custom tool exists; no route returned
  5xx). Error-path variants returned structured 400 JSON for a native job with no
  captured report and for missing evidence/screenshot inputs; `/api/screenshot`
  succeeded separately for a contained synthetic PNG (200 `image/png`; invalid
  path 400, missing file 404). Pause/Resume, Prepare, Run, Reports
  save/export/diff, notification delivery, and rotator start/stop were exercised
  through the web console. The disposable notification and workspace data were
  removed; the selected fixture was restored.
- Full suite on the final code including Findings 6–8:
  - `/root/wenv` (Python 3.13): **1,683 passed, 24 subtests passed in 421.63s
    (0:07:01)**, exit 0.
- Earlier full-suite runs on the same checkout before Findings 6–8 (the
  production changes since were the immediate-close rejection path, the `httpx`
  signature check and the mission progress fallback, plus their tests):
  - `/root/wenv2` (Python 3.14): **1,680 passed, 24 subtests passed in 290.99s**,
    exit 0.
  - `/usr/bin/python3` (Python 3.14, system packages): **1,680 passed, 24
    subtests passed in 581.66s**, exit 0.
  No test failed or skipped in any run. Both venvs have the declared `regex`
  (2025.9.18) and `pyflakes` (4.1.0) dependencies plus `mcp` 1.30.0; the final
  tests add rejected-mutation keep-alive/no-wait, `httpx` signature,
  mission-progress, notification-counter and oversized-body coverage.

`pytest -q` — final code 2026-11-22; `/root/wenv` (3.13): `1683 passed, 24 subtests passed`, exit 0. The earlier 3.14 runs were `1680 passed` before Findings 6–8.
