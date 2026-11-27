# Review follow-up, implementation and remaining proof

This follows the supplied review of the updated Freebuff source. The review's
reported test total was a baseline, not evidence for the final changes here.
The final expanded regression passed **1,429 tests and 24 subtests**, with no
failures or skips. It ran on a hash-identical copy on Linux storage and verified
that sources were unchanged during the run. Reports are
`reports/review-final-tests.xml` and `reports/review-final-source-proof.json`.

## Review scope

Every production Python file was compared by SHA-256 with the previously
verified package manifest. The user changes initially concentrated in CLI,
core export/diff, daemon, drift, verification/registry and the new web module.
Those changes and the new modules were read directly. The adapter, config,
health, installation, runtime/storage and integration modules were also reviewed
as recorded in the inventory. Unchanged core sections reuse their previously
verified baseline plus the current full regression; this is not a claim of a
fresh line-by-line audit of every unchanged dependency or proof of zero bugs.

No source checkout metadata was repaired, staged or committed. Its inherited
Git worktree pointer was unusable in this environment; verification uses source
hashes, executable tests and lint rather than a claimed clean Git diff.
The pre-update packaged artifacts are retained separately in the workspace.

## Supplied review: disposition

| Review item | Result |
| --- | --- |
| Real workspace registry leaked into a profile test | `load_profiles(..., manager=None)` supports explicit temporary-manager injection. Production discovery still merges managed workspaces. Tests isolate preference roots and registry state. |
| Web help incorrectly said read-only | CLI help, README and current documentation describe an operator console that can mutate state. |
| Web missing workspace selection/create/delete | Header selector, New, Start and Delete use the existing manager. Unsaved save/discard, identity/revision checks, archive retention, empty-last-profile recovery and external-shortcut boundaries are preserved. |
| Missing BBOT/Trickest/DAG/Burp controls | Added explicit routes and browser controls for attach/launch, inspect/run, DAG files and approved candidate handoff. No third-party service was automatically invoked. |
| Missing coverage/evidence display | Authenticated summaries/details and browser views now read the existing stores. Candidates are not auto-confirmed. |
| Raw JSON required for ordinary tool options | Forms use the selected daemon's live `tool-schema` from the same option metadata as the TUI. Native/exact syntax remains available; Advanced JSON is optional. |
| Client/daemon action drift unchecked | The daemon publishes its command catalog. Tests compare it with actual dispatch branches and capture every direct web action/read route's emitted command. Local workspace/preset operations have separate declarations. |
| Named preset library | Private, bounded, atomic CRUD in CLI/TUI/web; F6 selector in the TUI; explicit target overrides and preview/lint/run. Only named workflow nodes run. |
| Workflow lint | `preset-lint`/`preset-preview` reuse authoritative `pipeline-preview`. Invalid preflight has a nonzero CLI exit; no tool/job/run is created by lint. |
| REST automation documentation | `web-operator-api.md` documents authenticated reads, action payloads, token rotation, errors and local-only operation. |

## Additional concrete fixes

- Snapshot comparison freezes live identities/counters on the daemon loop before
  worker I/O. Saved SQLite rows stream with SQL-side kind filtering and explicit
  row, memory, time and value-size bounds. A changed/live-WAL snapshot fails
  explicitly. Display samples fit the IPC envelope while retaining full totals.
  Saved-vs-saved completeness comes from those snapshots, not unrelated live
  drops; legacy metadata gaps are reported as unknown.
- Registry inventory caches are invalidated before new custom/plugin source
  dependencies are captured. Fingerprinting supports unhashable callable
  instances and partials, with bounded source caches.
- Custom definitions are bounded before JSON serialization, including expanded
  aliases, depth, scalar size and nonfinite/non-JSON values. Definition/sample
  imports use bounded regular-file reads, avoiding FIFO/device blocking.
- TUI selection uses the current Textual no-selection sentinel compatibly.
  A default-true boolean is displayed checked and can be explicitly disabled;
  false is no longer silently lost when it overrides that default.
- Readiness reports effective native or optional-meter routing instead of
  claiming measured HTTP requests for direct native execution.
- Web requests bind to one socket at authentication. Workspace changes rotate
  tokens/cookies, reject stale actions, clear client state and discard stale
  results. An in-flight HTML response cannot leak the next workspace's token.
  Cookies bootstrap page reloads without persisting tokens in local storage.
- Strict Host/port and exact Origin checks, authenticated packaged assets,
  same-origin script CSP, bounded bodies and typed choices cover malformed API
  requests. Stop requests bypass long workspace-operation locks; busy lifecycle
  actions fail promptly. Logs are separated by workspace socket.
- The web bridge retains managed subprocess watcher ownership after the client
  closes, without stopping the daemon. Local lifecycle tests verify the daemon
  remains alive and its watcher retires after an explicit stop.
- Presets validate data structure locally and leave current tool availability to
  the selected daemon. A custom tool added after the web process started can be
  saved in a preset and previewed without restarting the client.

## Verification and limits

The combined targeted review run passed 127 tests; subsequent focused cases and
the final full suite include the final preset/native-report fixes. Ruff passes.
Real HTTP/UNIX IPC tests create private daemons, save a candidate before archive,
retain an external session, reject stale tokens, preserve the empty-profile flow,
serve current custom schemas, and exercise preset preview/run explicitly.

Native browser checks used `scripts/smoke_web_operator.py` with synthetic echo
input only. They exercised structured Count plus multiple quoted native flags,
preview argv with zero jobs, a real local child PID/candidate, workspace creation
without setup or scans, switching, reload authentication, pause/resume, delete
inspection/cancellation and the desktop layout. See
`reports/review-browser-smoke.json`. No real user profile was deleted or restarted.

The native adapter sweep refreshed **21 passing loopback scenarios**. The other
32 target adapters need different fixtures/targets; the two source scanners have
separate proof paths. These are fingerprinted execution/parse verdicts, not a
claim that every native flag, progress parser or external integration is certified.
Existing public-target scans were not started. The disposable browser fixture
and its private child daemons were cleaned up.

Fresh wheel installation and packaged HTML/JS import are checked separately from
a clean Kali image. Some existing Python/pipx/git installation sources still
float. Full fresh-image reproducibility is not established by an isolated venv
installation.

## Kept as future work

These suggestions are not partially enabled or represented as completed:

- Persistent per-target historical timelines: requires an explicit persistence
  contract consistent with in-memory-until-save behavior.
- Screenshot adapter/gallery: requires screenshot capture, retention, evidence
  linkage and packaging tests, not just an image grid.
- Correlation rules: require bounded rule evaluation and explainable priority
  scores while retaining manual verification.
- Cron/time-of-day scheduling: requires timezone/DST, missed-run and restart
  semantics beyond the existing interval monitors.
- Distributed workers and automated finding/report generation: not needed for
  these fixes; no automatic exploitation chain or finding promotion was added.

Real hosted Trickest, Burp MCP, deployed IP rotation and target-dependent adapter
verification remain previously deferred proof gates. The new browser controls do
not remove their configuration, reviewed-binding or manual-verification needs.
