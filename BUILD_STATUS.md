# Warden Freebuff: build and verification status

## Local gap closure — 2026-11-16

Added SARIF export, local HackerOne structured-scope import, and daemon-owned
recurring pipeline schedules. The full suite passes **1,484 tests, 2 skips and
24 subtests**; Ruff is clean. The generated SARIF was also validated against the
SARIF 2.1.0 JSON schema. Schedules are daemon-lifetime state and are not
written to SQLite snapshots. No multiuser/RBAC, cloud fleet, exploitation,
screenshot gallery, MCP server or second inventory store was added. See
`docs/local-gaps-20261116.md`.

## Current review follow-up — 2026-11-15

The current suite passes **1,429 tests and 24 subtests**, no failures/skips, on a
hash-identical Linux copy with unchanged sources throughout the run. Evidence:
`reports/review-final-tests.xml`, `reports/review-final-source-proof.json`.
The combined targeted review tests also passed; Ruff is clean. Current changes
and limits are described in `docs/review-followup-20261115.md`.

Fixed the real-registry profile test leak, inaccurate web help, live custom-tool
fingerprint cache refresh, callable-source detection, unbounded custom definition
imports, and snapshot diff consistency/resource/completeness/reply-size defects.
TUI booleans can disable a true default and current Textual selection sentinels
are handled. Native traffic readiness now reports effective routing honestly.

The web console uses daemon-owned tool schemas, per-request socket binding,
token/cookie rotation, stale-response rejection and per-workspace action logs.
It supports workspace selection/new/start/save-or-discard deletion, presets,
coverage/evidence, BBOT/Trickest/DAG and approved Burp handoff. Stop remains
responsive during other long operations. Closing the web client preserves owned
daemons. HTML/JS assets are packaged; scripts are same-origin under CSP.

Preset CRUD/selection/lint is available in CLI/TUI/web. Runtime tool validation
belongs to the selected daemon, including newly added custom tools. No preset
selection or preview launches jobs. Browser checks with synthetic local data
passed; `reports/review-browser-smoke.json` records the observed flow.

The native adapter refresh passed **21 loopback scenarios**; 32 target adapters
still need appropriate fixtures/targets. Existing user sessions were not
restarted or deleted. The browser and daemon processes used for testing were
private disposable fixtures and were cleaned up. Real hosted Trickest, Burp MCP,
deployed rotation and fresh-image installation proof remain separate gates.
Historical sections and counts below describe earlier source revisions.

## Profile selection, deletion and workflow review — 2026-11-15

The top Profile dropdown selects a daemon directly. Delete profile confirms the
operation, protects unsaved managed sessions with a save/discard choice, stops
only the recorded owned process, removes registration and archives workspace
files. External sockets are removed only as connection shortcuts. Deleting the
last entry leaves an empty UI with New (N) available; `tui --restore-profiles`
restores removed shortcuts. Preference writes are private, locked and atomic.
Mouse/keyboard selection and dialogs are checked at 150×45 and 80×24.

A targeted public-source review of Osmedeus, BBOT, reconFTW, Sn1per, Reconmap,
SpiderFoot, Nettacker and reNgine informed pipeline preview, JSON/YAML workflow
files, observed stage progress/counts/timing and explicit downstream skip behavior.
The review scope, pinned source links and what remains deferred are documented in
`docs/framework-review-20261115.md`. No third-party framework code was executed or
copied into Warden. No browser control server was needed or exposed.

Dynamic evidence: `reports/pipeline-cli-smoke.json` records real HTTPx/Katana
through CLI and IPC on an owned loopback HTTP fixture, with zero jobs/requests
from preview and successful explicit execution. `reports/profile-delete-stress.json`
records 30 daemons × 105 live fixture processes (3,150 total), isolated deletion
with the other 29 sessions unaffected, archived files and zero live leftovers.
This measures orchestration, not the resource demands of 3,150 real scanners.
The Windows-mounted checkout regression passed **1,311 tests / 24 subtests**.
The final expanded regression passed **1,315 tests / 24 subtests**, with no
failures or skips, on a hash-identical copy on Linux storage. Source hashes
remained unchanged throughout that run; see `reports/profile-final-tests.xml`
and `reports/profile-final-source-proof.json`. Extra cases cover stale deletion,
reopening after default-profile removal, last-profile recovery, newly discovered
workspaces and replies arriving after TUI shutdown. Ruff and diff whitespace
checks are clean. The refreshed native sweep passed **21/21** loopback scenarios;
32 target adapters still need other fixtures/targets. The idle Freebuff daemon
was reloaded and reports 61/61 executables ready. The separate existing user
daemon retained its 5 jobs and 1 candidate and was not restarted.

## Native execution and custom tools — 2026-11-15

The public CLI starts the daemon in native mode. Scope filtering and the shared
HTTP meter are opt-in; path-keyword, method, template and native-flag approval
gates are retired. Exact arguments replaces generated argv. Older explicit
metered library callers retain compatibility. Private files, valid argv, process
identity, bounded buffers and workspace isolation remain engineering checks.

F4 opens guided custom-tool creation/edit/import, parser preview, configured help,
installer commands and roster selection. Data-only YAML/JSON definitions support
URL/host/path/text input through argv/stdin/files, native controls/defaults,
lines/JSONL/JSON/CSV/regex/raw output and real progress patterns. Running/queued
jobs freeze their adapter so reloading/removing definitions cannot change their
parser or native exit-code contract. Reports remain in memory and support explicit
export and SQLite save. See `docs/custom-tools-20261115.md` and `examples/tools`.

Native FFUF POST/admin-path execution passed on the owned loopback fixture.
The user's original wordlist and `/admin/FUZZ` preview are accepted without
sending requests. Guided setup/selection/launch passed at 155×52 and 80×24.
CLI import, custom installation, native help, multiple flags with literal shell
characters, typed defaults, parser formats, file/stdin streaming, binary reports,
case preservation and saved report bytes have executable integration tests.

The 30-daemon × 105-job load test passed again with 3,150 simultaneous processes,
30 TUI profiles checked, independent candidates, isolated cancellation and no
live fixture processes left after cleanup. All 61 configured executables are
launch-ready in this environment. This does not prove scanner resource costs or
a clean Kali-image installation.

The final test totals and proof inventory are in `reports/custom-tools-tests.xml`,
`reports/native_loopback_adapter_matrix.json` and
`reports/workspace-stress-custom-tools.json`. Counts in older sections below are
historical. Real Burp MCP, hosted Trickest, deployed rotation and target-dependent
adapter proofs remain deferred; they are not claimed as live-certified here.

Final validation: **1,297 passed / 24 subtests passed**, no failures or skips;
Ruff and `git diff --check` clean. The native loopback sweep passed **21/21**
configured scenarios, with 32 target adapters needing other fixtures/targets.
Current fingerprinted coverage is **21 verified / 34 unverified** including the
two source scanners. Unverified adapters remain launchable in native mode; a
binary being installed is distinct from positive scan/parser evidence. The source
contains 88 Python modules / 17,754 lines.

## Process identity and multi-workspace capacity — 2026-11-15

The latest source has **82 Python files / 16,368 lines**. **1,272 tests and 24
subtests passed**, followed by 21 focused TUI/process checks after final display
adjustments. Processes exposes Job ID, PID and Workspace, with K/button stop
controls bound to the selected daemon instance. Workspaces shows daemon PIDs and
running/queued counts. The capacity bounds are now 64 managed workspace records
and 256 parallel jobs per workspace/host; defaults stay at three.

The final real load test passed **30 daemons × 105 jobs = 3,150 concurrent local
fixture processes**, including TUI isolation, independent candidates, rejection
of a cross-instance stop, single-job/workspace cancellation isolation and zero
live fixture processes after cleanup. A separate actual-binary TUI/IPC test
showed FFUF, Katana, Feroxbuster, Gobuster and HTTPx PIDs together, stopped FFUF
with K, and confirmed the other four remained running. This proves orchestration
at that process count; real scanner CPU/RAM/traffic costs still require hardware
benchmarking. Process sampling is batched off-loop with direct Linux tree walks.

Metered HTTP jobs use actual shared token buckets without reserving idle RPS;
native protocol rate reservations remain separate. Active jobs are prioritized
above completed history. New workspace limits persist across restart. The idle
Freebuff daemon was refreshed; the older daemon holding user session state was
retained. See `docs/process-capacity-20261115.md` for operation and evidence.

## Latest verification of the completed core — 2026-11-14

This checkpoint supersedes older totals below. Production source is 80 Python
files (16,161 lines), with 53 target adapters and two source scanners. The final
suite passed **1,267 tests and 24 subtests**, with no skips or failures in the
tested Freebuff environment; Ruff and `git diff --check` passed.

The native-input audit passed **5,384 cases across 332 mapped controls**. All 50
launchable TUI forms accepted their tested native input; three existing launch
gates stayed enforced. Acceptance of flags is separate from a positive parser
smoke. The full 55-tool native/runtime comparison recorded **39 positive paired
runs**, **12 environment-dependent cases**, **3 intentional gates** and one
inconclusive Masscan loopback run. Separate positive Warden proofs passed for
KXSS and Subzy. Other tools retain activity/elapsed/output reporting without
inventing a percentage. Verification is specific to recorded execution inputs
and dependency fingerprints, not every possible flag combination.

The refreshed registry reports **41 verified / 14 unverified** adapters, with
26 measured HTTP proofs and two native percentage-progress proofs. The remaining
tools use activity/output/elapsed status without inventing a percentage. The
wheel built, installed in a new isolated virtual environment, passed `pip check`
and verified all seven packaged NoMore403 payload files. This is a package check,
not a full clean-Kali toolkit installation.

HTTP payload wordlists now pass without a path-only blacklist or rewriting.
The reported `/home/user/wordlist/aspxorwa` passes preflight on the visible
daemon without creating a job. Scope/rate and sensitive-URL rules apply to
generated requests; held requests are counted separately and excluded from
candidates. FFUF exposes path/query/hostname/body/header templates and repeated
native `-H`. Eight standalone/native request comparisons, including HTTPS,
matched origin records exactly. Three actual TUI/IPC template checks each
produced four candidates and four measured requests. Both idle daemons were
refreshed with scope preserved. Existing TUI processes must be reopened.

NoMore403 now receives packaged pinned payload data and parses its observed
live table output. Its read-oriented `--technique` control is selectable; the
path-case fixture passed both standalone and inside Warden. See
`docs/fuzzing-verification-20261114.md` for exact contracts, reports and limits.

Real local proof also passed for selected HTTPx → Katana through the TUI, daemon,
meter, run filters and export. Identical response bodies no longer suppress
parameter URLs in the parameter-URL recipe: Katana's native `-duf` is exposed
and enabled there unless explicitly disabled. Four measured requests matched
four fixture hits. Stock BBOT 2.7.1 active-HTTP launch and attach passed using
10,221 bytes copied from its genuine line-delimited `output.json`, with the same
two scoped candidates. BBOT 3.x remains a separate migration.

The actual x8 installer built and probed pinned Rust source in isolated private
directories. The idle Freebuff daemon was reloaded only after checking it held
no engagement state or keys; the existing scope was preserved. It now reports
protocol version 2, previews, selected pipelines and asynchronous snapshots.
The readiness roster now includes source scanners and separate BBOT/Trickest
integrations. Both Trickest names resolve to `trickest-cli` and use the same
token gate; readiness identifies the correct launch command and binding need.
Setup reports 61 configured tool entries and no degraded environment on this
machine. This is not proof of setup on a fresh Kali image.

Remaining limits: hosted Trickest, real Burp MCP and deployed IP rotation remain
explicitly deferred. Tools lacking current positive proof remain unverified, including
the three intentional gates (cloud_enum, kiterunner, smuggler), provider/API/OOB
cases, ASNMap credentials and Masscan positive discovery.
Broader catalog entries labelled install-only are not launch adapters. Cloud
posture consumption is report ingestion; arbitrary aws/az/gcloud commands and
ungoverned legacy shell pipelines are not exposed as target jobs. Optional WAL
recovery, an attack-surface graph and BBOT 3.x are not implemented by the event
journal or the typed pipeline engine.

See `docs/build-completion-20261114.md` for operation, binding formats, limits
and repeatable verification commands. Historical report totals below must not
be treated as current certification.

## Native flag acceptance follow-up — 2026-11-14

Fixed the reported `-t 11, -mc 200-299,301` case across typed scalar controls,
and adjacent-flag boundaries in structured name/extension/parameter lists.
Literal text/regex/path commas remain unchanged. The expanded audit includes
shared controls that the previous tool-specific audit missed: **5,342 cases
across 327 mapped controls pass**, and every one of the **50 launchable TUI
forms** accepts its tested native flag set. The three existing launch gates
remain enforced. All 53 argv/interface audits and all 252 tool-specific native
parser probes pass. **1,208 regression tests and 22 subtests pass**.

WhatWeb's shared-meter form limit and explicit native concurrency now agree
with the daemon. Actual local proof passed with 11 native workers and a shared
limit of 2; measured requests equal origin hits. Offline errors show the
selected socket, and required form fields are explained separately from defaults.

Masscan now exposes bounded `--wait` (0–300 seconds; default 10) and setup builds
a pinned, hash-checked nonblocking-capture backend privately. The old binary
could hang after sending finished; patched shutdown tests complete. No system
Masscan executable is replaced, and a scan cannot fall back to an unreviewed
build after setup fails. Later raw scans returned no services, so the latest
positive-discovery smoke is explicitly incomplete rather than marked verified.
The private backend also ignores implicit system configuration. A no-probe
config-echo test proved that the stock tool merged an unselected global target
and the private tool did not. Neither the real system config nor `/etc` was
changed; evidence is in `reports/masscan-defaults-live.json`.

The repeated authorized HackerOne sweep accounts for all 53 target adapters:
28 completed with candidates, 14 without candidates, 6 reached deadlines,
ASNMap needs its provider key, 3 are intentionally gated, and Interactsh is a
listener. Detailed commands, flags, traffic, hashes and limits are retained in
`reports/native-flags-live-20261114.json`. TUI-only selection proof is in
`reports/all-tui-native-forms.json`; exact screenshot proof is in
`reports/screenshot-flags-live.json`. Some external rows predate targeted fixes.
Hosted Trickest, rotation and real Burp MCP remain deferred.

## Cross-tool native flag audit and live retests — 2026-11-13

The latest snapshot passes **647 tests and 22 subtests**. All 53 adapter argv
builders match the installed tools' help. All **251** reviewed controls pass
the raw-native → shared form → argv contract audit and native parser probes.
The sections below are historical checkpoints with older totals.

Fixed standalone comma separators and reviewed single/double dash aliases
(including GAU `--subs , -mc 200`), plus a stale TUI post-launch refresh race.
Wfuzz now emits actual result URLs with its field printer; target banners and
unresolved FUZZ placeholders cannot become candidates. SubJS follows bounded
redirects through the scope-gated meter and resolves scripts against the final
page URL. URLFinder accepts native rate settings without unsupported auth flags.
ASNMap now requires the session PDCP_API_KEY before launch and receives it via
the subprocess environment, with output redaction. No interactive login is opened.

Arjun --stable is now an explicit option rather than a hidden override of
threads/delay. Incompatible controls fail clearly. Empty and crash-prone
single-parameter wordlists are rejected before launch; a single parameter works
with native -c 1. Graphw00f's exact negative-completion message allows its native
exit 1 to finish successfully only without error diagnostics; the original exit
code remains visible. Other failures remain failures.

The authorized, bounded HackerOne sweep reviewed every target adapter:
**30 completed with candidates; 14 completed without candidates; 4 reached
deadlines (Amass, GAU, Waymore, Dalfox); ASNMap needs its provider key; 3 retain
their intentional scope-routing gates; Interactsh is an external listener.**
This is not a clean vulnerability assessment or proof that every positive
parser works on that public target. Katana and URLFinder reached the 200
candidate audit cap. Masscan returned no ports in this WSL environment.
Per-tool commands, native flags, traffic, diagnostics and execution hashes are
in reports/native-flags-live-summary.json and its source reports. Some rows
precede later targeted fixes; their original hashes are retained.

All **21** built-in loopback adapter checks passed. Additional positive local
proof passed for Arjun, Graphw00f and Dalfox; nine TCP/TLS/DNS cases; FFUF's exact
reported native-editor input; Nmap TUI service detection; CLI/IPC native syntax;
KXSS URL-list jobs; Gitleaks/TruffleHog source jobs; HTTP evidence persistence;
and Subzy's HTTP/TLS/scope/redirect routing. No out-of-scope fixture was contacted.
Only actual positive smoke evidence refreshes verification badges.

Hosted Trickest, cloud IP rotation and real Burp MCP tests remain deferred as
requested. The external timeout cases and missing credential are unresolved
verification limits, not silently marked verified.

## Flexible native parsing and multiline editor — 2026-11-13

Reproduced the reported `-mc 200,-fs 0` error: the old parser consumed
`200,-fs` as one status-list value and then incorrectly described `0` as a flag.
The shared parser now recognizes known comma/flag boundaries in numeric and
enum values, accepts comma/space list values, zero filters, compact numeric
switches and multiline input. It preserves literal regex/text/path strings.
Expanded token counts remain bounded, and unmanaged flags remain rejected.

Every target-tool form now uses a five-row wrapping native-flags editor. Enter
edits, Ctrl+Enter applies/selects, and tool launch remains explicit on the main
screen. Native drafts survive reopening/editing a tool, without duplicating
native-derived values into conflicting form presets; workspace switches clear
the drafts. Explicit independently entered form/native conflicts still fail.

Added ten reviewed FFUF controls: match/filter regex, filter combination mode,
match/filter response time, native delay/range, wordlist-comment handling,
Dirsearch wordlist compatibility, stop-on-all-errors and per-job native duration.
Total native controls: 250. Delay/time values are validated and bounded.

The exact reported input passed a real multiline TUI → IPC → FFUF → HTTP meter
test. The zero-byte response was actually probed and excluded by `-fs 0`; the
non-empty PHP match remained. Four metered requests equaled four origin hits.
Quoted regex text containing comma+flag characters was retained unchanged.
See `reports/native-editor-live.json` and `scripts/smoke_native_editor.py`.
Final validation: **622 tests and 22 subtests passed**. All 53 argv/help audits
and all 250 native parser checks pass. Ruff, compilation and whitespace checks
pass. The TUI dependency floor is the tested Textual 8.2.8 API baseline, which
supports the wrapping multiline editor and Python 3.11+ project requirement.

## Native flag syntax in CLI, TUI and daemon — 2026-11-13

Previously native tool settings had to use Warden's renamed option fields.
There is now a Native flags input at the start of every target-tool form and
`run TOOL TARGET -- <native flags>` support in the CLI and TUI command bar.
CLI run/smoke/monitor-start also accept a quoted `--native-args` string. Direct
IPC accepts a bounded string or argument array. All paths normalize through
the same parser before existing validation; scopes, routing, output formats,
required files and declared limits remain enforced.

The parser recognizes 444 native option aliases across the adapter roster,
85 existing managed switch entries, Nmap scan-type switches and Naabu service
switches with its working backend. It handles compact short values, aliases,
equals syntax, repeated list values, quoted paths and integral duration units.
Conflicting native/named settings fail clearly; values are never shell-evaluated.
Unknown/unexposed flags and target/output/child-command overrides remain explicit
errors rather than a bypass around Warden's scope and parser contracts.

Real CLI → IPC → Nmap and FFUF positive checks pass, including a spaced wordlist
path. Direct IPC HTTPx native flags pass through the shared meter and produce a
candidate; a target override is rejected before a job is created. The real TUI
native-flags input → IPC → Nmap check also passes with SSH version evidence.
Evidence: `reports/native-syntax-live.json` and `reports/warden-nmap-service-live.json`.
Final validation: **577 tests and 22 subtests passed**. Ruff, compilation and
whitespace checks passed. A fresh venv installation used the installed package,
passed dependency checks and loaded the native parser/catalog successfully.
The empty daemon was reloaded with its prior scope unchanged. Reopen existing
TUI clients to load the new Native flags form field.

## All-adapter controls and traffic contracts — 2026-11-13

All 53 target adapters have an explicit traffic contract and shared CLI/TUI
option metadata. There are 240 reviewed native controls across 51 adapters;
CTFR and KXSS explain their lack of additional tunable native flags. Tool forms,
the F2 inspector, job detail and progress distinguish measured HTTP requests
from native protocol activity, passive-provider queries and local processing.
Actual reported progress percentages take precedence over activity counters.

Added useful TLS protocol/certificate/scan controls, DNS resolver/timeouts,
HTTP response-size/matcher/duration controls, passive subdomain inclusion,
native Naabu packet rate/scan controls and timeout/concurrency settings for
the existing blocked adapters. The cloud_enum, Kiterunner and Smuggler launch
gates remain enforced; adding form settings does not create an outbound route.

Live testing caught Naabu's advertised-but-unimplemented service flags. Warden
uses its bounded Nmap integration instead, including IPv6, dependency checks
and failure propagation when Naabu swallows a child error. Naabu hostname scans
pin a resolved IP before execution; output remains resolution-checked and is
attributed to the requested hostname. Native service probing is not reported
as metered HTTP traffic.

Cero/TLSx default to one worker and five-second connection timeouts. RustScan
defaults to two explicit ports rather than all 65535. Shuffledns' Massdns child
can read private inputs during root execution; its broken custom-port trusted
resolver syntax is rejected before launch with a supported-format explanation.

All 240 controls passed standalone parser checks; TestSSL's four controls were
checked by a real local TLS scan because help cannot be combined with flags.
Nine positive real Controller TCP/TLS/DNS cases pass in
`reports/native-protocols-live.json`, including Naabu OpenSSH version evidence.
Final validation: **489 tests and 22 subtests passed**. All 53 adapter command
audits pass, including the fixed Massdns child option. Ruff, compilation and
whitespace checks pass. Real TUI → IPC → Nmap service detection and TUI → IPC →
Dirsearch/shared HTTP meter checks both pass; Dirsearch recorded ten metered
requests matching ten origin requests. The native-protocol sweep was rerun on
the final source bytes and all nine cases passed.

This is not live verification of all 53 adapters on engagement infrastructure
or support for every native switch. Burp, hosted Trickest and cloud rotation
live acceptance remain deferred as previously requested.

## Native protocol scan support — 2026-11-13

The operator approved native protocol limits and separate traffic reporting.
Nmap now exposes service detection (`-sV`), service probe intensity (0–9),
top-port selection and port-discovery parallelism through the same validated
TUI/CLI schema. This brings the native mapping table to 191 controls. Explicit
ports and a top-port count are mutually exclusive; intensity requires service
detection. Defaults include `--max-rate 50 --max-retries 2 --host-timeout 300s`.
Hostname targets are pinned to one resolved address; IPv6 gets `-6`.

Native protocol jobs expose `traffic.mode=native-protocol`, effective limits
and an unset HTTP request count. Nmap port-scan limits do not constrain service
probe HTTP RPS. HTTP adapters retain their shared meter. Nmap service candidates
retain service names and native version text, including commas in that text.
Candidates remain unverified until operator verification.

Four new focused tests pass. All 53 adapter argv/help audits pass, as do Ruff,
compilation and whitespace checks. `scripts/smoke_nmap_service.py` passes with
real TUI selection, option form, IPC, Nmap `-sV` and a local OpenSSH banner.
It records positive service/version evidence and honest native traffic metadata
in `reports/warden-nmap-service-live.json`; no engagement target is scanned.
The three IPC/DAG/TUI/export end-to-end tests pass in isolation. A combined suite
run stalled in that group and was stopped for diagnosis; the remaining suite
rerun was stopped beyond 80% at the operator's conservative wall-clock cutoff.
The 108-test focused adapter/options/route suite passed. Do not treat the prior
417-test result as a pass for these
new source bytes until that rerun finishes.

Native help is broader than exposed controls: unsupported switches still need
reviewed mappings. This change does not claim every native flag or adapter has
been live-verified. Burp, hosted Trickest and rotation acceptance stay deferred.

## Standalone native flag audit and controls — 2026-11-13

All 53 current target-adapter executables were resolved and inspected outside
Warden: 52 exposed native flag help, while KXSS reads URL stdin without options.
The wider 101-entry catalog was inspected too; missing tools and broken
launcher/dependency states remain explicit in the captured inventory. Trickest
resolution uses the installer's canonical `trickest-cli` binary name. Help
inspection does not execute a hosted workflow or prove scan compatibility.

Implemented 187 reviewed native option mappings across 45 tools, in addition
to existing adapter settings. Forms, CLI run/smoke, TUI typed commands, watches
and daemon builders share typed metadata and validation. Current roster tools
also expose applicable process/meter settings. F2 opens searchable native help
with configurable/managed/not-exposed dispositions; `warden flags TOOL` and
`--json` inspect the packaged evidence without a daemon. Raw arbitrary argv is
not accepted. Target, routing, scope and parser/output ownership remain intact.

Fixed Gospider's site-vs-request concurrency mapping, Go positional flag order,
default replacement, unit/repeat/equals argument encoding, conflicting positive/
negative filter modes, and percent escaping in generated CLI help. Dirsearch's
force-extension switch works with ordinary wordlists; SubJS timeout reaches its
mediated fetch as well as the local parser. Unsupported dangerous or parser-
breaking native flags stay visible with their disposition instead of being
silently passed. No native verification badges are awarded from help alone.

Validation: **417 tests and 22 subtests passed**, Ruff, compilation and diff
checks passed. All 53 argument-vector audits passed. All 187 added mappings
passed standalone parsing checks, with mutually exclusive modes checked
separately. TestSSL disallows flags with help, so its timeout controls were
tested in a real loopback TLS scan. Fifteen further standalone manual commands
produced expected positive local output: HTTPx, FFUF, Gobuster, Feroxbuster,
Dirsearch, Gospider, Hakrawler, SubJS, WhatWeb, Nmap, RustScan, Cero, TLSx,
SSLscan and Nuclei. These were native subprocesses, not Warden jobs.

A separate real TUI form → local IPC → Dirsearch → shared meter → candidate
test passed with the configured extension, force-extension, status and timeout
values. Ten metered requests equaled ten origin requests. Fresh venv package
installation, dependencies and the installed native-flag JSON resource passed.
The empty engagement backend was reloaded with its existing scope; no engagement
scan was submitted. Real Burp, hosted Trickest/cloud rotation and clean Kali
image installation acceptance remain deferred. This is not live engagement
verification of every adapter or every possible flag combination.

## Tool option forms and managed engagement workspaces — 2026-11-13

Implemented the requested option-popup/watch/plugin/workspace update. Space on
a configurable roster tool opens a typed form; Apply selects it and Cancel does
not. E edits retained per-tool settings. R submits only the explicit selection,
with frozen per-tool options. Workspace switching clears flags and approvals.
The schema includes both core MVP options and declarative ToolSpec options;
tools with no configurable options still select directly. Required files,
integer bounds, choices and dependent approval switches are validated. Rates
are labeled per second, with separate packet/DNS labels where relevant.

New reviewed native controls: FFUF recursion/depth/strategy; Nmap TCP connect/
SYN/ports/timing; Katana depth/JavaScript parsing; Nuclei severity/tags with
reviewed local HTTP templates. Arbitrary argv and NSE scripts are not exposed.
Trusted plugins can declare custom OptionMeta fields and automatically receive
the same form. Missing metadata is a plugin load error; declared required
fields/bounds are checked again before argv construction. Plugin instructions
and the scaffold now advertise only options actually consumed by their builder.

N/New creates an explicitly authorized engagement workspace with private scope,
socket, log and data root. A registry persists its metadata across TUI restarts.
Readiness is probed with the per-start workspace identity; no scans auto-start.
Workspaces lists managed/external sockets, state and counts, with Switch/Start/
Stop controls. Pending startup can be cancelled and cleaned up. Ready daemons
survive detach. Only owned managed process identities may be stopped. Nonempty
sessions require a complete final save or explicit discard; failed saves retain
the closed daemon and its results for retry. Scope edits require new authorization.
Restart begins an empty session; there is no snapshot restoration in this change.

Watches uses the focused tool's saved options, explains baseline/diff behavior,
and retains highlighted new-asset alerts. Regression testing exposed an actual
stop race: cancelling a monitor while awaiting a runner that consumes cancellation
could leave the monitor sleeping. Monitor and DAG job waits now shield the child
runner so producer cancellation reaches its cleanup. Deterministic stop/shutdown
regressions and the real local watch baseline/diff/stop test pass. The UI test
waits for its event cursor rather than assuming a timer poll has already finished.

Final validation: **351 tests and 22 subtests passed**, Ruff, compilation and
diff whitespace checks passed. Four real local binary checks passed: FFUF found
a nested recursive path; Nmap connect found the fixture port; Katana honored
depth/JavaScript argv; Nuclei matched the reviewed fixture with severity/tags.
HTTP meter counts equaled fixture origin hits. This is not a live SYN scan proof.
Real workspace subprocess tests cover create/readiness, persistence/restart,
authorization, changed-scope/stale-identity rejection, timeout/cancellation cleanup,
save-failure retention, final SQLite save, GUI lifecycle and external-stop refusal.
Compact dialog controls were checked at 80×24. A fresh Python venv package install
with dependencies passed; a clean Kali image installation was not performed.

The previously empty Freebuff backend was reloaded with its existing scope and
the final source. Jobs, candidates, watches and runs remain zero. Other Warden
copies were not changed. Deferred real Burp, hosted Trickest and cloud-rotation
acceptance remain deferred; this update does not re-verify all native adapters.
The existing source-fingerprint invalidation policy still applies to their badges.

## TUI panels and daemon profiles — 2026-11-13

Supersedes the earlier TUI-only A/B/D scope below. The requested scroll fix,
candidate panel/filtering, optional coverage, per-job output, explicit watches
and Option A daemon-profile switcher are implemented. Processes and coverage
update incrementally; process columns fit their pane and full metadata is in
job detail. Original candidate IDs survive filtering and paging. Export view,
CLI and TUI commands support explicit filtered NDJSON/CSV/Markdown exports.
Ordinary save remains a complete snapshot and is never implicitly narrowed by
a view filter. Old backends reject filtered exports before writing output.

Coverage is hidden and unpolled by default. W opens a watch confirmation with a
configurable interval; NEW ASSETS alerts are highlighted in Events and counted
in the summary until read. Watches has a stop action. Profile P switches among
configured UNIX sockets without starting daemons/tools; target, selection, event
cursors and caches reset. Requests stay bound to their originating socket and
delayed old replies are discarded. Auth-header profiles remain a separate feature.

Validation: **337 tests and 22 subtests passed**, Ruff/compilation/diff checks
passed, and normal installation with dependencies into a fresh Python venv
passed. Real local IPC tests exercised a monitor baseline/diff/stop and two
independent daemon processes with separate candidate/breaker state and filtered
export through the dialog. Layout checks cover 80×24 candidate rows/controls.

The empty running backend was reloaded using its existing authorized scope.
The live client sees 53 roster rows, the filtering capability and 263 coverage
rows when explicitly enabled. Live jobs/candidates/watches/runs stayed zero;
no engagement scan or external notification was submitted by this acceptance
check. See README for named profile setup and the supplied JSON example.

Native adapter badges follow the existing package-fingerprint invalidation
policy; these UI/API checks are not fresh native-adapter smoke evidence.

## TUI-only A/B/D update — 2026-11-13

The TUI now has a complete target-adapter roster with stable cursor/selection,
running/queued/idle/blocked states, highlighted running rows and newest visible
job candidate counts. It starts with no selection and no target. Space toggles
the focused roster row; T/Target opens target entry; Enter/R/Launch submits only
the explicit selection. X/Clear clears selection, not jobs. Required extra tool
options remain available through the existing command input. Target shaping is
logged and remains subject to daemon scope/authorization checks.

Command input is focused on mount and visibly labeled. Startup lists tool groups
and key hints. F1/Help and roster ? open scrollable help. Input typing keeps its
normal spaces, letters, question marks and Enter. Narrow layouts stack roster
and activity so tool states remain visible; coverage returns on wider terminals.

The change is limited to TUI A/B/D, its interaction tests and documentation.
Parameter-only filters (C) and the new recipe (E) remain deferred. No daemon,
candidate-filter, exporter, recipe or adapter implementation was changed.
Fresh package source invalidates old adapter badges under the existing global
fingerprint policy; native adapter smokes were not repeated for this UI-only work.

Nine added interaction/target tests cover no startup launch, exact selection,
host/URL shaping, blocked tools, target cancel/validation, command typing, help,
repeated launch keys, rejection/disconnection, live state/cursor preservation,
resize behavior and an actual daemon IPC boundary with local fixture commands.
A read-only attachment to the running daemon showed 53 roster rows and zero
jobs before/after. No engagement scan was launched by acceptance testing.
Final fresh-process suite: **314 tests and 22 subtests passed**. Ruff, compilation
and diff whitespace checks passed. A source-manifest comparison confirms that
`src/warden/tui.py` is the only package source file changed in this TUI update.

## Latest continuation: 2026-11-13 route audit

This section supersedes the historical measurements below. The final-source
regression suite passed **305 tests and 22 subtests**; Ruff passed. The existing
Arjun/Commix fixes were retained and exercised with native tools in the controlled
loopback lab. SubJS's mediated-fetch route is retained and working.

Refreshed combined evidence: **42/55 entries verified** (53 target adapters plus
two source scanners), with 13 still unverified, including three intentional
launch blocks. All **61/61 declared tool commands** launch on this machine;
this does not override the three scope/transport gates. The general native
loopback matrix passed 21/21 checks; specialized tests cover the other verified
entries. BBOT 2.7.1 launch/attach and normal installation into a fresh Python
venv also passed. The updated daemon is running with zero jobs/candidates and
the existing authorized hackerone.com apex/wildcard scope.

- Subzy remains an HTTP adapter. Setup builds pinned upstream v1.2.1 as private
  `warden-subzy`, adds a mandatory explicit proxy callback, removes scan-time
  fingerprint downloads, and stages bounded local fingerprints in the job's
  private workspace. The downloaded default dataset is commit- and SHA256-pinned.
- Five native Subzy checks passed: HTTP, HTTPS with upstream verification,
  out-of-scope redirect rejection, sensitive-path redirect rejection, and a
  nonzero exit without a proxy. HTTP/HTTPS each recorded one request and one
  origin hit; the outside sink received zero hits. These are controlled response
  fixtures, not proof of a real exploitable dangling CNAME.
- Kiterunner, Smuggler and Cloud Enum have explicit launch gates in their specs,
  exposed by adapters/tools/doctor and rejected before job insertion. A `.kite`
  file alone cannot fix Kiterunner's unmediated static HTTP scan client.
- The generic route-contract regression covers every metered adapter. A new
  adapter must declare a supported route or an explicit block.
- Arjun preserves bracketed and trailing-punctuation parameter names. PATH
  priority is deterministic and idempotent. Plugins cannot combine target stdin
  with a prompt reply. DNS wordlists permit admin/auth/reset host labels; HTTP
  path protections remain enforced. Every DAG wordlist is checked before nodes
  start. Wordlist lines are bounded; wordlist, rotation-binding and cloud-resource
  scope readers reject named pipes without waiting for a writer.
- The native daemon/CLI workflow test passed with five candidates, 31 admitted
  requests and zero verified findings in its snapshot. Live Burp, hosted Trickest,
  deployed cloud rotation and clean Kali image acceptance remain deferred/open.

The remaining original-v1 feature gaps listed below still apply. Package source
changes invalidate badges; current measurements must come from refreshed smokes.

## Earlier review history

Reviewed across 2026-11-11–12 (IST) on Kali WSL / Python 3.14.
Use `bash freebuff.sh` to select this source and its private runtime. Another
installation's console script or an already running daemon can select older
code. Save and restart existing daemons after source changes.

Latest re-audit: all 60 authoritative Python source files (10,319 physical
lines) were reviewed; 23 regression tests were added. Smoke requests share the
parent scheduler/governor and remain visible/killable. CLI/TUI input reads are
bounded and accept UTF-8 BOM files. Duplicate scope rules, root-dot
normalization, evidence pin replacement, nonregular plugin inputs, runtime
HTTP plugin registration and fragmented/error MCP replies were corrected.
The TUI remains responsive during a pending smoke. All normal tool launches
now use cleaned private tmpfs workspaces to contain default reports/caches.

This is still not the full original v1 implementation: account-based cloud
orchestration, active kit wrappers, general workflow-to-recipe translation,
the broader adapter catalogue, uniform peer verb/filter/extension controls,
general re-authentication/heartbeat recovery and status/content monitoring
remain incomplete. See the detailed re-verification report for the requirement
mapping; passing checks do not mean every original requirement is complete.

## Requirements retained

- Kali WSL installation, CLI and TUI; automatic local tool inventory/install,
  per-tool degradation, private socket ownership, optional Windows-side kit.
- Explicit authorization and exact/wildcard/CIDR scope; no automatic widening.
- Candidate-only output, manual proof references, memory-first state and explicit
  save/export. HTTP evidence is also opt-in and memory-first.
- Shared actual HTTP token bucket, global/host/job limits, host concurrency,
  safe retries, host cooldown/AIMD and host-specific failure circuits.
- Reviewed stock BBOT 2.7.1, read-only output attachment, gated workflow-specific
  Trickest, conservative v32 coverage and manual Burp verification.

## Implementation changes in this review

| Area | Implemented behavior |
| --- | --- |
| Source jobs | Explicit source-root authorization, private bounded snapshots, Gitleaks/TruffleHog offline scans, file/line/rule/hash candidates, secret-free logs, cleanup on cancellation |
| URL-list jobs | Whole-list scope preflight, bounded DAG, full URL stdin, proxy-enabled pinned `warden-kxss` build, endpoint leads |
| HTTP evidence | Opt-in bounded text capture, redaction/truncation flags, encoded/binary-body withholding, same-job operator association, method/body Repeater payload, snapshot schema 3 |
| Adapter inventory | Six older core tools now share inventory/smoke contracts; Naabu retains central pinned-resolution checks |
| HTTP routing | SubJS mediated document fetch; Subzy remains HTTP and gated; TLS-only exemptions are distinct from unsafe direct HTTP exemptions |
| Ephemeral tool files | Normal launched tools use private tmpfs HOME/data/cache/config/cwd and cleanup; default reports and sessions do not bypass explicit save |
| Progress | Bounded CR/LF record reader, oversized-record recovery, native counters only; unknown totals remain indeterminate |
| SecretFinder | Missing dependency repair plus multiline stdout/stderr withholding to avoid credential leakage |
| Plugins | Owned, non-group/world-writable directories and files; symlink rejection, callback/field validation, reserved-name protection; Python plugins remain trusted code |
| Installer | Private native HTTPX repair after Python CLI collision; same-pass fallback from incompatible apt packages to declared upstream installs; isolated Cloud Enum repair |
| DNS inputs | PureDNS consumes resolver/trusted-resolver selections and native phase rates; ShuffleDNS uses explicit mode/concurrency; MassDNS is included in dependency setup |
| TLS runtime | TestSSL capability probes use non-network Unix-socket failure instead of an unbounded localhost connection; the versioned runtime wrapper is installed/repaired automatically |
| Limits | Explicit job/run/monitor capacities plus existing candidate/event/evidence bounds; candidate detail endpoint avoids bloating list pages |
| Verification | External target smokes require explicit scope/authorization, never infer wildcards; smoke records check execution fingerprints, reject changed-on-disk code in an older loaded process, and close isolated controllers |

Earlier work retained here includes reviewed FireProx/FlareProx deployment
bindings, proxychains routes, scoped Prowler/ScoutSuite ingestion, Trickest
Mode A asset consumption, bounded reviewed local fallback recipes, OS encrypted
keyring integration, safe Nuclei template snapshots, and process-tree sampling.

## Proof obtained

- Full suite: **280 tests and 22 subtests passed** after the final package changes.
  Earlier review passes also passed 222, 230, 241, 257 and 279-test suites as coverage grew.
- Ruff, Python compilation, shell syntax and pip dependency checks passed.
- A normal isolated-build wheel included the new modules and bundled checklist.
- A fresh Python venv installed the package and all dependencies normally,
  passed pip check, and used the installed package's CLI successfully. This is
  separate from the still-open clean Kali image acceptance gate.
- Current machine: **61/61 declared tools launch-ready** through the Freebuff
  launcher. This includes support tools and source scanners, not 59 verified
  target adapters. There are **53 target adapters plus 2 source scanners**.
- General loopback adapter sweep: **21 passes, zero failures/errors**. Other
  entries are explicitly listed as needing a suitable target/fixture.
- Positive vulnerable-loopback checks cover Dalfox, Graphw00f, Wafw00f, Arjun,
  x8, CRLFuzz and SQLmap. These are controlled local lab targets.
- Real Subfinder and Cero checks passed against the user-authorized
  `hackerone.com` apex/subdomain scope. CTFR produced an earlier positive run,
  but its latest checks reported provider unavailability; it remains unverified.
  Its real `[-]` hostname prefix is now parsed, and provider errors on stdout
  are diagnosed explicitly. Noise/out-of-scope records are counted as drops.
- Additional authorized checks passed DNSx, DNSGen, Alterx and Assetfinder.
  Real PureDNS and ShuffleDNS runs resolved `www.hackerone.com` using an explicit
  system resolver list. Archive runs that returned no positive output or timed
  out remain unverified; neither condition is treated as a successful parser proof.
- Real Gitleaks and TruffleHog detected generated nonfunctional fixture tokens;
  no token was retained, original files were unchanged and snapshots were removed.
- Real KXSS URL batch: two leads, **30 metered requests / 30 origin hits**.
- Real Nuclei POST evidence retained method/body and was explicitly associated
  with an unverified candidate and saved to SQLite.
- Daemon + CLI workflow test exercised both source scanners, URL-list DAG,
  evidence selection/handoff and snapshot: **5 candidates, 31 metered requests,
  zero verified findings**.
- HTTPS metering passed for HTTPX, FFUF, Nuclei and Katana with a trusted lab CA.
- TestSSL now completes a genuine TLS run and produces scoped service candidates;
  completion-line and bracketed IPv6 parsing have regression checks.
- A live gzip response reaches its client unchanged while encoded credentials
  are withheld from saved evidence; withheld request bodies require manual handling.
- Real BBOT 2.7.1 active-http launch: one metered request and one fixture hit,
  two candidates; genuine output records parsed by attach into two candidates.
- Local MCP SSE handshake/discovery/Repeater-call test passed. This is not a
  live PortSwigger Burp session. Requested port 8899 timed out from Windows
  and Kali; the operator deferred the live check.

Adapter badges are evidence for a particular executable and current Warden
code, not a claim about every target or tool version. Code changes invalidate
badges. An empty successful scan does not earn a positive-parser badge.
`verify_adapters.py` intentionally lists tools covered by specialized scripts
as NEEDS-TARGET in its general fixture matrix; combined badges are shown by
`bash freebuff.sh adapters`.

## Acceptance gates still open

The 16 unverified adapters are grouped below. Installed/launch-ready does not
override a transport gate or substitute for a positive smoke result.

| Group | Adapters | Work/proof still needed |
| --- | --- | --- |
| Scope/transport gates | cloud_enum, kiterunner, smuggler, subzy | Reviewed outbound mediation; Kiterunner also needs a valid .kite input |
| Positive vulnerable lab | commix, ghauri, nomore403 | Actual positive command-injection, supported-DBMS injection and 403-bypass fixtures |
| Network/protocol proof | asnmap, masscan, interactsh-client | Appropriate authorized network scope, working SYN-scan lab and OOB registration/callback correlation |
| Provider/long-run proof | amass, ctfr, gau, urlfinder, waybackurls, waymore | Successful provider access and positive output; observed timeout/empty/error results were not converted to verified badges |

The operator deferred live Burp, hosted Trickest and cloud-rotation acceptance
on 2026-11-12. Their implementation remains available; no live pass is claimed.

1. Deferred: a real hosted Trickest workflow needs an operator-inspected binding, token,
   nonrecursive contract and client cloud-processing sign-off. No hosted run
   is claimed. Trickest cannot enforce Warden scope inside arbitrary workflows.
2. Deferred: real Burp MCP session acceptance needs the running extension and a
   reachable endpoint. The requested port 8899 was unreachable from Windows
   and Kali; only the launcher window was visible. The SDK/local SSE fixture is not a live
   Burp pass. Keep the endpoint configurable rather than hardcoding this port.
3. Deferred: FireProx/FlareProx need reviewed deployed gateways for live acceptance. Local
   tests cannot prove gateway TLS/redirect/header behavior or cloud approvals.
4. A fresh Kali image has not been provisioned for full acceptance. Current
   machine setup and isolated installs are not a clean-image test.
5. Unverified tool/target combinations still need suitable positive fixtures.
   Ghauri/Commix positive finding proof, Masscan under WSL, archive/provider
   combinations, takeover/desync and 403-bypass labs remain separate gates.

## Deliberately gated and remaining feature work

- Subzy, Smuggler and Cloud Enum cannot bypass request/scope mediation by being
  marked non-HTTP. Kiterunner still needs a reviewed route and valid .kite input.
- Active Windows kit wrappers remain read-only because their scripts require
  scope/output/redirect hardening. BBOT 3.x is not substituted for pinned 2.7.1.
- Pacu needs a real module/report contract; Prowler/ScoutSuite JSON ingestion is
  implemented. It is not an automatic cloud-account scan.
- Additional suggested adapters (400ok/byp4xx, GraphQL expansion, CIDR helpers,
  certstream, DNS-validator workflows and Gxss) are not all implemented here.
- No automatic remote Git dump/clone, unsafe attack-chain execution, browser
  screenshot capture or crash-resume/WAL restoration is claimed. Source and
  URL-list jobs supply reusable primitives, not unchecked auto-exploitation.
- Broad per-tool auth profiles, complete automated proof for all 263 v32
  categories and a 100% engagement-readiness claim remain outside the proven
  subset. Native DNS/TLS/raw-packet traffic is distinct from metered HTTP.
- Legacy Python-2 tools and unsupported-runtime hacks are not silently enabled.

The current build is usable for its tested paths. It is not represented as
fully verified for every tool, workflow, account and deployment.



## Full re-verification and tool fixes (2026-11-13, audit copy)

Verified by execution on the final source bytes:

- `ruff check --no-cache src tests scripts` clean; `compileall` clean.
- `pytest tests -q` -> **282 passed, 22 subtests passed**.
- `python3 scripts/smoke_matrix.py` -> **18 verified, 0 failed, 35 blocked** (`reports/smoke_matrix.log`, `reports/adapter_matrix.json`).
- `python3 scripts/lab_matrix.py --record` -> **11/11 verified** (`reports/vuln_matrix.log`, `reports/vuln_lab_matrix.json`).
- `warden adapters` -> **27 verified / 28 unverified**, each verdict carrying a recorded binary+code fingerprint.

Defects found and fixed in this pass:

1. **Matrix verdicts were discarded.** `smoke_matrix.py` redirected `XDG_DATA_HOME` to its scratch dir before running, so every pass was written to a throwaway `smoke.json`. Removed: verdicts now land in the operator's data root, as the script's own comment already claimed.
2. **`registry.compatibility()`/`smoke_results()` crashed on a string path** (`'str' has no attribute 'open'`). Paths are coerced; `warden adapters` and library callers now accept either.
3. **`httpx` resolved to the Python httpx client** (`-u` rejected, exit 2) because `~/go/bin` was missing from Warden's PATH while `/usr/local/bin/httpx` existed. `configure_path()` now prepends `$HOME/go/bin` (after Warden's managed bin). httpx verifies again.
4. **arjun never produced a candidate.** Its parser only understood `Parameters found:`; arjun 2.2 prints `parameter detected: q, based on: ...`. Both forms are parsed, and arjun's silent `--stable` probing gets a 900 s stall budget in the lab runner.
5. **commix could not run or finish.**
   - With stdin redirected it switched to "stdin" target parsing and ignored `--url`; `--ignore-stdin` keeps it on the scoped URL.
   - Its default technique mix tried file-based output first and aborted the batch when the web root was unavailable; `--technique=C` keeps the classic check.
   - After a confirmed hit it enters an interactive `os_shell` and spins on EOF forever. New `ToolSpec.prompt_reply` writes one constant answer (`quit\n`) so the process exits; detection remains the finding.
   - The hit wording `is likely vulnerable` was missing from `COMMIX_HIT`.
6. **ghauri could not fingerprint the SQLite fixture.** The lab now returns a MySQL syntax-error banner for broken statements, matching what ghauri expects; ghauri verifies.
7. **The lab's `/cmd` fixture did not behave like a shell.** It now expands only the harmless forms detectors send (`echo`/`printf`, integer `$((...))`, nested `$(echo ...)`) with no host execution, so commix's classic detector sees its marker.
8. **The smoke fixture was single-threaded**, so httpx's initial TLS probe could block the server until the wall-clock timeout. It is now a threaded server and httpx is stable.
9. **Injection/XSS tools were labelled "failed" by the plain matrix** because a static fixture cannot be vulnerable. They are now BLOCKED with a pointer to `scripts/lab_matrix.py --record`.
10. **testssl runtime wrapper** was installed via `install.ensure_tools(["testssl"])`; testssl verifies.
11. Two regression tests added: `prompt_reply`/commix flags and the arjun detection line.

Notes and limits:

- `_fingerprint` hashes every `.py` in the package, so **any source edit invalidates all recorded verdicts**. That strictness is deliberate; after changing code, rerun both matrices. The 27 verified verdicts above match the current tree.
- The 28 unverified adapters are blocked for stated environmental reasons (passive-DNS/API/OOB services, cloud-account scope, WSL raw sockets, missing `.kite` asset, or no loopback plan such as gowitness/gitleaks/trufflehog/dnsx/naabu/gau). They are not claimed working.
- A stale `sqlmap` process (7 days old, aimed at an external host) was observed on the host; it is not part of Warden and was left untouched.

## Audit fixes: finding identity, export policy, event cursor (2026-11-14)

Review of the 14 November tree (71 production modules, 14,067 lines) reproduced
two defects and one polling gap. All three are fixed here with regressions.

1. **Distinct findings on one URL were collapsed during deduplication.** The
   candidate key was `(tool, profile, url, secret-sha256)`, so two nuclei
   templates (or two checks/parameters) reporting the same URL produced one
   candidate and no drop record. `Controller._finding_identity()` now adds the
   reviewed identity fields (`template-id`, matcher, name, severity, check,
   parameter, payload, cwe) for `finding_candidate` records; assets, endpoints
   and services keep their shape-based key. Identical findings still collapse,
   and the survivor now records repeat sightings in `evidence.observations`
   (job, tool, profile) with a `candidate_repeated` event, so job provenance is
   not lost when a second job reports the same finding.
2. **Export followed a symlink to a new destination.** `export()` resolved the
   requested path before opening it, so a pre-planted link redirected the file
   and a dangling link silently created its target. It now applies the same
   policy as a database save: a symlink destination is rejected before any file
   is created.
3. **Event polling could miss a burst.** The daemon returns a bounded tail, so
   more events than the window between two polls produced a gap (the TUI showed
   the skip but could not recover it). The `events` command accepts an `after`
   cursor (validated, nonnegative) and returns only newer events; the TUI sends
   `after=last_seq` with a 500-event window, and still reports any remaining gap.

Verification for this pass: `ruff check src tests scripts` clean; three new
regressions in `tests/test_audit_regressions.py` (distinct findings, repeated
provenance, symlinked export); full suite **1,210 passed, 1 skipped, 22
subtests**. The skip is `Kali v32 index unavailable`, unchanged.

## Audit fixes: total job budget and per-capability fingerprints (2026-11-14)

4. **`timeout` now bounds the whole job, not each attempt.** The retry loop used
to hand every attempt the full timeout, so a three-attempt job could run three
times the requested budget plus backoff. `_run` keeps one monotonic deadline,
passes `min(attempt_timeout, remaining)` to each attempt, and refuses a retry
whose backoff cannot fit, failing with `total job deadline exceeded` and a
`deadline_exhausted` event that carries the attempt count and budget. A new
optional `attempt_timeout` caps one attempt and may never exceed `timeout`;
candidates collected before the deadline are kept.

5. **Fingerprints are scoped to what can change a verdict.** They used to hash
every `.py` in the package, so a TUI or daemon edit invalidated all 27 adapter
passes, while shipped native-flag data was ignored. `_code_paths()` now covers
`adapters/**`, `core.py`, `catalog.py`, `tool_options.py`, `native_catalog.py`,
`environment.py` and `data/*` (including `native_flags.json`), and excludes UI,
daemon and storage modules. Binary bytes and launcher backends are still hashed,
and a process that was started before the code changed still refuses to attest.

Still open from the same review, deliberately not claimed as done here:
non-blocking snapshot save/export, a uniform readiness/credential contract,
launching the four legacy harnesses as governed jobs, and translating imported
Trickest workflows into reviewed local recipes.

## Framework-wide fixes from the follow-up review (2026-11-14)

1. **One absolute deadline covers queue admission, preparation and execution.**
   The budget now starts in `submit()` (resolver lookups, wordlist scans and
   installs consume it), the deadline is passed into `_run`, re-checked after the
   scheduler slot is granted, and the attempt (preparation plus spawn plus
   process) runs under `asyncio.timeout(remaining)`. A job whose preparation
   overruns the budget is recorded `failed / total job deadline exceeded` with
   zero attempts and never spawns. Collectors (`_long_running`) stay exempt, as
   they were for the stall timer.
2. **`attempt_timeout` is a framework option, not a per-tool one.**
   `adapters/options.py` defines `COMMON_OPTIONS`; core argument building, every
   declarative builder, meta validation, the TUI form schema and the CLI
   (`--attempt-timeout`) all accept it, and IPC passes it through `submit()`.
3. **Candidate identity normalizes nested records.** `_finding_identity()` walks
   `data`/`info`/`details`/`metadata` to depth 2 and includes `description`,
   `type` and `confidence`, so two BBOT findings with different nested names on
   one URL stay two candidates instead of collapsing silently.
4. **Observations use one shared path.** `_record_observation()` serves target,
   BBOT, source and report-ingest results: it appends a top-level `observations`
   list (mirrored into evidence), increments the reporting job's candidate count
   and emits `candidate_repeated`. `_filtered_candidates()` and therefore
   `candidates_view()`/`export(job=...)` include repeat observations, so the
   second job no longer shows zero candidates. A job re-reporting its own result
   stays a plain duplicate and does not inflate counters.
5. **Fingerprints cover the runtime dependencies behind a verdict.** `_code_paths()`
   now also hashes `meter.py`, `routing.py`, `source_jobs.py`, `traffic.py`,
   `ingest.py`, `config/**` and `integrations/**` in addition to adapters, core,
   catalogs and `data/*`. A verdict is still bound to the binary bytes, launcher
   backend and the process's startup digest.
6. **Events page forward from the cursor.** `Controller.events_page()` returns the
   *earliest* page after `after`, with `next_after`, `has_more`, `evicted`,
   `oldest` and `retained`; the daemon validates and exposes it, and the TUI
   resumes from `last_seq`, displays the backlog and reports buffer evictions.
   A 600-event backlog read with `after=0&limit=500` now returns 1–500, not 101–600.

Verification on this tree: `ruff` clean; **1,217 passed, 1 skipped, 24 subtests**;
static matrix **18 verified / 0 failed / 35 blocked**; vulnerable-lab matrix
**11/11**; `warden adapters` **27 verified / 28 unverified**.

Note on runtime-specific verdicts: a recorded pass binds executable bytes *and*
the code digest of that installation. Running the same tree under a different
interpreter or `PATH` (for example the launcher runtime) legitimately reports
`unverified` until its own matrix run is recorded; it is not evidence that the
tools failed.

## Second follow-up: admission, identity, source results, events (2026-11-14)

1. **Deadline now covers queue admission and preflight.** Slot acquisition runs
   under the same absolute deadline, so a job queued while the scheduler is
   paused expires at its budget instead of waiting for a resume
   (`total job deadline exceeded`). `submit()` bounds preparation with the same
   budget and rejects with `job preparation exceeded its timeout` before a job
   object is created; the submitted job keeps the deadline computed at
   submission, so preparation time is charged to the job.
2. **Candidate identity handles every accepted BBOT shape.** Identity now walks
   `data_json` (parsed when it is a JSON string) in addition to `data`, `info`,
   `details` and `metadata`, and long values are hashed rather than truncated to
   200 characters, so descriptions that share a prefix no longer collide.
3. **Source scanners use the shared observation path.** `ingest_record()` now
   consults `candidate_index`, calls `_record_observation()` for a repeat and
   registers new candidates in the index, so a repeated Gitleaks/TruffleHog
   finding gives the second job one candidate and one filtered row.
4. **Fingerprints use a dependency manifest.** `_code_paths()` now scans the whole
   package and excludes only the non-interpreting layers (`tui.py`,
   `tui_dialogs.py`, `tui_profiles.py`, `daemon.py`, `cli.py`, `workspaces.py`,
   `store/`), which brings in `local_fetch.py`, `evidence.py`, `health/**` and
   everything else that can change a verdict.
5. **Events keep tail semantics and add paging.** A request without `after`
   returns the recent tail (unchanged CLI behavior); a request with `after`
   returns the earliest page after the cursor plus `next_after`, `has_more`,
   `evicted`, `oldest` and `retained`. The CLI exposes `--after`, and the TUI
   discards responses whose workspace epoch no longer matches before touching
   eviction/backlog state.

Verification on this tree: `ruff` clean; **1,220 passed, 1 skipped, 24 subtests**;
static matrix **18 verified / 0 failed / 35 blocked**; vulnerable-lab matrix
**11/11**; `warden adapters` **27 verified / 28 unverified**.

Not done in this pass: consistent snapshot save/export written outside the event
loop, and a unified readiness contract separating installed/configured/
launchable/verified. The larger workflow, harness, Trickest, cloud-contract,
capability-matrix and clean-install items also remain open.

## Third follow-up: build completion (2026-11-14)

This round completed the two items deferred above and the surrounding contracts.
The detailed user-facing guide is `docs/build-completion-20261114.md`.

1. **Consistent, off-loop snapshots.** `persistence.capture()` copies jobs,
   candidates, runs, monitors, coverage and evidence on the loop, dropping
   processes, tasks, credentials and locks; `write()` then performs `save()` or
   `export()` in a worker thread with an atomic write, and a cancelled request
   waits for the explicit write to finish. `save_async()`/`export_async()` are
   the daemon entry points; `status` advertises `async_snapshots`.
2. **Unified readiness and previews.** `planning.readiness()` reports installed,
   blocked, missing keys, missing dependencies, required options and the traffic
   contract; `planning.prepare()` runs the same validators as `submit()` without
   creating a job and returns a receipt binding tool, target, options, argv,
   resolved addresses, scope, protocol and executable identity. The daemon
   re-prepares and compares that receipt before launching, so a changed plan is
   rejected. TUI launches and `run --preview` use this path.
3. **Selected-tool parameter recipes and pipelines.** `run-recipe url-params`
   runs exactly the explicitly selected tools, routes scoped discovery output
   into downstream crawlers without adding tools, keeps Katana's `-duf` control
   available, and exposes run-scoped filters to `candidates`, `run-results` and
   `export --run`. `run-pipeline` accepts version-1 node graphs with typed
   inputs, rejecting cycles, unknown/collector/blocked tools before launch.
4. **Reviewed workflow imports and harness jobs.** `workflow-inspect` reports the
   source hash and node layout without executing source; `workflow-import` /
   `workflow-run` require a hash-locked, reviewed binding and never evaluate
   downloaded commands. `harness-job` exposes read-only kit actions as visible,
   cancellable jobs; `harness-plan`/`harness-run` translate only the
   declared selected tools into governed stages.
5. **Pacu, secrets and journal.** Pacu is accepted only as a reviewed
   `warden.cloud-findings/v1` export, with credential-named fields redacted and
   cloud resource scope required. `key-set`/`status` report the actual keyring or
   session storage; Subfinder, URLFinder and Waymore provider configs are staged
   privately. `daemon --journal` writes bounded events through a worker queue and
   reports queued/written/dropped/error.
6. **Installation and verification inputs.** x8 builds pinned upstream Rust with
   an integrity-checked compatibility lockfile instead of installing the
   unrelated PyPI package; `verification.py` binds each capability (build, parse,
   traffic, evidence, progress) to the modules, launchers, backends and runtime
   that can change it, and keeps bounded scenario history.

Verification on this tree: `ruff` clean; **1,249 passed, 1 skipped, 24 subtests**;
`scripts/verify_adapters.py` **21 PASS / 29 needs-target / 3 blocked** (recorded);
vulnerable-lab matrix **11/11**; `warden adapters` **30 verified / 25 unverified**;
real selected-tool pipeline (HTTPx → Katana through TUI, daemon, meter, run filters
and export) **passed** with `requests_sent == origin_hits`; live IPC check of
`status`/`readiness`/`prepare-run`/`run` with a plan/`ingest` (Pacu)/
`workflow-inspect`/`save`/journal **passed**.

Still not current certification: BBOT 3.x, hosted Trickest, real Burp MCP, cloud
rotation, a fresh Kali/clean-checkout install, and the adapters that need a real
DNS/API/OOB/auth target. `reports/` remains historical evidence; recorded
fingerprints must match the installed code before a verdict counts.

## Fourth follow-up: drift, browser view and startup cost (2026-11-15)

1. **Drift comparison.** `warden diff SNAPSHOT [--against SNAPSHOT] [--kind K]
   [--limit N]` compares candidate identities against a saved snapshot or a
   second snapshot. The daemon exposes `diff` and the reader is read-only:
   symlinks, oversized files and non-Warden databases are rejected, values are
   never executed, and results carry added/removed totals, a bounded display and
   an `incomplete` flag. This is the change-detection view Nettacker, ARL-Next
   and Sn1per use; watches keep their own `last_diff` and `monitor_diff` events.
2. **Read-only browser console.** `warden web` serves status, jobs, candidates
   (kind and parameter-URL filters), runs, watches and events from the daemon.
   It binds loopback only, requires a per-process token printed in the URL,
   rejects foreign `Host` headers (DNS rebinding), sets an HttpOnly
   SameSite=Strict cookie, sends a restrictive CSP, permits only GET/HEAD and has
   no launch/stop/save route. Actions remain in the CLI/TUI where approval and
   native-argument validation live.
3. **Startup cost regression fixed.** Per-capability fingerprint manifests were
   rebuilding path sets for every adapter at import and calling
   `inspect.getsourcefile` per callback. On a 9p checkout that made `import
   warden.cli` take ~28 s, which timed out workspace daemon startup and the CLI
   tests. Fingerprints now use one pruned `os.walk` inventory per process,
   `__code__.co_filename` for callback sources, a cached `_code_paths()`
   invalidated on plugin registration, and a digest computed from the already
   hashed map. Import is ~5 s and the previously failing tests pass.

Verified: `ruff` clean; **1,323 passed, 1 skipped, 24 subtests**; the 13
workspace/CLI/pipeline tests that had timed out now pass; `verify_adapters.py`
**21 PASS / 29 needs-target / 3 blocked**; lab matrix **11/11**; `warden adapters`
**30 verified / 25 unverified**. The dashboard was exercised in a real browser
against a live daemon (status, job table, Pacu finding candidates, events, no
console errors), and `diff` was exercised through the CLI after saving a
baseline and ingesting one new finding (`added_count: 1`).

Not implemented from the reviewed frameworks: Redis-backed distributed workers
(Osmedeus/Axiom), browser-side scan launch and RBAC (Reconmap/Sn1per), scheduled
multi-tool workflows beyond the existing watches, and HTML/Word report
rendering. These need a product decision rather than a parser-level change.

## Fifth follow-up: actionable web console, reports and tool management (2026-11-15)

The browser console is no longer read-only. `warden web` now exposes the CLI's
operator loop through one authenticated action endpoint that maps each action to
the existing daemon IPC command:

- launch/prepare/smoke tools, stop jobs, stop runs, pause/resume, concurrency
- start/stop watches, run recipes and pipelines, preview pipelines
- save snapshots, export candidates (NDJSON/CSV/Markdown/HTML), ingest reports,
  diff snapshots, read job output
- verify candidates, mark coverage, add/remove auth profiles, store/remove
  provider keys, enable/disable notifications
- custom tools: list, inspect, save (YAML/JSON), install, remove, reload

Security: loopback bind; `Host` and `Origin`/`Sec-Fetch-Site` checks; the
per-process token must be sent in `X-Warden-Token` for every mutation, so the
HttpOnly cookie alone cannot authorize a cross-site request; JSON only; 1 MiB
body cap; closed action allowlist; no shell; only operator-entered save/export/
definition paths are written; every action is recorded in an in-memory audit
list and redacted for key values.

Reports: `export ... html` writes one self-contained file with inline CSS, no
scripts or external assets, escaped values, filter/scope summary and the
manual-verification notice.

Daemon additions: `tool-save`, `tool-remove`, `tool-install` and a `tool_write`
capability flag. The CLI keeps its existing `tool-add/edit/remove/install`
commands.

Remaining platform gaps (deliberately not attempted here): distributed workers,
cron asset groups, multi-user RBAC, an MCP/REST scan API and container-per-scan
isolation.
Verified on 2026-11-15: `ruff check src tests` clean; full suite 1,326 passed,
2 skipped, 24 subtests; focused browser tests 6 passed. Live console against a
real daemon: `/api/status` 200 with `tool_write`, `prepare` returned a valid
httpx plan, `save`/`export html` wrote files, Pause/Resume executed from the
page with no console errors, cookie-only mutation returned 401 and a foreign
Origin returned 403. The daemon and console used for the smoke test were
stopped afterwards.

## Sixth follow-up: tool deck, surface map and preset/evidence bounds (2026-11-16)

- Preset listing now caches validated rows by file identity (mtime, size, inode,
  mode, owner, ctime) and invalidates on save/remove, so `/api/presets` polling
  no longer re-parses every preset on every request.
- HTTP evidence pinning is capped independently of the 256-record store
  (min(64, records/4)) with oldest-selection release and an explicit `unpin`.
  Status exposes `pinned` and `pin_cap`; a marathon engagement keeps capturing
  after the pin budget is used.
- The console starts with a grouped tool deck backed by the selected daemon's
  readiness (`/api/tools.groups`), with a filter and one-click structured form
  loading. This is the prepared-layout pattern, not a second execution path.
- `/api/surface` and the Surface map table group candidates by host into
  asset/service/endpoint/finding counts with samples. Derived candidates only;
  no DNS, traffic or verification change.
- Extended the existing console API reference (`docs/web-operator-api.md`) with
  the tool-deck groups, the surface heuristic and the evidence pin cap.

Still not implemented: gowitness screenshot gallery (no screenshot adapter and
no image-serving route), a daemon-owned cron/time-of-day scheduler (monitors are
interval-based and persisted schema would need a migration), and a graphical
topology render (the surface table is the conservative version). Multi-user
RBAC, distributed workers and an MCP/REST scan API remain out of scope.
Verified on 2026-11-16 after the sixth follow-up: `ruff check src tests` clean;
full suite 1,433 passed, 2 skipped, 24 subtests (9:05); focused preset/evidence/
web/surface set 127 passed. Live console against a real daemon: 57 tools in five
deck groups, clicking `sqlmap` loaded its 14 structured controls, `/api/surface`
returned the expected empty shape, `pin_cap` was 64, and the browser console had
no errors. Temporary daemon and console were stopped afterwards.

## Seventh follow-up: user-built workflows, URL triage and bounded validation (2026-11-16)

- Added `url-triage`, a local pipeline node that normalises URLs (case, default
  port, fragment, query order), deduplicates and groups by URL, endpoint,
  parameter signature or host. `params_only` and tracking-key removal are
  explicit. It creates no process, request or candidate by itself.
- Pipeline nodes now accept an optional `max_targets`, independently of the
  global pipeline cap. This lets a crawl stage produce hundreds of URLs while
  SQLi is limited to a handful of parameter URLs.
- Added a web **workflow builder**: stages with tool, upstream nodes, input kind,
  transform, output kind, options and per-stage cap; recon-only and
  recon-plus-XSS/SQLi templates; save/load/preview/run through the existing
  private preset store. Target URLs are reduced to a bare host seed because
  subfinder/gau require one; HTTP stages add the scheme back.
- Added a reviewed example: `examples/pipelines/recon-validation.yaml`
  (`subfinder -> gau/katana -> url-triage -> dalfox/sqlmap`) with explicit caps.
- Documented the node and builder in `docs/web-operator-api.md`; the TUI/CLI can
  load the same saved preset files. Validation adapters remain bounded candidate
  generators and manual `candidate-verify` is unchanged; no dump/os-shell or
  automatic exploitation chain was added.

Not imported from RedAmon: Neo4j/graph database, AI agent/MCP orchestration,
Docker/Kali sandbox, screenshot ROI and remote workers. Warden stays deterministic,
local and explicit; the graph-shaped parts are represented by candidates, the
surface map and the triage stage.

Verified after the seventh follow-up: `ruff check src tests` clean; full suite
**1,438 passed, 2 skipped, 24 subtests** (8:34). The example workflow's
`pipeline-preview` returned `valid: true` with all six stages. In the live
console, the validation template saved as `lab-web-validation` (target
`example.com`) and previewed valid; `url-triage` appeared as a virtual stage with
no argv, `subfinder`/`gau` received the bare host and `katana`/`dalfox`/`sqlmap`
received HTTP URLs. `sqlmap` was capped at five targets. No external scan was
started for this check. Temporary daemon and console were stopped afterwards.

## Eighth follow-up: parameter discovery and endpoint edges (2026-11-16)

- The validation template now adds a bounded `arjun` stage between endpoint
  triage and the final parameter triage: 30 paths enter, at most 10 parameter
  jobs run, then passive and actively discovered parameters merge into the
  50-target validation handoff. The example YAML reflects the same graph.
- `/api/surface` now returns up to 500 normalised endpoint rows with host and
  query parameter names, plus per-host parameter names. The console renders an
  Endpoint → parameter edges table. These are derived candidate relationships,
  not findings; no DNS or traffic is added.
- Screenshot/ROI and daemon-owned recurring workflow schedules remain
  unimplemented. Warden has no reviewed screenshot adapter/image-serving route,
  and recurring pipeline runs need a daemon-owned schedule store rather than a
  browser timer. Both are noted as separate design work rather than half-built.

## Ninth follow-up: reviewed flags, saved defaults and editable command preview (2026-11-16)

- Added high-value native controls without raw command execution: SQLMap
  `--level`, `--risk`, `--random-agent`, `--dbms`, `--technique`; dalfox DOM/mining/
  WAF flags; nuclei severity/tags; and commix/ghauri level, random-agent and DBMS
  controls. SQLMap remains non-interactive with enforced `--batch`, and
  `--os-shell`, `--os-pwn`, `--sql-shell`, `--eval`, file read/write and arbitrary
  `--tamper` are still absent.
- Added `ToolDefaultStore` for one tool's saved option object, separate from
  pipeline presets. It uses a private `tool_defaults` directory, atomic files,
  schema/native-grammar validation and bounded capacity. The TUI options dialog
  pre-fills saved defaults and can save them; the web Launch panel has Load/Save/
  Clear default and `GET /api/tool-defaults?tool=NAME`.
- F3 is now an editable command preview. It shows the compiled argv with the
  validated target as `$TARGET`, edits only `native_args`, re-prepares through the
  daemon and sends the returned plan receipt on Run. A changed native line needs
  a fresh prepare, so the daemon's "run plan changed" check stays meaningful.
  The web Run button also prepares first and sends its plan receipt.
- The TUI U recipe can append explicitly selected `dalfox`, `sqlmap`, `ghauri`,
  `commix`, `nuclei` or `crlfuzz` stages to the existing discovery/parameter
  graph with `params_only`, `finding_candidate` output, upstream skip and a
  ten-target per-stage cap. No validation tool is added implicitly.
- Verified after the ninth follow-up: `ruff check src tests` clean; full suite
  **1,475 passed, 2 skipped, 24 subtests** (4:06). A follow-up review also fixed
  preview runs replacing secret-backed native arguments with their redacted
  `[redacted]` display copy, and made validation-stage caps respect a lower
  recipe-wide cap. Focused TUI tests opened the F3
  dialog, confirmed `$TARGET` and the plan receipt without launching, and the
  command-preview unit test covers its rendered target slot. The live console
  loaded with no console errors; its tool-default API saved, read and removed a
  SQLMap default. No external scan was started for these checks, and temporary
  daemon/console processes were stopped afterwards.
