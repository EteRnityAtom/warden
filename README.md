# Warden

Warden is a reconnaissance and enumeration console for authorized engagements:
a daemon that runs built-in and user-defined tools concurrently, a Textual TUI,
a CLI and an optional loopback web console. It collects candidates for manual
review and never turns tool output into a verified finding on its own.

**[Read the playbook](docs/playbook.md)** — the single operator guide covering
install, tools, pipelines, scope, evidence, the web API, the limits and what is
not yet proven. This README is the reference for the current build; the dated
notes under `docs/` record individual changes.

**Warden runs only inside Kali Linux on WSL2.** The daemon checks the platform
before it starts and refuses to run anywhere else: Ubuntu or Debian (native or
under WSL), Kali installed outside WSL, and a container that does not look like
WSL all fail the same gate. Tool setup additionally assumes Kali's apt packages
and needs root or passwordless `sudo` for system packages, plus Python 3.11 or
newer (Kali rolling ships 3.13).

Install it into Kali WSL once ([Install in Kali WSL](#install-in-kali-wsl)),
then run every command below through `bash warden.sh`.

`warden setup` installs tools best-effort from apt packages, pinned Go modules,
Rust and pipx, and reports whatever it could not install instead of failing the
run. [Setup and tool status](#setup-and-tool-status) covers the profiles and
degraded mode; [Building a distributable wheel](#building-a-distributable-wheel)
builds the compiled release artifact.

Status: alpha, developed and verified against Kali rolling on Python 3.13 and
3.14 — the released wheels are built for exactly those two interpreters.

**Current behavior (2026-11-15):** no path-keyword/method/template approvals or
native flag allowlist. `daemon` needs no scope/authorization checkbox. Enable a
scope filter explicitly with `--enforce-scope --scope FILE`; HTTP metering is
optional. Use **Exact native arguments** for complete native argv. Press **F4**
to add/edit/import your own tools, preview their parsers and configure installers.
See [native execution and custom-tool setup](docs/custom-tools-20261115.md).
Restart an old daemon/TUI to load these changes; save its existing session first.

The top **Profile dropdown** selects a workspace directly. **Delete profile**
asks for confirmation: managed sessions can be saved or discarded before stopping,
and their files are archived; external connections are removed from the selector
without stopping their daemon. `tui --restore-profiles` restores removed shortcuts.
JSON/YAML workflows now support `pipeline-preview FILE`, `run-progress RUN_ID`
and explicit downstream skip behavior. `pipeline-schedule FILE --interval N`
keeps a validated pipeline running under the daemon; schedules are
daemon-lifetime state, like watchers. See the
[framework source review and profile/workflow guide](docs/framework-review-20261115.md).
The Haddix wide/deep coverage map, bundled `@quick-hits` list, HTTPX preset and
same-URL diff dimensions are documented in
[Haddix methodology coverage](docs/haddix-methodology.md) and
[profile workflow architecture](docs/workflow-archetypes.md).

The browser now has workspace selection/create/delete, shared structured tool
options, coverage/evidence views and explicit BBOT/Trickest/DAG/Burp controls.
It is an operator console that can change state, not a read-only dashboard.
Use `bash warden.sh web --port 8765`; open the token URL printed in the terminal.
See [web controls and local REST API](docs/web-operator-api.md).

Named pipeline presets are shared by the CLI, **F6 / Presets** in the TUI, and
the web console. Preview/lint launches nothing; Run is explicit. See
[preset commands](docs/pipeline-presets.md) and the
[current review, fixes and verification limits](docs/review-followup-20261115.md).

Processes now shows each job's **Job ID, PID and Workspace**. Highlight a process
and press **K**, or use **Stop selected**, to stop that job while others continue.
The Workspaces tab shows daemon PIDs and running/queued counts. Managed workspaces
support configurable limits up to 256 parallel jobs each, with 64 workspace
records; defaults remain three jobs. A real 30-workspace/105-jobs-each fixture
test passed. See [process controls, capacity and verification limits](docs/process-capacity-20261115.md).
The daemon and TUI both need the updated source for PID tracking.

The current completion work, new commands, configuration contracts and verification
limits are documented in [the build completion guide](docs/build-completion-20261114.md).
The native-flag reports below are historical evidence; their recorded fingerprints
must match the installed code before they count as current verification.

HTTP fuzzing wordlists accept encoded, query, traversal and other payload text
without rewriting the file. FFUF, Feroxbuster, Dirsearch, Gobuster, Wfuzz, Arjun
and x8 interpret their own input syntax. Files must be regular files with bounded
lines. DNS wordlists retain protocol-specific validation. Native FFUF `-ic` and
`-D` keep their own comment/extension semantics.

Native tool requests run directly. An optional HTTP meter measures requests when
selected; it no longer blocks paths because of account/admin/action keywords.
Malformed payloads can still be rejected by the native tool or HTTP protocol.

FFUF's **URL template (uppercase FUZZ)** field chooses the fuzz position. Use
`https://example.com/FUZZ`, `https://example.com/?q=FUZZ` or
`https://FUZZ.example.com/`; when scope filtering is enabled, include its wildcard.
The same field accepts native `-u`. `-d` sets a body template (POST by default,
without method approval); repeated `-H` supplies headers, including a
separately scoped virtual Host. Credentials belong in auth profiles. For example:

```bash
bash warden.sh run ffuf https://example.com/ -- -w /path/words.txt -u https://example.com/FUZZ -mc 200,301 -t 2
bash warden.sh run ffuf https://example.com/ -- -w /path/labels.txt -u https://FUZZ.example.com/ -mc 200
```

Reopen an existing TUI after updating this checkout so it loads the new fields.
The native/runtime comparison and its remaining environment requirements are
documented in [the fuzzing verification guide](docs/fuzzing-verification-20261114.md).

## Native flags, lists and input

Use native flag spellings directly after `--`:

```bash
bash warden.sh run nmap <IP> -- -Pn -sV -p22,443 -T3
bash warden.sh run httpx https://example.com -- -title -sc -timeout 10
bash warden.sh run ffuf https://example.com -- -w '/path/words with spaces.txt' -e .php -mc 200 -t 2
```

In the TUI, press Space on a tool and use the first **Native flags (tool
syntax)** multiline editor. Enter adds a line; Ctrl+Enter applies/selects, and
R on the main screen launches. Native text is preserved when you reopen the
tool, and editing it does not conflict with values derived from the previous
native text. Switching workspaces clears those drafts. The command bar also
accepts `run nmap <IP> -- -Pn -sV -p22,443`. CLI run/smoke/watch commands support
the native tail or `--native-args='-Pn -sV'`; typed TUI commands accept native
tails too. The native parser is available for all 53 target adapters.

Lists accept comma-separated or space-separated values, including zero filters,
and compact numeric switches such as `-fs0` and `-timeout10`. The parser also
recovers the reported `-mc 200,-fs 0` separator and normalizes it to two flags.
Regexes, filenames and other free text are preserved literally; quote values
containing spaces. For example, FFUF accepts:

```text
-mc 200 -fs 0
-e .php,.js -t 2 -timeout 10
-fr "not found|error message" -fmode or
```

FFUF also exposes regex, response-time, filter-mode, delay/range and per-job
duration controls. The same list/compact-value parser and editor are shared
by every target adapter. Bounds and native per-tool value constraints still
apply; malformed lists identify the affected option instead of labelling a
stray value as a flag.

Known aliases can populate the form; additional native flags are forwarded.
**Exact native arguments** replaces generated argv, including input/output flags,
and permits complete commands. F2 includes historical flag catalog labels; these
labels no longer gate native execution. Tools validate their own native syntax.

`bash warden.sh --python scripts/smoke_native_syntax.py` exercises real CLI
native tails for Nmap/FFUF and a direct IPC native array for HTTPx on local
fixtures, including target-override rejection. `scripts/smoke_nmap_service.py`
now exercises the TUI's native-flags input itself.

Every target adapter uses the same reviewed option form and traffic reporting
contract. Space on a tool opens its settings; Apply selects it; R launches only
selected tools against the chosen target. F2 explains native flags and traffic.
There are 253 native controls across 51 adapters, plus the shared adapter controls. CTFR has only target/output
switches managed by Warden; KXSS has no native tunable flags. Both still expose
applicable Warden runtime controls.

Native input accepts spaces/newlines and standalone comma separators between
completed options: GAU `--subs , -mc 200` and FFUF `-mc 200,-fs 0` both work.
Typed values may also end with a separator: FFUF `-t 11, -mc 200-299,301`
is accepted without changing the thread count or status range. Required
wordlists/templates must still be supplied in the form or native flags.
Reviewed multi-letter options accept either dash spelling; the adapter emits
the installed tool's canonical spelling. Regex and path values retain literal
commas. F2 distinguishes supported controls from Warden-managed switches.

Arjun's `--stable` is opt-in: it forces one worker and a random 3–9 second
delay. Use `-t 2 -d 0` for explicit concurrency, or `--stable -t 1` for stable
mode. A one-entry parameter wordlist needs `-c 1` on the installed Arjun build.
ASNMap requires `PDCP_API_KEY` configured through Warden's session key store;
missing credentials are rejected before launch rather than opening a login.
See [the native flag audit](reports/native-flags-live-summary.md) for the full
per-tool live results and remaining verification limits.

The expanded follow-up audited 5,342 input/form/argv combinations across 327
mapped controls and all 50 launchable TUI forms. See
[the latest runtime matrix](reports/native-flags-live-20261114.md) for the
per-tool outcomes; accepted flags do not by themselves prove positive parsing.

Masscan setup builds a pinned private backend with nonblocking packet capture
so an idle receive call can observe scan shutdown. Its native `--wait` setting
is bounded to 0–300 seconds, with the upstream 10-second default. The system
binary is preserved; scan launch refuses an unreviewed fallback. Raw service
discovery remains environment-dependent and an empty scan is not proof of
closed ports.
The private backend ignores implicit system Masscan configuration so global
target/port defaults cannot extend Warden's explicitly selected scan.

Traffic is classified as shared HTTP metering, native protocol scanning,
passive-provider queries, local processing, external listening or blocked.
Only measured HTTP routes show HTTP request counts. Native timeouts,
concurrency and packet limits are configuration, not measured traffic totals.

Naabu service detection uses its bounded Nmap backend because this installed
Naabu build rejects its advertised `-sD/-sV` flags. For example:
`bash warden.sh run naabu <IP> --ports 22,443 --packet-rate 50 --service-detection --service-versions --version-intensity 2`.
It needs Nmap installed. Service probes have a 60-second native host timeout,
two port-scan retries and a 50-packet/sec port-discovery cap; their HTTP RPS is
not counted. Hostname scans pin one resolved IP and retain hostname attribution.

TLS tools expose supported protocol/certificate/timeout controls through the
same form; for example SSLscan's `--tls-version tls12 --show-certificate` and
SSLyze's `--slow-connection --tls12 --certificate-info`. Cero and TLSx default to
one worker and five-second connection timeouts; RustScan defaults to ports
80,443. Explicit port selections replace that default.

For Shuffledns, trusted resolver files must contain IPv4 or bracketed IPv6
addresses without port suffixes: this native loader appends `:53`. Invalid
entries are rejected before launch. Use Puredns for custom trusted resolver
ports. Root execution passes a fixed Massdns `--root` option so the child can
read Warden's private input files. No arbitrary child command is exposed.

Reproduce the positive local protocol checks with
`bash warden.sh --python scripts/smoke_native_protocols.py`. They cover actual
Naabu/Nmap, RustScan, Cero, TLSx, SSLscan, SSLyze, DNSx, Puredns and Shuffledns
jobs against owned TCP/TLS/DNS fixtures, with no engagement targets. The DNS
fixture uses loopback UDP port 53 for the Shuffledns trusted-resolver check.

Nmap service detection is available in both the tool form and CLI. In the TUI,
select Nmap with Space, enable **Service detection**, optionally set version
intensity (0–9), select ports or a top-port count, apply, set the target and
press R. The CLI equivalent is `bash warden.sh run nmap <IP> --service-detection`;
`-Pn` is already included. Add `--ports 22,443 --version-intensity 2` as needed.

Nmap defaults to 100 common TCP ports, 50 port-scan packets/second, two port-scan
retries and a 300-second native host timeout. These are configurable native
limits. Nmap's port-scan rate/parallelism limits do not meter service-probe HTTP
requests. Jobs report this route as `native-protocol` with HTTP counts unset;
HTTP tools retain their shared request meter. Service names and reported
product/version strings are retained in service candidate evidence. For
hostname targets, Nmap scans one pinned resolved IP (IPv4 preferred).

Reproduce the local TUI/IPC/service-parsing check with
`bash warden.sh --python scripts/smoke_nmap_service.py`.

From PowerShell, enter Kali first:

```powershell
wsl -d kali-linux -u root
```

## What it looks like

The TUI is the main surface: workspace profiles, the tool roster with category and
state, and a processes pane that keeps each job's PID after it exits. `F4` adds
custom tools, `F6` opens presets, and the command bar takes `run TOOL TARGET`.
The capture is the same session as the console views below, with eleven finished
jobs holding their PIDs and `katana` credited with 11 candidates.

![Warden TUI running on Kali WSL2](docs/images/tui.png)

The web console shows the same daemon state in a browser (`bash warden.sh web
--port 8765`) and can change it: launch, stop, create a workspace, edit data. It
is not a read-only dashboard, and it binds to loopback behind the token in the URL
it prints.

That session ran against a loopback fixture on this checkout: `katana`,
`whatweb`, `httpx`, `arjun` and `nmap` were pointed at `127.0.0.1:8099`, then
the `loopback-crawl-triage` pipeline crawled it and sorted the URLs it found.
The counts are small because the target is, and the 28 tools that are not ready
here still report their exact blocker.

**Mission control** is the session summary: the counts, the pipeline's observed
stage state (`katana` → `url-triage` → `arjun` → `url-triage`, all four stages
ran and the run is `partial` because parameter discovery came back empty), the
items waiting on a human, and the newest observations with their source tool.

![Warden web console at mission control](docs/images/web-console.png)

**Scope & readiness** carries the authorization context, the scope rules, the
limits the daemon enforces and the readiness summary, with every blocker named
and its reason given.

![Scope and readiness](docs/images/web-scope.png)

**Tools & readiness** is the tool deck: every launchable adapter grouped by
category, each card showing `ready`, `needs options` or `not installed` beside
the readiness table that explains the blocker. Selecting a card only loads its
form; nothing launches from here.

![Tools and readiness](docs/images/web-tools.png)

**Jobs & output** lists every job with its PID, target, state and candidates, so
a finished job keeps its identity after exit. The request column stays empty for
these adapters because the shared HTTP meter does not count native traffic.
`katana` shows 11 candidates here; `arjun` finished and contributed none.

![Jobs and output](docs/images/web-jobs.png)

**Workflows** holds the four archetypes, the guided tool picker and the saved
presets. Preview and lint are free; only Run submits an authorised pipeline.

![Workflow library](docs/images/web-workflows.png)

**Runs** is pipeline history: one row per run with its stage count and terminal
state. The `succeeded` run was submitted as a bare `127.0.0.1:8099`, which the
planner plans as HTTPS, and it recorded a single URL; the `partial` run was
given an explicit `http://127.0.0.1:8099/` and walked the fixture's links.

![Workflow runs](docs/images/web-runs.png)

Rebuild these images from the same session with
`bash warden.sh --python scripts/docs_screenshots.py`: it serves the fixture,
starts a throwaway daemon, runs the jobs above and rewrites `docs/images/`. It
needs `firefox` and ImageMagick (or `rsvg-convert`), and it only replaces the
images after every capture succeeded, so a failed run leaves the old set.

The CLI is where a request is inspected before anything runs. `--preview` resolves
the tool, the scope and the native flags, prints the argv it would execute and a
plan hash, and sends no traffic (output abridged):

```console
$ bash warden.sh run httpx https://example.com --preview -- -title -sc -timeout 5
{
  "ok": true,
  "result": {
    "valid": true,
    "tool": "httpx",
    "target": "https://example.com",
    "options": {"timeout": 3600, "title": true, "status_code": true,
                "native_timeout": 5, "rate": 33333, "stall_timeout": 600},
    "argv": ["httpx", "-timeout", "5", "-title", "-sc", "-u",
             "https://example.com", "-silent", "-duc", "-t", "5", "-td", "-json"],
    "plan": "c8f7052814cc38138dabbef2b5e0f131fc1d75f20735cc30c14ce36d9040b996",
    "readiness": {"ready": true, "execution": "unverified"}
  }
}
```

## Install in Kali WSL

Clone the repository into your Kali home directory and install it:

```bash
git clone https://github.com/EteRnityAtom/warden.git
cd warden
bash install.sh               # first installation on a new Kali WSL system
bash warden.sh setup --check  # launch this checkout and inspect the tool roster
```

`install.sh` stops immediately unless it runs inside WSL with a Kali
distribution. It creates a virtual environment at `~/.local/share/warden/venv`,
installs this checkout into it and runs `warden setup` for the tool roster; a
missing system package needs root or passwordless sudo. Tools with no upstream
source or an image-specific incompatibility are listed afterwards as permanent
gaps and do not fail the install; a tool whose install was attempted and failed
makes `install.sh` exit non-zero instead of reporting a working install. Use
`bash warden.sh <command>` for every command in this README: it loads this
checkout's code, tools, data directory and socket under
`~/.local/share/warden`. Set `XDG_DATA_HOME` to keep several installs apart.

Prepare your own authorized scope file. An exact apex and its wildcard are
separate rules:

```text
example.com
*.example.com
192.0.2.0/24
```

If you already exported HackerOne structured scopes as JSON, convert eligible
submission assets locally; the importer never calls the API or starts a scan:

```bash
bash warden.sh scope-import /path/to/structured-scopes.json --output /path/to/scope.txt
```

Review the generated file and the program policy before passing it to the
daemon. Unsupported app/source assets and ineligible rows are skipped.

Start the daemon in one Kali terminal:

```bash
bash warden.sh daemon --scope /path/to/scope.txt --authorized
```

In another Kali terminal, enter the same project directory:

```bash
bash warden.sh status
bash warden.sh tui
bash warden.sh run httpx https://example.com --rate 1
bash warden.sh jobs
bash warden.sh candidates
bash warden.sh why JOB_ID
bash warden.sh kill JOB_ID
bash warden.sh save /path/to/results.sqlite
bash warden.sh restore /path/to/results.sqlite --dry-run
```

The daemon stays in the foreground. Its default private socket is
`~/.local/share/warden/run/warden.sock`; do not put a socket directly under
world-writable `/tmp`. Source may remain on `/mnt/c`, but private runtime
files, venvs and sockets belong in the WSL filesystem.

`XDG_DATA_HOME` selects another absolute WSL data directory for the venv, tool
binaries, data and default socket; the plain CLI default follows it too, so an
isolated data root is `<XDG_DATA_HOME>/warden/run/warden.sock` rather than a
shared path under `/tmp`.
`WARDEN_PYTHON` selects an existing compatible Python interpreter explicitly.
The launcher always selects this checkout's source. An already running daemon
does not reload edited Python; save its state and restart it to load changes.

## Selecting tools in the TUI

The installed executables were audited directly outside Warden. The form now
includes 187 reviewed native control mappings across 45 tools, plus existing
adapter controls and Warden runtime limits. All current roster tools have a
settings form. CTFR's target/output are managed by Warden; KXSS has no native
argument interface, so its form mainly controls the Warden job/meter.

F2 in the roster or an options form opens searchable captured native help.
Every captured flag has a CONTROL, MANAGED or NOT EXPOSED disposition. CLI
inspection works without a daemon: `bash warden.sh flags ffuf`, optionally
`--json`. Captured help describes the audited executable version, not a scan
compatibility verdict. See `reports/native-flags-review.md` for the complete
roster, exact scope of verification, and remaining catalog-only tool problems.

Native request/connection timeout is separate from the Warden process timeout.
Units are labeled: seconds, milliseconds, packets/sec or requests/sec. Native
options are validated before launch. Feroxbuster and Gobuster require choosing
either positive or negative status filtering, not both. Dirsearch can force
extensions for ordinary words without a percent-marker wordlist. Gospider
concurrency is native `-c`; site concurrency `-t` remains one scoped seed.
For target lists, output/configuration changes or alternate execution modes, use
Exact native arguments and include the complete native input/output switches.

Run `bash warden.sh tui` to attach. The command input receives focus first.
The tool roster lists every target adapter, its category, live state and newest
visible job's candidate count. Running tools are highlighted; queued work is
separate from idle tools. Blocked tools show a reason when selection is attempted.

1. Click the roster or Tab into it, move with the arrows and press Space to toggle
   each tool you want. Configurable tools open a typed options form; Apply selects
   the tool and Cancel leaves the selection unchanged. Tools without options select
   directly. E edits the focused tool's settings. Nothing launches on selection.
2. Press T in the roster, or click Target, to enter a hostname/IP or HTTP(S) URL.
   Setting a target does not submit work.
3. Press Enter/R in the roster, or click Launch, to submit only the selected tools.
   Successful submissions are deselected; rejected selections stay available to
   correct and retry. X/Clear clears selection, not running jobs.
4. Use F1/Help anywhere, or ? in the roster, for controls and commands. Escape closes
   dialogs. F5 refreshes. Ctrl+C detaches the TUI; the daemon's jobs continue.

Letters, spaces, question marks and Enter retain their normal behavior while the
command input has focus. A bare host becomes HTTPS for web tools; host-only tools
receive the hostname from a supplied URL. Every submitted tool/target is logged.
Selection launch uses each tool's saved form settings and creates independent jobs.
Blank optional fields use reviewed daemon defaults. Required wordlists, resolver
lists and reviewed Nuclei templates must be supplied before selecting those tools.
Settings persist within the current TUI workspace until edited; switching workspaces
clears them, including approval switches. The command input remains available,
for example `run ffuf https://example.com wordlist=/path/to/words.txt rate=1`.
Missing inputs or out-of-scope targets produce the daemon's rejection reason.

Forms expose the adapter's reviewed option contract, not every native switch or
arbitrary argv. Added controls include FFUF recursion/depth/strategy, Nmap TCP
connect/SYN/ports/timing, Katana crawl depth/JavaScript parsing, and Nuclei severity/
tags with reviewed local HTTP templates. Rates are per second, with packet/DNS
units labeled separately. Native scope, routing and rate enforcement still apply.

The roster/process view uses the latest 500 daemon jobs. If history is truncated,
unobserved tool states are marked unknown rather than incorrectly claimed idle.
Tables update in place, preserving scroll and the selected job as rows change.
Processes shows Tool, State, Progress and Cand; select a process row for its full
target, auth profile, dropped/attempt counts and recent per-job output. The
Candidates tab is then filtered to that job; All jobs clears that association.
Output is bounded recent history, not a complete stdout archive. Source scanners
and BBOT use their explicit TUI commands.

Use the Candidates tab or C outside the command input to cycle all candidates,
endpoints, URLs with query parameters, and finding candidates. Paging retains
original candidate IDs for handoff/verification. Export view saves every match
across all pages as NDJSON, CSV or Markdown. It asks for a destination and never
overwrites an existing file. Equivalent CLI commands are:

```bash
bash warden.sh candidates --params-only
bash warden.sh candidates --kind endpoint --job JOB_ID
bash warden.sh export /path/to/params.ndjson ndjson --params-only
bash warden.sh export /path/to/candidates.sarif sarif --params-only
```

Inside the TUI command input, use `candidates params_only=true` or
`export /path/to/params.ndjson ndjson params_only=true`. Viewing a filter never
silently changes a session save: `save` always captures the complete workspace.
Filtered export is the explicit way to retain a slice.

V toggles v32 coverage, which is hidden by default and is not polled while hidden.
The Events tab holds merged messages and highlighted NEW ASSETS alerts. The
summary counts unread new assets until Events is opened. The Job output tab holds
only the selected process's recent output/diagnostics. Narrow terminals stack
roster/activity, and short terminals use compact controls to keep results usable.

## Watches

Set a target, focus an approved recon tool in the roster and press W. Confirm the
interval in the dialog (default 86400 seconds; configurable 1–86400). No watch is
created until confirmation. Watches shows state and the latest added/removed
counts; Stop selected watch cancels it. The first successful run establishes a
baseline. Later successful runs emit differences; incomplete snapshots are
labeled partial. The daemon must keep running for watches to continue.
Use E/Apply first to configure the focused tool; W carries those saved settings
into the watch confirmation. Schedule-incompatible approval overrides are rejected
by the daemon. Watches is empty until you explicitly create a schedule.

External notifications remain off unless explicitly enabled with a reviewed
provider config, for example from the CLI:

```bash
bash warden.sh notify-enable --config /private/notify.yaml --external-approved
```

## Daemon profiles (Option A)

Press N or click New inside Warden to create an **engagement workspace**. Enter a
unique name, optional scope-filter rules, and choose whether
to check/install tools at startup. A new daemon starts with a private socket and
separate data root; no recon jobs start automatically. The TUI probes readiness
before optionally switching. Tool setup can take time; Cancel start cleans up a
pending startup. Ready daemons continue after TUI detach.

The Workspaces tab lists managed and externally configured sockets, status and
job/candidate counts. Switch, Start and Stop apply to its selected row. Start/Stop
only manage daemons created by this feature, with PID/creation-time/argv/socket
identity checks. External daemons can be switched to but are never killed here.
Stopping a nonempty workspace requires Save and stop or explicit Discard and stop.
Producers/jobs are quiesced before the final complete SQLite snapshot; a failed
save leaves the closed daemon and its data available for retry. Restarting begins
a new empty session; `restore` can explicitly load a saved snapshot into it.
Edit a stopped
workspace's scope file and restart it to apply new optional filter rules.

Workspace metadata lives in `<data_root>/workspaces/registry.json`, with private
scope, log, socket and per-workspace data directories. This registry is loaded
after TUI restart and merged with the optional external socket configuration.
Managed daemons share installed executable paths and the reviewed plugin folder;
their state, setup metadata and keyring namespaces remain separate. The registry
holds at most 16 managed workspaces. Names are 1–32 letters/digits/underscores/
hyphens. These are distinct from auth-header profiles created with `profile-add`.

Use one daemon process and private UNIX socket per profile. Scope, candidates,
request governors, failure circuits and watches belong to each process. TUI P
switches sockets; it never starts a daemon or scans. It clears the local target,
selection, filters and cached output to prevent mixing workspaces. A submission
batch finishes on its original socket before switching; delayed old replies are
ignored. These daemon profiles are distinct from HTTP auth-header profiles.

The supplied `tui-profiles.example.json` maps recon and sqli to the default
socket of their own data roots:
`~/.local/share/warden-recon/warden/run/warden.sock` and
`~/.local/share/warden-sqli/warden/run/warden.sock`. Names and paths are
configurable; relative paths resolve beside the JSON file. Use `tui --profiles
FILE`, the `WARDEN_TUI_PROFILES` environment variable, or the data-root
`tui-profiles.json`. A `--socket` that is not in the map is kept as an extra
selectable entry.

Prepare your reviewed scope files first, one per profile directory. With
`XDG_DATA_HOME` set per profile, each launcher creates its own private run
directory and default socket, so no `--socket` is needed. Start only the
profiles you need, in separate Kali terminals:

```bash
install -d -m 700 "$HOME/.local/share/warden-recon" "$HOME/.local/share/warden-sqli"
XDG_DATA_HOME="$HOME/.local/share/warden-recon" bash warden.sh daemon --scope "$HOME/.local/share/warden-recon/recon.scope" --authorized
XDG_DATA_HOME="$HOME/.local/share/warden-sqli" bash warden.sh daemon --scope "$HOME/.local/share/warden-sqli/sqli.scope" --authorized
XDG_DATA_HOME="$HOME/.local/share/warden-recon" bash warden.sh tui --profiles tui-profiles.example.json
```

Run the TUI line from this checkout, because the example file is relative to it.
Its own default socket is in the map, so the TUI opens on recon; P switches to
sqli. `bash warden.sh status` names the socket path and data root of the daemon
that answered, so a terminal can confirm which profile it reached instead of
assuming.

Separate data roots also isolate persistent setup/smoke metadata and encrypted
keyring namespaces; otherwise those resources can be shared by daemons using the
same data root. Rate/concurrency caps are per daemon, so concurrent profiles add
their traffic. Switching the TUI leaves the previous daemon's jobs running. Save
that profile's session before stopping its daemon terminal; Ctrl+C in the TUI
only detaches and does not stop watches or jobs.

Older daemons must be saved/restarted to load the new filtering API. Filtered
exports refuse an old backend rather than silently writing unfiltered data.
No new URL-parameter recipe or automatic chaining was added by this update.

## Setup and tool status

Startup inventories the implemented toolkit and attempts declared installs or
repairs. `setup` does the same explicitly; `setup --check` only checks.
`--no-auto-setup`, `WARDEN_AUTO_INSTALL=0` and `WARDEN_OFFLINE=1` disable
automatic installation. These last environment switches govern setup, not
permission to scan a network.

Setup supports Kali WSL, including a different machine's installation. It uses
that machine's apt availability, reviewed Go modules or isolated Python
installations. Root or passwordless sudo is needed for missing system packages.
A broken or unavailable tool is reported individually; it does not prevent
the daemon starting. Native ProjectDiscovery `httpx` and Python's unrelated
`httpx` CLI are distinguished by their flags. BBOT is pinned to 2.7.1; 3.x is
a separate compatibility review.

`tools` and `doctor` show presence/launch contracts. `adapters` shows
fingerprinted smoke evidence. A present executable, a successful empty scan
and a parser unit test are not equivalent to a verified adapter. Evidence
expires when relevant executable or Warden code fingerprints change.

Explicit adapter verification uses `smoke TOOL TARGET --expected KIND`; for
example, HTTPX expects `endpoint`, while a TLS port scanner expects `service`.
Smoke supports resolver/trusted-resolver selection, template approval and an
upstream CA bundle. It shares the daemon's scheduler, request governor and
profiles. Its job is visible in `jobs` and can be killed, while its candidate
buffer remains isolated from engagement results. The verification verdict is
recorded separately. The CLI waits for completion beyond 60 seconds, and the
TUI can process other commands while a smoke is pending.

Normal tool launches use private temporary HOME/data/cache/config/working
directories under `/dev/shm`; default reports and caches there are removed
after the job. Explicit Warden save/export retains the normalized results.
These directories do not sandbox trusted tool/plugin code. Use Warden's key
and profile inputs rather than relying on a tool's ambient home configuration.
Scope, URL-list and workflow JSON files accept UTF-8 with an optional Windows
BOM; workflow input size and nesting are bounded.

## Scope, traffic and failure handling

Targets are gated before launch and parsed candidates are checked again on
ingestion. Apex rules never implicitly authorize subdomains. Sensitive HTTP
paths need the explicit per-run approval flag; unsafe verbs need their own
approval. Untrusted Nuclei templates are rejected: selected templates must be
reviewed, HTTP-only and snapshotted for the run. DNS/IP service attribution is
cross-checked, including Naabu output for hostname targets.

Supported active HTTP adapters route through a local HTTP/HTTPS request meter.
A shared bucket admits actual requests with global, host and job limits (burst
one). HTTPS is mediated using a temporary per-job CA; upstream certificate
verification remains enabled. `--upstream-ca` adds an explicitly trusted lab
CA. Job status exposes admitted request counts. Native rate flags and concurrent
job reservations are additional limits.

DNS queries, SYN packets, TLS handshakes and passive providers' internal API
traffic are not counted as target HTTP requests. TLS/service tools use native
controls; their HTTP-meter count may correctly be zero. SubJS receives a
bounded local HTML document populated by Warden's scoped mediated fetch because
its native client ignores proxy settings.

There is no direct-network fallback for an HTTP adapter without a reviewed
route. Subzy uses a pinned private `warden-subzy` build with a mandatory explicit
proxy and local fingerprint data; setup leaves the upstream binary untouched.
Use `--fingerprints PATH` for a reviewed local dataset and `--scheme http|https`
to select its protocol. The native HTTP/TLS route checks are in
`scripts/smoke_subzy.py`. Raw-socket Smuggler remains blocked because the HTTP
meter cannot preserve malformed requests. Kiterunner scan remains blocked because
its static client has no verified proxy route. Cloud Enum remains blocked for provider-derived probing.
A tool being installed does not override such a runtime gate.

Per-host concurrency, safe retry/backoff, host cooldowns, AIMD adjustments on
observed HTTP 429s, per-(tool,host,cause) circuits and process-tree resource
sampling are implemented. Unsafe requests are not automatically replayed.
SQLmap, Ghauri and Commix use private tmpfs home/data/cache/working directories
so their default session files are cleaned instead of persisting outside the
explicit save flow.
`why` explains failures and `fix` requests a repair/relaunch; it does not
fabricate success. Progress percentages appear only when the tool emits a
recognized current/total counter. Otherwise the TUI shows activity, counts and
state. CR-only progress records and oversized output are handled with bounded
buffers.

## DNS brute force

For DNS brute force, select a small reviewed wordlist and resolver files:

```bash
bash warden.sh run puredns example.com --wordlist /path/to/labels.txt --resolvers /path/to/resolvers.txt --trusted-resolvers /path/to/trusted.txt --rate 1
bash warden.sh run shuffledns example.com --wordlist /path/to/labels.txt --resolvers /path/to/resolvers.txt --threads 1
```

`@trickest/resolvers/PATH` works for both resolver selections. PureDNS caps its
public and trusted query phases and accepts `--trusted-only` only with an
explicit trusted list. ShuffleDNS's reviewed binary offers concurrency limits,
not a DNS RPS flag; Warden does not present concurrency as measured DNS RPS.
MassDNS is an explicit setup dependency. DNS intermediates use temporary RAM
storage. These controls are separate from the HTTP request meter.
TestSSL uses an installed OpenSSL wrapper for capability checks: absent/sentinel
destinations use a failing Unix socket, avoiding unbounded localhost:443 probes
on WSL. Explicit scan destinations are preserved. Setup repairs older wrappers.

## Authorized local source scans

```bash
bash warden.sh run-source gitleaks /path/to/repo --source-root /path/to/authorized-parent
bash warden.sh run-source trufflehog /path/to/repo --source-root /path/to/authorized-parent
```

These are a distinct source job type. An explicit authorized root is required.
Warden scans a private read-only-input snapshot under `/dev/shm`, rejects
symlinks and special files inside it, and bounds it to 1000 files, 1000
directories, depth 64, 8 MB per file and 64 MB total. Original files are not
modified. Gitleaks uses explicit default rules rather than repository-supplied
configuration; TruffleHog credential verification and updates are disabled.

Normalized candidates contain file/line/rule attribution and hashes, never raw
secrets or scanner logs. Findings remain unverified even if a scanner's JSON
says Verified. Temporary snapshots are cleaned after completion or cancellation.
This is a filesystem scan, not an automatic remote Git clone or history scan.

## URL-list pipelines

```bash
bash warden.sh run-urls kxss /path/to/urls.txt --rate 2 --timeout 120
bash warden.sh runs
bash warden.sh run-get RUN_ID
```

The UTF-8 file holds one explicit HTTP(S) URL per line, up to 100 URLs and 1 MB.
Every URL is preflighted before any job starts. The list becomes a bounded DAG
with one job per URL, retaining host concurrency and rate accounting. KXSS
produces endpoint/parameter reflection leads, not proven XSS findings.

The installer builds `warden-kxss` from the pinned upstream source with a
mandatory proxy transport. The stock upstream client's transport ignores
proxy environment variables; it is not silently used as a replacement.

## Opt-in request/response evidence

```bash
bash warden.sh run nuclei https://example.com --templates /path/to/reviewed.yaml --templates-approved --capture-evidence
bash warden.sh evidence-list --job JOB_ID
bash warden.sh evidence-get EVIDENCE_ID
bash warden.sh candidate-evidence CANDIDATE_INDEX EVIDENCE_ID
bash warden.sh candidate-handoff CANDIDATE_INDEX
bash warden.sh candidate-get CANDIDATE_INDEX
```

Capturing is opt-in and stays in memory until an explicit save/export. The
bounded store retains up to 256 records / 16 MB, with 16 KiB body excerpts.
Sensitive headers, known keystore values and profile header values are redacted.
Captured content can still contain unknown target data; select and share it
deliberately.
HTTP-content-encoded and binary bodies are withheld because text redaction
cannot sanitize them reliably. Their metadata/hash and explicit withholding
flags remain; automatic handoff of a request with a withheld body is blocked.

Records are HTTP/1.1 reconstructions after mediation, not original TCP/TLS
bytes. Truncation and hashes are explicit. The operator selects same-job
evidence; a matching URL alone never proves which request triggered a lead.
Selected complete text requests preserve their method/body for Repeater
handoff. Truncated or binary requests cannot be silently replayed as text.
Redacted authentication must be restored during manual verification.

`candidate-burp INDEX --approved` uses MCP discovery and the SSE transport
with `create_repeater_tab` arguments. Configure `WARDEN_BURP_MCP_URL` for the
daemon's reachable endpoint. Installing the MCP Python package does not prove
a live Burp session works. WSL must be able to reach the actual Burp listener.
`candidate-verify INDEX --proof REFERENCE` is the manual finding boundary.
`candidate-triage INDEX --state STATE --note REFERENCE` records a group-level
review decision using `triaged`, `retest`, `accepted`, `rejected` or `duplicate`;
the last three require a note. Triage never changes `verified`, which still requires
the separate manual proof above. `finding-groups [--state STATE]` shows canonical
groups, their tool sightings and triage state. Findings with the same resource
and scanner identity are presented once; distinct scanners join the same group
as observations rather than new review rows.

## Reports, coverage and persistence

`save` creates a private atomic SQLite snapshot; existing files require
`--force`. Schema version 3 includes HTTP evidence and safe source-job context.
There is no automatic migration. `restore <snapshot.sqlite>` explicitly loads a
verified v3 snapshot into the running daemon; `--dry-run` verifies and counts
without changing live state. It never imports the snapshot's own scope rules:
every candidate, job, asset, endpoint, parameter and service must match the
daemon's current scope or is counted as skipped. Existing job IDs and candidate
rows are kept, so repeating a restore is idempotent. Restored jobs are marked
terminal; the live results archive picks the restored state up on its next save,
or use `save` for a standalone snapshot. NDJSON, CSV and Markdown exports
require an explicit command.
Restored findings carry the snapshot SHA-256, source path and restore time in
their evidence and provenance. Triage state survives the restore, and a restored
finding participates in canonical dedupe with later live sightings without
being marked verified.
Candidate list pages omit large evidence bodies; use `candidate-get` for
detail. Candidate, job, run, monitor, event and evidence stores are bounded.
Save and begin a new session when history limits are reached.

The TUI displays all 263 bundled v32 rows. Mappings mark conservative
attempted/candidate/blocked states; they never assert tested-clean or verified
automatically. Candidate output is deduplicated and capped, with dropped
counts/events.

Prowler (native/legacy/OCSF) and ScoutSuite JSON reports can be ingested:

```bash
bash warden.sh ingest /path/to/report.json --format auto --resource-scope /path/to/cloud-resource-scope.txt
```

DNS resources must match daemon scope. Non-DNS cloud identifiers require the
explicit resource allowlist (exact identifiers or narrow trailing ARN-prefix
wildcards). No account is audited by the import itself. Pacu has no generic
normalized report contract in this build.

## Reviewed integrations

BBOT launch and read-only attach are supported. The `active-http` profile is
restricted and metered; broader modules require their own review. Attach handles
rotation/truncation and does not run anything from an input report.

Trickest Mode A downloaded resolvers, wordlists and reviewed HTTP Nuclei
templates can be selected through the registries. Mode B needs an inspected
workflow-specific binding, token, nonrecursive assertion, cloud approval and
a client sign-off reference. Warden filters seeds before submit and outputs
after ingest. Trickest has no native scope allowlist; remote workflow behavior
must be reviewed. See `trickest.binding.example.yaml`.
An optional reviewed local read-only recipe can be selected as a bounded
fallback for confirmed remote rate/network failures; this is not a universal
translation of arbitrary hosted workflows.

HTTP/SOCKS routes and proxychains wrappers are supported where transport
compatibility is reviewed. `--rotation` accepts an already-provisioned,
reviewed FireProx/FlareProx binding; see `docs/ROTATION.md`. Warden does not
create cloud infrastructure or assert that an unreviewed stock worker meets
the required no-redirect/TLS/header-preservation contract.

Session keys are redacted and excluded from result snapshots. If an approved
encrypted OS keyring backend is installed and reachable, keys can persist there;
otherwise they stay in memory. Plaintext keyring backends are rejected.
Auth profiles currently support Katana/Nuclei. Notifications are opt-in.

The optional Windows kit at `/mnt/c/PentestTools` remains a read-only harness/
doctor input. Its active scripts are not automatically launched. Invoke
reviewed shell scripts through Bash rather than relying on DrvFS execute bits.

## Development and verification

Run from this checkout using the same Python environment and data root as
`warden.sh`:

```bash
bash warden.sh --python -m pytest -q
bash warden.sh --python -m ruff check src tests scripts
bash warden.sh --python scripts/verify_adapters.py
bash warden.sh --python scripts/lab_matrix.py --record dalfox graphw00f wafw00f arjun x8 crlfuzz sqlmap commix
bash warden.sh --python scripts/smoke_subzy.py
bash warden.sh --python scripts/smoke_source_jobs.py
bash warden.sh --python scripts/smoke_url_jobs.py
bash warden.sh --python scripts/smoke_http_evidence.py
bash warden.sh --python scripts/smoke_workflows_ipc.py
bash warden.sh --python scripts/smoke_meter_https.py
bash warden.sh --python scripts/smoke_bbot_local.py
bash warden.sh --python scripts/smoke_burp_sse.py
```

## Building a distributable wheel

Release assets are compiled, not source. `scripts/build_protected.py` translates
every module to a C extension, drops the `.py` sources, assembles the wheel and
installs it into a clean venv to confirm that `python -m warden` and `warden`
both start:

```bash
python3 -m pip install cython
python3 scripts/build_protected.py
```

One wheel is produced per CPython minor version, because extension modules carry
the interpreter's ABI tag. `.github/workflows/release.yml` builds 3.13 and 3.14
and publishes wheels only - never an sdist, which would carry the full source.
Compiled code still contains string constants, and `warden/data/` stays readable
because external tools open those paths directly, so this raises the cost of
reading the design rather than making it secret.

External smoke targets require `--targets targets.json --scope scope.txt
--authorized`; the verifier never invents wildcard scope. Local positive
fixtures prove that particular route/parser combination, not all versions,
targets or deployment environments. See `BUILD_STATUS.md` for remaining
acceptance gates and `docs/ADDING_TOOLS.md` for trusted plugins.


## Verifying the adapter matrix

Two loopback sweeps produce the evidence behind `warden adapters`:

```bash
python3 scripts/smoke_matrix.py            # static HTTP/TLS fixture
python3 scripts/lab_matrix.py --record     # deliberately vulnerable lab
```

Both record fingerprinted verdicts in the operator's `smoke.json`; a tool stays
`unverified` until its own parser produced the expected candidate kind. The JSON
reports under `reports/` list every blocked tool and the reason it cannot be
exercised locally. Any source edit changes the recorded fingerprint, so rerun
both sweeps after changing adapter or core code.

## Web console, actions and drift comparison

`warden web` serves a loopback operator console over the running daemon. It
covers the core operator loop through explicit actions: prepare
and launch tools, stop jobs and runs, start/stop watches, run recipes and
pipelines, ingest reports, save snapshots, export candidates (including a
self-contained HTML report), diff snapshots, verify candidates, mark coverage,
group findings and record triage decisions,
manage auth profiles, store provider keys, pause/resume the launch gate, change
concurrency and create/edit/install/remove custom tools. It also shows each
job's captured output.

```bash
bash warden.sh web --port 8765
bash warden.sh web --open          # also opens the printed token URL
```

The **Tools** module contains a prepared **tool deck**: every agent-launchable tool grouped
by `asset-discovery`, `enumeration`, `candidate-testing` (validation adapters
such as sqlmap, dalfox, commix, SSTImap), `cloud`, `pipeline`, custom and other
adapters. Cards show the selected daemon's readiness and open their structured
controls in one click; selecting a card launches nothing. A read-only **surface
map** groups candidates by host with asset/service/endpoint/finding counts,
per-host technology stacks and samples, and named pipeline presets are available
from the same page. The Results module also has a per-URL technology table with
CVE (NVD) and Exploit-DB search links. The full HTTP contract is documented in
[the console API reference](docs/web-operator-api.md).

The console separates the tool deck, workflows, results and job logs into
modules so a growing workspace does not present one long page. The **guided
tool picker** in Workflows is the shortest path: select URL-history tools
(`gau`, `waybackurls`, ...), crawlers including the local **`deep-crawler`**
adapter, page technology fingerprinting (`whatweb`, on by default with
`httpx`), optional parameter discovery (`arjun`, `x8`) and validation tools
(`dalfox`, `sqlmap`, `ghauri`, `commix`, `sstimap`). Warden runs only the
checked tools, normalises and sorts their URLs by endpoint/parameter signature,
and gives validation scanners only URLs with a real query parameter. `httpx`
enables its technology detector by default; the guided flow also fingerprints
individual crawled pages with `whatweb`, so a PHP login page and a
React/Angular dashboard remain separate stack observations. A bare endpoint is rejected at the adapter boundary as
well. Technology rows are observations only; use the NVD and Exploit-DB links to
check the product/version, then verify the affected range manually.

The **workflow builder** remains available for an explicit stage graph without
hand-writing YAML: choose `subfinder` → `gau`/`katana`, run `arjun` on a bounded
endpoint set for parameter discovery, use the local **`url-triage`** stage to
normalise and sort URLs by endpoint, parameter signature or host, then feed only
parameter URLs to `dalfox` (XSS) or `sqlmap`/`ghauri` (SQLi). The surface map
also shows endpoint → parameter edges and per-page technology stacks derived
from candidates. Every stage
has its own target cap, so a large crawl cannot silently turn into hundreds of
SQLi jobs. Templates cover recon-only and recon-plus-validation; both include a
bounded `whatweb` page-fingerprint stage. Saved workflows
land in the same private preset library the CLI and TUI use. Per-tool option
defaults can be saved from the TUI options dialog or the console's Launch panel;
they pre-fill the next form but still go through prepare, scope and readiness
validation. F3 opens the compiled command with the target shown as `$TARGET`,
lets you edit native flags and re-prepare, and runs only with the matching plan
receipt. Preview builds argv
and validates the graph before a job exists; Run is still explicit. Start from
[the example workflow](examples/pipelines/recon-validation.yaml).

The Workflows module also offers four profile-shaped archetypes: **Haddix
Deep Recon -> Exploit**, **Haddix Application Deep Dive**, **Quick URLs ->
Inject**, and **Continuous Asset Monitor**. Load one into the builder, review
and edit it, bind the saved preset to the current profile, then preview/run it
or schedule it for continuous operation. Bucket-aware `url-triage` stages sort
parameter URLs into SQLi, XSS, SSRF, open-redirect, SSTI, CMDi, CRLF, IDOR and
generic handoffs before validation. See
[the profile workflow architecture](docs/workflow-archetypes.md) for the phase
map and the deliberately unimplemented playbooks.

The `deep-crawler` adapter runs the user's reviewed Go crawler without copying
its source into Warden. The canonical source tree is **`~/deep-crawler-go`**
(the tree carrying the Warden fixes, marked with `WARDEN_FIXES`). A pristine
vendor copy without that marker is refused, so a setup run cannot silently
revert the fixes. Warden looks for `deep_crawler` on
`PATH`, in its managed `bin`, or at `~/deep-crawler-go/deep_crawler`; set
`WARDEN_DEEP_CRAWLER` to use another install. The bridge reads the crawler's
`endpoints`, `all_urls_raw`, `javascript_files`, `params_matrix` and
`sensitive_findings` artifacts, emits bounded endpoint candidates, and turns
secret hits into finding candidates that carry the signature name and a short
digest rather than the matched value. Generic `high_entropy_string` hits stay in
the artifact and are not emitted, so they cannot crowd out typed signatures. It applies `--max-urls`/`--max-runtime`
defaults. An unspecified crawl rate defaults to one request per second and is
forwarded to the crawler's own `--rate-limit`; set the `rate` option explicitly
to raise it within the native cap. Because the bridge stays silent until the
crawler exits, a deep-crawler job's no-output window is `max_runtime` plus ten
minutes instead of the generic ten-minute default; that covers the crawler's
post-crawl probes and the final emit without racing the bridge's own timeout. The crawl is pinned to the target host unless the engagement scope
explicitly allows its subdomains, so the tool never sends requests Warden's own
scope would reject. Static JavaScript extraction is always available; `render-js`
is opt-in and needs a local Chrome/Chromium build. A page's `<base href>` is
applied only to that document, never site-wide. The crawler's own
hidden-parameter probing is opt-in and bounded: it tests 146 parameter names
against at most 25 endpoints that answered (`--param-max-endpoints`), so
`arjun`/`x8` remain the separate route. The 401/403 all-method probe is opt-in
for the same reason: it sends POST/PUT/DELETE/PATCH and can change server state,
so the default crawl is GET-only.

Action requests are `POST /api/action` and are translated into the same daemon
IPC commands the CLI sends, so scope checks, tool selection, argument limits,
redaction and candidate policy are not reimplemented in the browser. The
console binds loopback only, rejects foreign `Host`/`Origin` headers, requires
the per-process token in the `X-Warden-Token` header for every mutation (an
HttpOnly cookie alone is rejected), accepts JSON only, limits bodies to 1 MiB
and serves a closed action allowlist. HTTP values are not interpolated into
shell commands. Workspace and preset operations use private local storage;
snapshot/export/tool definitions are written only on explicit actions.
CLI/TUI remain available and drive the same daemon. See
[the complete current web/API contract](docs/web-operator-api.md).

Candidate testing (SQL injection, XSS, command injection, template injection and
similar validation adapters such as `sqlmap`, `dalfox`, `commix` and `SSTImap`)
uses the same Launch form and the same argument validation as the CLI. Warden
still does not chain exploitation or promote a candidate without operator
verification.

`export` now also writes `html`: one self-contained file with inline CSS, no
scripts, no external assets, escaped candidate values and a manual-verification
notice. Use it for review or handoff. `sarif` writes SARIF 2.1.0 results at
`note` level with stable partial fingerprints and a manual-verification
property; it does not promote candidates to findings. The JSON/CSV/Markdown
formats are unchanged.

Because Warden keeps state in memory until it is saved, the saved SQLite
snapshot is the baseline for change detection:

```bash
bash warden.sh diff recon-baseline.sqlite
bash warden.sh diff old.sqlite --against new.sqlite --kind endpoint --limit 50
```

`diff` compares candidate identities only and reports added and removed rows with
totals; a saved baseline is required. It never contacts a target and does not
prove a removed asset is offline. Watches keep their own per-run drift in
`last_diff` and the `monitor_diff` events shown by the dashboard.

Recurring pipelines use the same validated run path and never overlap:

```bash
bash warden.sh pipeline-schedule examples/pipelines/local-web.yaml --interval 3600 --name nightly
bash warden.sh pipeline-schedules
bash warden.sh pipeline-unschedule SCHEDULE_ID
```

Each tick re-validates scope, tools and options. A failed tick is recorded and
does not stop later ticks. Schedules are not saved in SQLite snapshots and end
when the daemon stops; recreate them after a restart.

## Documentation

[The playbook](docs/playbook.md) is the single operator guide: install, surfaces,
workspaces, tools, pipelines, scope, evidence, the web API, the limits and what
is not yet proven. The remaining files are reference material and dated change
records, indexed in the playbook's last section.

| Document | Content |
| --- | --- |
| [Playbook](docs/playbook.md) | Everything an operator needs, in one page |
| [TBHM methodology](docs/tbhm-2026-deep-recon-enum-exploit.md) | Deep recon → enumeration → exploitation, and the explicit non-goals |
| [Haddix coverage](docs/haddix-methodology.md) | Which methodology steps are implemented, adapted or absent |
| [Workflow archetypes](docs/workflow-archetypes.md) | Archetype stage lists, triage buckets, profile bindings |
| [Web operator API](docs/web-operator-api.md) | Complete route and action reference |
| [Pipeline presets](docs/pipeline-presets.md) | Preset file semantics and stage-flag escaping |
| [Custom tools](docs/custom-tools-20261115.md) and [plugin API](docs/ADDING_TOOLS.md) | Definition schema and `ToolSpec` contract |
| [Process capacity](docs/process-capacity-20261115.md) | PID/stop controls and the capacity stress evidence |
| [Rotation bindings](docs/ROTATION.md) | FireProx/FlareProx binding contract |
