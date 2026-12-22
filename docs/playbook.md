# The Warden playbook

Everything an operator needs, in one place: what Warden does, how to run it, what
each surface can change, where the gates are, and what the project does **not**
claim to have proven.

This page was consolidated from the dated notes that used to live under `docs/`;
those files are gone and their history stays in the git log. Where the sources
disagreed — adapter and workspace counts, test totals — this page says so and
defers to the running daemon: `/api/status` reports the limits in force.

---

## 1. What Warden is

A reconnaissance and enumeration console for **authorized** engagements, running
on Linux. WSL is optional.

- One foreground **daemon** owns scope, jobs, rate/concurrency governors,
  candidates, watches, schedules, checkpoints and evidence.
- Three **clients** drive the same daemon over a private UNIX socket: the CLI,
  the Textual TUI, and a loopback web console. None of them re-implements scope
  or argument policy; they translate to the same IPC commands.
- Output is **candidates** — observations for a human to review. Nothing is a
  finding until `candidate-verify --proof` records one.

What it is not: a remote multi-user service (there is no RBAC, SSO or shared
workspace), an exploitation framework, a hosted asset graph, or a scanner that
turns tool output into verified vulnerabilities.

```bash
git clone https://github.com/EteRnityAtom/warden.git
cd warden
bash install.sh                # first install on a supported Linux distribution
bash warden.sh setup --check   # launch this checkout, inspect the tool roster
```

`install.sh` requires Linux with a supported package manager: `apt-get`
(Debian, Ubuntu, Kali), `dnf`/`yum` (Fedora, RHEL, Rocky, AlmaLinux), `pacman`
(Arch, Manjaro), `zypper` (openSUSE, SUSE), or `apk` (Alpine), in WSL or on a
normal Linux host. It creates one self-contained folder at `~/warden` (or the
folder given as the first argument: `bash install.sh /path/to/folder`), installs
this checkout and runs `warden setup`. The canonical launcher is
`~/warden/bin/warden`; an external launcher is written only when
`WARDEN_LAUNCHER_DIR` is set explicitly. Automatic tool installation uses the
detected package manager for OS prerequisites and translates package names for
it. Warden's own tools, caches, wordlists, templates, reports, target state
and database stay inside the folder. Tools without an available distribution
package use their pinned upstream source. A tool with no upstream source is
listed as a permanent gap; a tool whose install was **attempted and failed**
makes the installer exit non-zero instead of reporting success.

Every command goes through the wrapper:

```bash
bash warden.sh <command>
```

It selects this checkout's source, managed-tool PATH, data directory and socket
under `~/warden`. `WARDEN_HOME` keeps installs apart; `XDG_DATA_HOME` selects
`<XDG_DATA_HOME>/warden` when `WARDEN_HOME` is unset. `WARDEN_PYTHON` selects an
existing interpreter. The installed launcher is `~/warden/bin/warden`; it finds
its own folder, so the folder can be moved as one unit. An already-running daemon
does not reload edited Python — save its state, then restart it.

### Updating, health and a clean start

```bash
git pull                       # in the checkout
bash install.sh                # rebuilds the venv and reruns setup
bash warden.sh health          # environment check
bash warden.sh doctor          # optional Windows-kit report (--kit-root PATH)
```

After an update, save the session, restart the daemon and reopen the TUI; both
keep the code they started with. All state lives under
`${WARDEN_HOME:-$HOME/warden}` — source, venv, managed tools, caches, wordlists,
templates, reports, candidate database, workspaces, persistent target folders,
presets and sockets. `cache/`, `go/`, `cargo/`, `pipx/`, `tmp/` and `logs/` hold
toolchain caches and logs; `plugins/`, `custom-tools/`, `presets/`, `resources/`
and `wordlists/` hold shared configuration and inputs; any system wordlist path
is accepted as given, with an optional SecLists copy under `wordlists/seclists/`;
`results/current.sqlite`
is the live database and `results/archive/` keeps earlier sessions. Give
`install.sh` another folder or set `WARDEN_HOME` for a separate install, and
move the directory aside when you want to start from nothing. Removing a
workspace from the selector archives its files under `.deleted` instead of
erasing them.

### Persistent target folders

```bash
bash warden.sh target apple.com --authorized   # create/reopen folder, start deep recon
bash warden.sh targets                         # list folders, state and stored data
bash warden.sh targets restore                 # start target daemons interrupted by reboot
```

`warden target` normalizes a hostname, IP address or `http(s)://host/` URL,
requires `--authorized`, and uses the recon-only `deep-recon-2026` pipeline.
Each target gets a private folder at
`${WARDEN_HOME:-$HOME/warden}/targets/<target>/`. The folder name
is readable (`apple.com`) unless it must be shortened or hashed for an IP
address or the 107-byte UNIX socket path limit.

| Path inside the target folder | Contents |
| --- | --- |
| `target.json`, `scope.txt` | target metadata, last scan entry and enforced scope |
| `daemon.log`, `run/warden.sock`, `run/candidates.sqlite` | log, socket and candidate log |
| `data/warden/results/current.sqlite`, `data/warden/results/archive/` | live and archived result databases |
| `data/warden/resume/checkpoints.sqlite` | pipeline run checkpoints |

The target daemon runs with `--persistent-session`. A clean restart keeps the
candidate log and moves the previous result database into `archive/`; an
unclean shutdown is adopted and archived the same way. Running the TUI or web
console scans `targets/` on startup, reconciles stale PIDs and restarts target
daemons interrupted by a system shutdown. A target stopped by the operator stays
stopped and keeps its retained data. Deleting it moves the folder under
`targets/.deleted`; no target scan data is stored outside its folder. Shared
tools, presets and plugins stay in the shared data root.

| Symptom | First thing to run |
| --- | --- |
| `status` cannot reach the daemon | start `daemon` in the foreground and read the socket path it prints |
| A tool is missing or blocked | `readiness TOOL` names the exact blocker |
| A job failed | `why JOB_ID`, then `fix JOB_ID` |
| The web console rejects the token | reopen the URL it printed; switching workspaces rotates the token, so reload other tabs |
| Old behaviour after an update | save, restart the daemon, reopen the TUI |

---

## 2. Quick start

```bash
# 1. scope: an apex and its wildcard are separate rules
cat > /path/to/scope.txt <<'EOF'
example.com
*.example.com
192.0.2.0/24
EOF

# 2. daemon (foreground, one terminal)
bash warden.sh daemon --scope /path/to/scope.txt --authorized

# 3. clients (another terminal, same directory)
bash warden.sh status
bash warden.sh tui
bash warden.sh web --port 8765     # prints a token URL; open it
bash warden.sh readiness nmap
bash warden.sh run httpx https://example.com --rate 1
bash warden.sh jobs
bash warden.sh candidates
bash warden.sh why JOB_ID
bash warden.sh kill JOB_ID
bash warden.sh save /path/to/results.sqlite
```

Starting the daemon, the TUI or the web console launches **no scans**. Nothing
runs until you submit it. To give one target its own persistent folder and
start the recon-only full pipeline, run:

```bash
bash warden.sh target apple.com --authorized
bash warden.sh targets
```

### First run, step by step

Each step says what to run and what you should see. If a step does not look like
the description, the next command is usually the diagnostic (`status`,
`readiness`, `why`).

**1 — Install on Linux.**

```bash
git clone https://github.com/EteRnityAtom/warden.git
cd warden
bash install.sh
bash warden.sh setup --check
```

`install.sh` creates the venv and installs this checkout, then runs `warden
setup`. `setup --check` prints the roster with each tool's state: `ready`,
`needs options`, or `not installed` with the exact blocker. A tool with no
upstream source is listed as a permanent gap rather than silently dropped.
Nothing is scanned.

**2 — Write the scope you are authorized to test.**

```bash
mkdir -p ~/engagements/acme
cat > ~/engagements/acme/scope.txt <<'EOF'
example.com
*.example.com
192.0.2.0/24
EOF
```

An apex and its wildcard are separate rules: `example.com` does not authorize
`api.example.com`. For a local lab, put `127.0.0.1` in the file and use loopback
URLs.

**3 — Start the daemon** (terminal 1; it stays in the foreground).

```bash
bash warden.sh daemon --scope ~/engagements/acme/scope.txt --authorized
```

You should see the session start and the socket path. `--authorized` is the
required acknowledgement, and a scope you authorize is enforced: the daemon
reports `scope_enforced: true`. `--enforce-scope` remains an explicit synonym.
Starting with `--scope` but without `--authorized` prints a warning that the
file is loaded but not applied, and `--authorized` without `--scope` is refused.
The default socket is `~/warden/run/warden.sock` (under `WARDEN_HOME` when set).

**4 — Check the session from terminal 2.**

```bash
cd ~/warden          # same checkout directory as terminal 1
bash warden.sh status
bash warden.sh readiness httpx
```

`status` reports the session id, running/queued counts, limits and socket.
`readiness` answers `ready`, or names the blocker: not installed, missing
wordlist or template, missing provider key, or a reviewed binding required.

**5 — Preview before launching.**

```bash
bash warden.sh run httpx http://127.0.0.1:8000/ --preview
```

It prints the argv and whether the plan is valid, and creates no job. Preview
validates arguments and scope; the daemon re-checks both at run time.

**6 — Run it and watch it.**

```bash
bash warden.sh run httpx http://127.0.0.1:8000/ --rate 1
bash warden.sh jobs
```

`run` returns a job ID; `jobs` shows it running, then its terminal state and
candidate count. If it failed, `bash warden.sh why JOB_ID` explains the cause and
`bash warden.sh fix JOB_ID` requests a repair. `bash warden.sh kill JOB_ID`
stops that job and leaves the others alone.

**7 — Read what it found.**

```bash
bash warden.sh candidates
bash warden.sh candidate-get 0
```

Candidates are observations — assets, services, endpoints, parameters, finding
candidates. A tool printing "verified" is still a candidate here; §13 has the
single command that changes that.

**8 — Chain tools into one run.**

```bash
bash warden.sh pipeline-preview examples/pipelines/local-web.yaml
bash warden.sh run-pipeline examples/pipelines/local-web.yaml
bash warden.sh run-progress RUN_ID
```

Preview checks nodes, options and files and prints example argv per layer
without launching. `run-pipeline` launches only the listed stages;
`run-progress` shows each stage's state, counts and job IDs, and
`run-stop RUN_ID` cancels the run's own jobs.

**9 — Prove one candidate, then save.**

```bash
bash warden.sh candidate-verify 0 --proof CASE-1234
bash warden.sh save ~/engagements/acme/results.sqlite
```

`candidate-verify` is the only path from candidate to verified finding, and it
needs your reference. `save` writes a private atomic SQLite snapshot; until then
the session lives in the daemon's memory. `restore` loads it back later.

**10 — Open the other surfaces when you want them.**

```bash
bash warden.sh tui                 # roster, processes, candidates, watches
bash warden.sh web --port 8765     # open the token URL it prints
```

Both drive the same daemon and neither starts a scan by itself. Close the web
console with Ctrl-C; stop the daemon last, after saving.

---

## 3. Surfaces

| Surface | Start | What it can do |
| --- | --- | --- |
| Daemon | `bash warden.sh daemon [--scope FILE --authorized]` | Owns everything; foreground process with a private socket |
| CLI | `bash warden.sh <command>` | 116 subcommands: launch, monitor, results, targets, workflows, export, setup, review |
| TUI | `bash warden.sh tui` | Tool roster and forms, processes, candidates, coverage, events, watches, workspaces |
| Web console | `bash warden.sh web --port 8765` | 31-panel operator console for the same daemon — launch/stop, workspaces, presets, guided runs, workflow builder, surface, parameters, JavaScript, screenshots, integrations, reports, coverage, save/export |

The web console is **not read-only**. It binds loopback only, rejects unexpected
Host/port and cross-origin mutations, loads no external assets, and prints a
per-process token URL. Do not put it behind a public listener or tunnel.

### TUI keys

| Key | Action |
| --- | --- |
| `T` | Set target |
| `Space` | Open a tool's options and select it |
| `E` / Apply | Edit and save the focused tool's options |
| `F2` | Native-flag help and traffic explanation |
| `F3` | Validate the command without running it |
| `R` | Launch only the selected tools |
| `X` | Clear the selection |
| `U` | Run the selected discovery/crawl/parameter tools as a parameter-URL recipe |
| `W` | Create a watch for the focused tool's saved settings |
| `N` | New engagement workspace |
| `P` | Switch workspace socket |
| `F4` | Custom tools (add/edit/import, parser test, installer) |
| `F6` | Presets library |
| `K` | Stop the highlighted job (or the job in detail) |
| `F1` | Help |

Stopping one job leaves the others running and keeps their results. `K` acts on
the Warden **job ID**, never an OS PID; the command equivalent is
`kill JOB_ID`.

### A recorded walkthrough

[`demo/warden-tour.mp4`](../demo/warden-tour.mp4) is a 1:20 tour of one loopback
engagement, recorded in this order: the web console sets a target, narrows the
run to `httpx` and `katana` and starts it, then the CLI prints that same run and
its job IDs, then the TUI lists those jobs and launches one more. All three
surfaces talk to one daemon, so the IDs in the console are the IDs the CLI and
TUI show.

---

## 4. Workspaces

A workspace is an engagement: its own daemon, private socket, data root, scope,
candidates, limits, keys and logs. The client switch never starts a daemon or
scans, and it clears the local target, selection and filters so two engagements
cannot mix.

```bash
bash warden.sh tui                  # N to create, P to switch
bash warden.sh tui --profiles FILE  # or WARDEN_TUI_PROFILES
bash warden.sh tui --restore-profiles
```

- Creating one launches **no** work; tool check/install is a separate explicit
  choice.
- Stopping a non-empty workspace requires **Save and stop** or explicit
  **Discard and stop**; producers are quiesced before the SQLite snapshot, and a
  failed save leaves the daemon and its data available for retry.
- Deleting asks for confirmation, rejects a stale confirmation, archives the
  files under `.deleted`, and for an external connection removes only the
  shortcut — that daemon keeps running.
- The registry holds at most 64 workspace records; `/api/workspaces` reports
  the ones that exist, and `/api/status` reports the limits in force.
- Managed workspaces share executables and the plugin folder; state, setup
  metadata and keyring namespaces stay separate.

Limits are per workspace, set at creation and applied on later starts:

| Setting | Bound | Default |
| --- | --- | --- |
| Parallel jobs per workspace | 256 | 3 |
| Parallel jobs per target host | 256 | 3 |
| HTTP rate cap per workspace | 100,000 | 5 req/s |
| HTTP rate cap per target host | 100,000 | 5 req/s |
| Candidate log cap per workspace | 10,000,000 or `0` = no limit | 50,000 rows |
| Per-job output lines per workspace | 10,000,000 or `0` = no limit | 50,000 lines |
| Jobs retained per session | unbounded | unbounded |
| Retained runs / monitors / schedules | 1,000 / 100 / 100 | same |

Managed workspaces store and pass all six execution limits at startup
(`--parallel`, `--host-parallel`, `--rate-cap`, `--host-rate-cap`,
`--max-candidates`, `--max-output-lines`). The TUI new-workspace dialog and
the Web UI new-workspace dialog expose all six fields. For an unlimited managed
workspace enter `256`, `256`, `100000`, `100000`, `0` and `0` in that order
(parallel jobs, parallel per host, HTTP rate cap, host HTTP rate cap, candidate
log cap, per-job output lines). Profiles store the limits, and a later start
applies them again.

For an unlimited standalone daemon, use every opt-out explicitly:

```bash
bash warden.sh daemon --scope ~/engagements/acme/scope.txt --authorized \
  --parallel 256 --host-parallel 256 \
  --rate-cap 100000 --host-rate-cap 100000 \
  --max-candidates 0 --max-output-lines 0 --no-auto-setup
```

`--max-candidates 0` keeps every candidate and `--max-output-lines 0` removes
the per-job output cap. `256` parallel jobs and `100,000` req/s are Warden's
platform ceilings. Scope enforcement, authorization and the request meter still
apply. For a running session, `parallel 256 256` in the command bar changes
only the parallel limits; rate, candidate and output-line settings come from
daemon/workspace startup.

Auth-header profiles (`profile-add`) are a different thing from workspaces.

---

## 5. Tools

The roster registers 66 target adapters, grouped as asset discovery,
enumeration, candidate testing, cloud and other. Six source scanners
(`gitleaks`, `trufflehog`, `semgrep`, `opengrep`, `npm-audit` and `yarn-audit`)
are separate `run-source` jobs rather than target adapters. Each adapter has one
declarative `ToolSpec`; a single `SpecAdapter` applies argument validation, the
scope gate, rate reservation, stall detection, retries, parsing and evidence
capture.

### Readiness

`readiness` distinguishes: installed, missing dependency, missing provider key,
required option/wordlist/template, reviewed binding needed, and deliberately
blocked (`kiterunner`, `smuggler`, `cloud-enum`). A blocked adapter is never
silently replaced by a stub or a demo.

```bash
bash warden.sh readiness nmap
bash warden.sh readiness trickest      # same token gate as trickest-cli
```

Every TUI tool has a settings form. Readiness reports the **effective** route
(native vs metered) instead of claiming measured requests for direct native
execution.

### Native flags

Use the tool's own spellings after `--`, or in the form's **Prefix flags**
field (native arguments remain accepted as `native_args` in pipelines):

```bash
bash warden.sh run nmap 127.0.0.1 -- -Pn -sV -p22,443 -T3
bash warden.sh run httpx https://example.com -- -title -sc -timeout 10
bash warden.sh run ffuf https://example.com -- -w '/path/words with spaces.txt' -e .php -mc 200 -t 2
```

**Exact native arguments** replaces all generated argv, including input/output
switches — you must include them yourself:

```bash
bash warden.sh run nmap 127.0.0.1 --exact-args='-Pn -sV -p22,443 {target}'
```

`{target}`, `{host}` and `{url}` are substituted per argv element. There is no
shell evaluation; pipes and redirection need a wrapper executable.

Native input accepts spaces, newlines and standalone comma separators between
completed options (`-mc 200,-fs 0`), quoted values, and compact numeric switches
(`-fs0`, `-timeout10`). Regexes, filenames and free text stay literal. Every
target adapter shares this parser, and each exposes its reviewed controls through
the same form; F2 also lists the historical flag catalog, whose labels no longer
gate execution. **The tool's own parser remains the final judge of a value.**

### FFUF position

| Location | Template |
| --- | --- |
| Path | `https://example.com/FUZZ` |
| Nested path | `https://example.com/api/FUZZ/details` |
| Query value | `https://example.com/search?q=FUZZ` |
| Hostname | `https://FUZZ.example.com/` (needs wildcard scope) |
| Virtual host | URL plus `-H "Host: FUZZ.example.com"` |
| Body | URL `/submit` plus `-d "q=FUZZ"` (POST by default) |

A body defaults to POST; recursion requires a path URL ending `/FUZZ` with no
body or Host fuzzing. If no template contains FUZZ, ordinary directory
enumeration appends `/FUZZ`.

Wordlists are passed to tools as text without rewriting: percent escapes, query
text, traversal strings and sensitive-looking words are all allowed. Files must
be regular files with bounded lines; DNS inputs keep DNS validation. FFUF `-ic`
and `-D` keep their native comment/extension semantics.

### Passive sources, JavaScript and built-in probes

Warden ships built-in, scope-filtered analyzers that run through the same job
path and candidate store as external binaries:

- `amass` runs in true passive mode with a temporary private database and
  retries a sparse apex-only result with a fresh database; `ctfr` tries crt.sh
  and Cert Spotter first, then HackerTarget and RapidDNS fallbacks. Both feed
  normal asset candidates.
- `js-analyze` fetches a page or JavaScript file through the shared HTTP meter,
  follows inline, external, lazy and source-map scripts, beautifies minified
  code and stores artifacts under `<data-root>/js-analysis`. It emits endpoint,
  technology and finding candidates; secret values are never printed or stored
  in reports — findings carry a digest and source location only. The optional
  `browser` mode needs Playwright and Chromium.
- `framework-playbooks` auto-selects from detected technologies or accepts an
  explicit `framework` (`spring`, `laravel`, `nextjs`, `django`, `symfony`,
  `fastapi`, `graphql`, `go-pprof`, `jwt`, `ssti`, `deserialization`). It sends
  bounded, reviewed GET-only path probes through the meter and stores reports
  under `<data-root>/framework-playbooks`; findings carry metadata and digests,
  never secret bodies.
- `git-dumper` and `githack` are built-in `.git` exposure probes through the
  shared meter. They check metadata such as `HEAD`, `config`, `index`, reflog
  and packed refs, and emit metadata and digests only — no repository content
  is stored or printed.
- `ws-fuzz` opens a bounded, scope-pinned WebSocket and sends reviewed GraphQL
  handshake messages (`connection_init`, `subscribe`, `ping`). Response records
  keep digests, not bodies. Custom messages are allowed only with
  `messages_approved`. WebSocket traffic is not counted by the HTTP meter.

### Per-tool defaults

`<data-root>/tool_defaults/<tool>.json` holds saved defaults, shared by the TUI
**Save as default**, the web Launch panel and pipeline stages. Each tool loads
researched editable **Prefix flags** in the web form; edit them for one run, or
click **Save as default** to keep a custom value until it is changed or cleared.
All reviewed prefix flags are editable in the single field; there are no hidden
read-only switches. **Clear default** restores the built-in prefix flags.
Directory brute-force tools (`ffuf`, `feroxbuster`, `dirsearch`, `gobuster`,
`wfuzz`) require a wordlist path; the web form pre-fills and saves it for that
tool until it is changed. FFUF is locked at launch to the bundled `@quick-hits`
canary list with one worker; recon archetypes also feed it live HTTP origins
only. Saved custom FFUF wordlists or `-w`/`-t` flags are stored for editing but
do not widen the launched scan.
Defaults only pre-fill: preview and submit revalidate everything. A saved `rate`
above the daemon's cap is dropped for that launch rather than failing the run.

### Known limitations

- **dalfox v2 can crash in its headless step.** v2 verifies findings in a
  headless browser, and when that browser cannot be allocated it panics inside
  chromedp and exits 2. Measured twice: on a metered dead target whose every
  request came back as a proxy error (an unreachable upstream), and on an
  ordinary metered finding scan in CI. `why` reports cause `crash` and names
  chromedp; on the dead target the proxy answers did reach the tool, so the
  fault is inside dalfox rather than the meter. A crash is not retried. dalfox
  v3 exits 0 for the same target, and `tests/test_dalfox_live.py` measures both
  majors in CI. On v2 the `skip_headless` control adds `--skip-headless`, which
  drops that step; v3 has no such switch and its argv is unchanged.
- **testssl's timeout switches depend on the build.** Kali ships builds both
  with and without `--socket-timeout` and `--openssl-timeout`; Warden reads the
  installed binary's own `--help` and passes each one only when it is listed,
  so a build that dropped a switch no longer fails with "unrecognized option".
  A `native_timeout`/`openssl_timeout` request the build cannot honour is
  omitted rather than passed. Any other long switch Warden sends is checked
  against the same help before launch.
- **gobuster on a wildcard host.** A host that answers every path (wildcard
  DNS, a CDN error page) makes gobuster abort with exit 1 and no results.
  Before a metered gobuster job reads its wordlist, Warden fetches two
  random paths through the job's own proxy; when both answers have the same
  length it records `filter_size` for that length (shown as `wildcard_filter`
  in `events`) and gobuster excludes it. An explicit `filter_size` skips the
  probe. The two probe requests count against the job's rate.
- **dnsx resolves through the host's own nameservers by default.** Its
  compiled-in public resolver list answered in seconds per name (or not at all)
  on WSL's NAT, so 1,000 permutations took many minutes. When no `resolvers`
  list is selected, Warden copies the `nameserver` entries from
  `/etc/resolv.conf` to `<data root>/resources/system-resolvers.txt` and passes
  that file with `-r`. An explicit `resolvers` option still wins.
- **A dnsx record is only an asset when it actually answers.** `dnsx -j`
  prints a record for NXDOMAIN too; the parser keeps only a
  `status_code: NOERROR` answer carrying an `a`, `aaaa`, `cname`, `mx` or `ns`
  value. A 1,000-name permutation set that claimed 783 "resolved" hosts now
  reports the few names that exist.
- **Permutation result limits are explicit opt-ins.** The archetypes set no
  alterx `result_limit` or waymore `result_limit`, so every generated name and
  archived URL is kept. A preset can set `result_limit` (alterx `-limit`,
  waymore `-lr`) when a run needs a cap.
- **an empty ASN lookup is an empty stage, not a failed one.** asnmap exits 1
  when a lookup finds no mapping rows. A silent exit 1 with no output is now a
  completed, empty job (`empty` stage); a provider error keeps its stderr text
  and remains a failure, as does any other exit code.
- **asnmap needs a PDCP key and never prompts.** Its adapter passes
  `-auth=false` because `-auth` is the interactive credential configurator.
  That flag only skips the startup prompt: the API still requires
  `PDCP_API_KEY`, and a rejected lookup makes asnmap open `/dev/tty`, which no
  headless job can answer. A key stored with `key-set` travels in the
  environment; without one, readiness reports the missing key and the launch is
  refused with that reason instead of failing later as a stage error.
- **dmarc-recon needs your reverse-lookup database, and the repository builds
  it.** Warden installs the binary and its wrapper but never supplies or
  downloads the SQLite index of your own DMARC reports; `readiness
  dmarc-recon` reports `runtime input required: dmarc_db` until you name the
  file, and `tools`/`doctor` list the same required input. A run without it is
  rejected before launch. Build the file from the domains you already have
  (aggregate reports' `policy_published` domains, a scope list) with
  `python3 scripts/build_dmarc_db.py domains.txt --db ~/dmarc.sqlite`: each
  domain's own `_dmarc` TXT record is resolved and its `rua`/`ruf` address
  recorded. A CSV/TSV with `domain` and `rua` columns (or the same as JSON) is
  loaded without DNS. The schema is one table, `domains(domain, rua)`, which is
  all `dmarc-recon` reads; it opens the file read-only and never writes it.
  The TBHM toolkit's own `dmarc_recon.db`
  (`dmarc_records(domain, ..., rua, ruf, ...)`, addresses stored as
  `mailto:`-prefixed lists) is read as supplied: the table is detected when
  `--table` is not given, addresses are normalised on both sides, and `ruf` is
  consulted when that column exists.
- **openintel-subs reads your OpenINTEL snapshot offline.** The TBHM 2026
  toolkit ships `openintel-subs`: a ~2.5 GB SQLite file of `domains(domain,
  sub)` rows from five years of Umbrella-toplist forward DNS, plus a small CLI
  that queries it. Warden drives the data through a bundled stdlib reader, so
  there is no binary to build and nothing to compile. `readiness
  openintel-subs` reports `runtime input required: openintel_db` until you name
  the file: `run openintel-subs example.com --openintel-db
  ~/openintel-subs/subs.db`, or the same field in the tool form. The file is
  opened read-only, no query reaches the target or a provider, and each
  in-scope subdomain becomes an asset candidate in the Surface and
  `subdomains` views.
- **httpx-waf adds the WAF behind a 403 page.** Upstream httpx reports
  `cdn_name` from IP ranges only; the TBHM `httpx-waf` build fingerprints the
  blocking response and emits `waf_name`. Warden already stores that field as
  host metadata, so once that build is the `httpx-waf` binary on PATH the
  label appears in the Surface "WAF / CDN" column and host detail. Warden does
  not vendor or build Go code: `readiness httpx-waf` names the build command
  (`cd httpx-waf && go build -o ~/.local/bin/httpx-waf ./cmd/httpx`). The label
  is display metadata, never a vulnerability claim.
- **Local source scanners and integrations are not target smokes.**
  `gitleaks` and `trufflehog` scan a local source snapshot (`run-source`),
  `bbot` launches with `launch-bbot`, and `trickest-cli` with `run-trickest`.
  `smoke` names that launch path instead of claiming no adapter exists, and
  `tools`/`doctor` show the same `verify_with` route.

---

## 6. Custom tools and plugins

### Definitions (no code) — `F4` or `tool-add`

```bash
bash warden.sh tool-add                          # wizard
bash warden.sh tool-add --config examples/tools/ffuf-custom.yaml
bash warden.sh tool-list
bash warden.sh tool-help ffuf-custom
bash warden.sh tool-test ffuf-custom --sample /path/to/sample.jsonl
bash warden.sh run ffuf-custom https://127.0.0.1/FUZZ -- -w /path/to/words -mc all
bash warden.sh tool-edit ffuf-custom
bash warden.sh tool-reload
bash warden.sh tool-export ffuf-custom /new/path/tool.yaml
bash warden.sh tool-remove ffuf-custom
```

```yaml
schema: 1
name: my-scanner
executable: /path/to/scanner
args: ['--input', '{input_file}', '--json', '--report', '{output_file}']
input: {kind: path, mode: file}
output: {format: json, source: file, kind: finding_candidate, field: 'results[*].path'}
help_args: [--help]
success_codes: [0, 1]
install: [[pipx, install, YOUR_PACKAGE]]
auto_install: false
```

The F4 screen covers: name and executable; argument template; input kind (URL,
host, path, text) and delivery (argv, stdin, generated file); output source
(stdout or per-job file) and format (lines, JSONL, JSON doc, CSV, regex, raw)
with dotted selectors such as `results[*].url`; candidate kind; progress regex;
native control defaults; help and installer argv.

- **Test parser** uses sample text only and runs nothing. **Tool help** runs the
  configured help command. **Install** runs the installer argv, with no shell
  expansion.
- Typed controls are small YAML entries: `threads: {flag: --threads, type: int,
  default: 4, min: 1, max: 500}`, `type: bool|int|choice|str|path`,
  `required: true`, `directory: true`.
- Input `path + stdin` streams the file; `path + file` passes `{input_file}`;
  text/host/URL file mode creates a private per-job file. Output file mode
  requires `{output_file}` and is unique per job.
- A regex parser needs `(?P<value>...)`; progress needs `(?P<current>...)` and
  `(?P<total>...)`. CSV supports headers, delimiter and quoted multiline fields.
- `success_codes` adds proven nonzero success exits; `long_running: true` keeps a
  collector alive until stopped; `proxy_flag` opts a custom HTTP tool into the
  meter (otherwise its traffic is unmeasured).
- Active and queued jobs keep the adapter they started with; edit, then
  `tool-reload` on each running workspace that should see the change.

Captured output: stdout or report file per job, up to 8 MB each, 128 reports and
32 MB total, with explicit size, SHA-256, truncation and eviction. Structured
formats also produce candidates; a binary report stays downloadable without
inventing candidates.

```bash
bash warden.sh tool-output JOB_ID
bash warden.sh tool-output JOB_ID --export /new/path/report.bin
```

### Plugins (code) — one `ToolSpec` per tool

Plugins live in `$WARDEN_PLUGINS` or `<data-root>/plugins`
(`~/warden/plugins`), must be owned by you and not group/world
writable; symlinked plugin files are rejected and files starting with `_` are
ignored. Plugins run Python with daemon privileges — validation is not a sandbox.

```python
from warden.adapters.base import ParsedLine
from warden.adapters.spec import ToolSpec, http_url

SPECS = (
    ToolSpec(
        name="myscan",
        binary="myscan",
        argv=lambda target, options, rate_cap: [
            "myscan", http_url(target, "myscan"), "--rate", str(options["rate"]),
        ],
        parse=lambda line: ParsedLine(line.strip()) if line.strip() else None,
        options=frozenset({"rate"}),
        http=True,
        notes="one line per endpoint",
    ),
)
```

Contract highlights: `SPECS` is a tuple; `name` cannot shadow a built-in;
`binary` is the real executable; `argv` returns a list (never a shell string)
and may raise `Rejected`; `parse` returns `None` for non-candidates; `http=True`
is mandatory for anything that sends requests to the target; `option_meta`
describes custom option names; `nonzero_ok` only for exits proven by running;
`rate_unit="packets"` for packet-rate scanners; `long_running` for collectors;
`progress_re` needs two groups. A hit-only tool must declare its kind:
`ParsedLine(target, {"line": line}, "VULNERABILITY")`.

Verify by running, never by presence:

```bash
bash warden.sh plugins
bash warden.sh smoke myscan http://127.0.0.1:8080 --expected endpoint
bash warden.sh adapters        # verified vs unverified, with evidence
```

---

## 7. Running work

| Kind | Command | Notes |
| --- | --- | --- |
| Single job | `run TOOL TARGET [-- options]` | Scope and rate gates apply |
| Preview | `run TOOL TARGET --preview` | Builds and validates argv, launches nothing (DNS may resolve) |
| Smoke | `smoke TOOL TARGET --expected KIND` | Records adapter evidence, separate from engagement results |
| Selected tools → parameters | `run-recipe url-params TARGET --tools subfinder amass katana` | Only the selected tools; discovery feeds Katana; no HTTPx added silently |
| URL list | `run-urls kxss /path/urls.txt --rate 2` | One HTTP(S) URL per line, 1–100 URLs of ≤4096 characters, every URL preflighted into a bounded DAG |
| Source scan | `run-source gitleaks /path/repo --source-root /path/authorized-parent` | Read-only snapshot under `/dev/shm`; 1000 files, 8 MB/file, 64 MB total; no raw secrets in candidates |
| Attach | `attach TOOL PATH TARGET` | Tails an existing file through that tool's parser; executes nothing, never modifies the file |
| Pipeline | `run-pipeline FILE` / `preset-run NAME` | See below |

`run-recipe` accepts `--spec options.json` (options for selected tools only,
rejected otherwise), `--max-hosts` and `--timeout`. It enables Katana's `-duf` so
distinct URLs survive identical bodies; `disable_unique_filter: false` restores
native content filtering.

Sensitive-looking URLs are held per request unless the run explicitly approves
them (`--sensitive-approved`); holds never become candidates.

### Set a target and run one tool

Scope decides whether a target is allowed; a surface only decides where the
target comes from. All three drive the same daemon, so a job started in one
appears in the others.

**CLI** — the target is an argument:

```bash
bash warden.sh run httpx https://example.com --preview   # argv and plan, launches nothing
bash warden.sh run httpx https://example.com --rate 1    # launch, prints the job ID
bash warden.sh jobs                                      # state, PID, timings
bash warden.sh why JOB_ID                                # cause and remedy for a failure
bash warden.sh kill JOB_ID                               # stops that job only
```

**TUI** — the target is held in the target prompt:

1. `T`, type the target, `Enter`.
2. `Space` opens a tool's options and selects it; `E` edits and saves them.
3. `F3` validates the exact command without launching it.
4. `R` launches the selected tools only; `X` clears the selection.
5. In the jobs panel `K` stops the highlighted job; other jobs and their results
   stay.

**Web console** — `bash warden.sh web --port 8765`, then open the printed token
URL:

1. Pick the daemon in the **Workspace** selector in the top bar, beside the
   profile card in the sidebar; the **+** next to it opens **New engagement
   workspace**, which creates a separate daemon and launches nothing.
2. **Tools & readiness** → **Run a tool**.
3. Set **Tool** and **Target**, then **Timeout (s)**, **Monitor interval (s)**
   and **Expected kind**, plus the per-tool form when the tool has one;
   **Prefix flags** and **Advanced options JSON** are the escape hatches for
   anything the form does not model. Edit the editable prefix flags before
   **Prepare** or **Run**, or click **Save as default** to persist them. All
   reviewed prefix flags are editable; FFUF locks its wordlist and worker count
   at launch. Directory brute-force tools focus the required wordlist path
   field and save it when changed.
4. **Prepare (no launch)** builds and validates argv — readiness is
   `result.valid`, not the HTTP status; the receipt also carries the argv, plan
   hash and readiness reasons.
5. **Run** launches it. **Jobs & output** lists each job's state, PID,
   candidates and requests: **Stop** ends a running job (it then reads
   `killed`), a failed job offers **Fix**, and **Output** opens the captured
   report only when the daemon kept one — otherwise the cell shows `—`. The
   dialog pages a large report with **First page** / **Next page**, and the
   report is the tool's own bytes: a custom tool's file can carry raw secrets
   that `tool-output JOB_ID --export PATH` writes unchanged.
   **Start monitor** repeats the job on the **Monitor interval (s)** value and
   adds a row to **Schedules & monitors**, where **Stop** ends it and the row
   stays `stopped` (section 12); **Smoke test** records adapter evidence — the
   receipt names a job and its execution fingerprint (binary sha256, capability
   hashes) — not engagement results.

---

## 8. Pipelines, presets and schedules

A pipeline is JSON (or data-only YAML — no templates or shell programs are
evaluated): explicit nodes with a tool, typed input, transforms, output kind,
per-node `options`, `max_targets` and `on_upstream_failure`.

```yaml
version: 1
name: loopback-crawl-triage
target: http://127.0.0.1:8099/
max_targets: 30
nodes:
  - id: crawl
    tool: katana
    input: target
    output: endpoint
  - id: triage
    tool: url-triage
    input: {from: [crawl], kind: endpoint}
    output: endpoint
    options: {unique: param, params_only: true}
```

```bash
bash warden.sh pipeline-preview FILE     # dependencies, options, example argv; launches nothing
bash warden.sh run-pipeline FILE
bash warden.sh run-progress RUN_ID       # stage states, counts, job IDs, candidates, elapsed
bash warden.sh run-stop RUN_ID
```

- `pipeline-preview` reports dependencies and argv in topological layers, with a
  bounded preparation budget. Preview validity is `result.valid`; a successful
  HTTP call is not readiness.
- `on_upstream_failure: skip` avoids launching after a failed/partial dependency;
  `continue` consumes whatever arrived. Nothing extra is inserted automatically.
- Input adaptation handles the small mismatches that otherwise fail valid pairs:
  a crawler URL becomes `host` for DNS/port adapters, `host:port` becomes a URL
  for HTTP/TLS adapters, and `url-triage` stays URL-only.
- Each derived target passes the scope gate again. Cancelling a run stops only
  that run's jobs.

### Create a workflow in each surface

**CLI** — a workflow is a file you keep:

```bash
bash warden.sh pipeline-preview my-workflow.yaml          # dependencies, options, example argv
bash warden.sh run-pipeline my-workflow.yaml              # launch, prints a run ID
bash warden.sh run-progress RUN_ID
bash warden.sh preset-save my-workflow my-workflow.yaml   # keep it in the library
bash warden.sh preset-run my-workflow --target https://example.com/
bash warden.sh pipeline-schedule my-workflow.yaml --interval 86400 --name nightly
```

**Web console** — **Workflows** → **New workflow** opens the builder:

1. Run configuration: workflow name, target seed, mode (one-shot or continuous),
   interval, max targets per stage, max jobs and timeout.
2. **Add a stage**: stage ID, tool, From stage IDs, input kind, transform, output
   kind, stage cap and options JSON. Local `url-triage` stages send no traffic.
3. Repeat for each stage. The stage table shows the chain, and an unknown
   upstream is refused as you add the stage (`From stage … must be added
   first`), before any save. The row's edit action opens the stage editor to
   change the tool, dependencies, transform, output kind, cap, options or
   prefix flags before saving.
4. **Save workflow** stores it and launches nothing.
5. **Save + preview** stores it and validates dependencies and per-stage argv
   (`result.valid`, example argv); **Save + run** launches it and opens **Runs**
   on the new run.
6. **Bind** saves the graph and attaches it to the selected profile — the note
   reads `profile → preset · mode · every Ns`; **Load bound** restores it into
   the builder, **Unbind** removes the link. **Schedule** saves the graph and
   creates a recurring run at the **Continuous interval (s)** value, then opens
   **Schedules & monitors**, where **Stop** ends it and the row stays
   `stopped`. Binding, previewing and opening the schedule table launch
   nothing.

The same page carries reviewed archetypes, capability runs and quick runs
(recipe or explicit pipeline file); loading any of them launches nothing.

**Start from capabilities** on the same page is the guided run. Pick the
discovery, crawl, fingerprint, content or validation tools you want, then edit
each selected tool's **Prefix flags** and, where supported, its **Wordlist**
(for example FFUF's saved default). Saved tool defaults pre-fill the cards; your
edits apply to that guided run. Enter the target seed, optional max hosts and
timeout, then press **Run selected tools**. Nothing launches until that press.

**TUI** — there is no stage editor. `F6` opens the preset library (choose a
preset, optional target override, **Preview / lint**, **Run preset**; **Save
file** and **Remove** manage it), and `U` builds and runs the parameter-URL
recipe from the selected tools. Authoring or editing a multi-stage graph is the
YAML file or the web builder.

### Use your own workflow

A workflow you write is a file, and that file is the source of truth: the same
`version: 1` document runs from the CLI, is what the web builder saves, and is
what a preset stores. Stages name any tool in the roster, including a custom
`tool-add` definition or plugin tool from section 6, so a workflow can chain
your own parser or binary with the shipped ones.

```bash
vim my-workflow.yaml                                    # stages, tools, inputs, options
bash warden.sh pipeline-preview my-workflow.yaml        # valid: true, layers, example argv; launches nothing
bash warden.sh run-pipeline my-workflow.yaml            # prints the run ID
bash warden.sh run-progress RUN_ID                      # what each stage actually did
```

Reuse it instead of rebuilding it: `preset-save NAME FILE` imports the file into
the preset library, `preset-lint` / `preset-preview` check it before anything
launches, and `preset-run NAME --target URL` overrides the saved target (a
targetless preset cannot run without `--target`). A workflow saved in the web
builder goes through that same `preset-save` action, so it appears in
`preset-list`, opens with TUI `F6`, and runs with `preset-run`.

From the web console, **Workflows** → quick run with an explicit pipeline file
loads that file into the builder, where stages, caps and options are edited
before **Save workflow** (stores), **Save + preview** (validates) or **Save +
run** (launches and opens **Runs**). Nothing is retargeted behind your back:
**Bind** and **Schedule** act on the selected profile only.

Builder stages are the same nodes as the file — stage ID, tool, `from` stages,
input kind, transform, output kind and options. A stage whose upstream is not
added yet is refused as you add it, so a saved graph is runnable; `result.valid`
from preview is the readiness signal, not a saved state.

### Where the results appear

A run, its stages and every job they launched live in the same store the
single-tool path uses, so a workflow writes nowhere else:

- **Runs** (web console) — one row per run with its recipe or workflow name,
  target, state, stage counts and job IDs. **Open** shows the stages and their
  jobs; **Stop** cancels that run and only its jobs.
- **Jobs & output** — one row per job with state, PID, candidates and requests.
  **Output** opens a captured report the tool wrote (paged, truncated at the
  daemon caps); that report can carry secrets, so `tool-output JOB_ID --export
  PATH` is how the original bytes leave the daemon.
- **Endpoints & parameters**, **Parameters**, **Technologies**,
  **Screenshots**, **Content discovery**, **Domains** / **Subdomains** and
  **Assets & services** — the surface map built from candidates, not from the
  run: a row appears only when a probe or crawl recorded an answer.
- **Review queue** — candidates waiting for triage; a candidate is never a
  finding (section 13).

From the CLI, `run-progress RUN_ID` is the run view (stage states, counts, job
IDs, candidates, elapsed, checkpoint state), `jobs` the per-job view, `why
JOB_ID` the failure cause, and `export PATH FORMAT --run RUN_ID` (or `--job
JOB_ID`) the persisted copy. The TUI shows the same jobs in its processes panel
and the same candidates in its candidates panel, because all three surfaces
read one daemon.

### Presets

```bash
bash warden.sh preset-save web-check examples/pipelines/local-web.yaml
bash warden.sh preset-list
bash warden.sh preset-show web-check
bash warden.sh preset-lint web-check --target http://127.0.0.1:8000/
bash warden.sh preset-preview web-check --target http://127.0.0.1:8000/
bash warden.sh preset-run web-check --target http://127.0.0.1:8000/
bash warden.sh preset-remove web-check
```

Archive stages (`gau`, `urlfinder`) are
wired to the live `probe` (`httpx`) output, not to the raw seed nodes: archive
providers only index hosts that answered, and a permutation set is almost
entirely NXDOMAIN. A preset keeps the graph it was saved with, so one saved
before 0.2.9 still names the seed nodes; `preset-preview` and `preset-run`
repair that binding onto the graph's `httpx` stage and report it in
`repairs` (the run view shows the same list). A graph with no usable probe is
left untouched and reported under `warnings` instead of running archive jobs
against raw seeds.

Presets store configuration only — never results or credentials. A preset may
omit `target` as a template; it cannot run until a target is supplied. Overwrite
requires `--replace`. Known typed file options are made absolute relative to the
imported file; `@named` aliases and raw native argument strings stay literal.
Library bounds: 256 presets, 100 nodes, 1 MB per file; names 1–64 chars; writes
are locked and atomic.

Stages inherit saved tool defaults, and their own `options` win:

```yaml
nodes:
  - id: dirs
    tool: ffuf
    input: target
    options: {}
  - id: smaller
    tool: feroxbuster
    input: target
    options: {wordlist: '@quick-hits', threads: 40}
```

Two escape hatches per stage: `native_args` or its `prefix_flags` alias (translated
to adapter controls; unknown or Warden-owned switches rejected; a flag replaces
the saved default) and `exact_args` (complete argv; scope still enforced but
Warden cannot parse output).

### Schedules and checkpoints

```bash
bash warden.sh pipeline-schedule FILE --interval N --name NAME
bash warden.sh pipeline-schedules
bash warden.sh pipeline-unschedule ID
```

The pipeline is validated once at creation and re-run through the same
`run_pipeline()` path each tick; ticks do not overlap; a failed tick records
`last_error` and keeps the schedule alive. Schedules are daemon-lifetime state —
not in SQLite snapshots — so recreate them after a restart.

Durable checkpoints let an interrupted run be planned again:

```bash
bash warden.sh run-progress RUN_ID          # includes checkpoint state
bash warden.sh resume-plan RUN_ID           # read-only: what would restart, why, cost
bash warden.sh resume-run RUN_ID --fresh-budget 1 --timeout 900
```

The plan preserves successful stages, lists restart reasons and blockers, and
estimates cost from checkpoint history (median of recent successful durations;
killed/failed stages censored by their deadline). `fits_budget` is tri-state —
`null` means history is incomplete or only concurrency could make it fit.
Checkpointing strips request material (proxy, headers, cookies, body, exact argv);
a node carrying those is an unsafe-option blocker, and the repair is to remove
the override, use a saved auth profile, or delete the checkpoint and re-run.

---

## 9. Triage and archetypes

`url-triage` is a local, no-traffic pipeline node (not an installed binary):
it normalises URLs, groups them, classifies parameter names into buckets and
separates static extensions. **Buckets are routing hints, never vulnerability
claims.**

| Option | Meaning |
| --- | --- |
| `unique` | `url`, `endpoint`, `param` or `host` grouping |
| `params_only` | keep URLs with at least one query parameter |
| `bucket` | `all` or one of `sqli`, `xss`, `ssrf`, `redirect`, `traversal`, `xxe`, `crlf`, `nosql`, `idor`, `ssti`, `cmdi`, `generic` |
| `extension` | exact suffix (`.zip`, `tar.gz`) or family (`archive`, `image`, …) |
| `exclude_static` | drop image/archive/document/script/style/font/media/backup/config URLs |
| `drop_tracking` | remove `utm_*`, `gclid`, `fbclid` and similar |

Reported per stage: `bucket_counts`, `bucket_filtered`, `extension_counts`,
`extension_families`, `static_count`, `parameterized`, `endpoint_count`, samples.
The vocabulary ships as package data (`param-catalog.json`, attributed to
PortSwigger Academy, SecLists and PayloadsAllTheThings) and is served read-only
at `/api/param-catalog`; `/api/param-attacks` adds PortSwigger-derived detection
and safe-validation notes per class; `/api/tool-compatibility` is an all-pairs
contract-shape matrix that sends no traffic.

### Six web archetypes

| Archetype | Shape |
| --- | --- |
| **Haddix Deep Recon** | enumeration-only baseline: asnmap/subfinder/amass/assetfinder/alterx/dnsx/tlsx → naabu/httpx(wide preset + body hash)/whatweb/wafw00f/graphw00f → gau/urlfinder/katana/deep-crawler/subjs/linkfinder/secretfinder → ffuf/url-triage/arjun/x8 → parameter-bucket review queues |
| **Deep Recon 2026 (Research-Backed)** | extended enumeration-only full-surface chain: CT logs, passive sources, early takeover screening, SAN pivots, tracking IDs, alive gate, ports/TLS/WAF/GraphQL, archives/crawls, canary then full content discovery, two parameter engines and parameter-bucket review queues; see [recon-2026-methodology.md](recon-2026-methodology.md) |
| **Haddix Application Deep Dive** | enumeration-only deep half for one authorized application; deliberately excludes subdomain/ASN/port/TLS-wide discovery |
| **Quick URLs Recon** | enumeration-only small chain: gau + katana + deep-crawler → whatweb → url-triage → arjun/x8 → url-triage(param) → parameter-bucket review queues |
| **Continuous Asset Monitor** | recon only, scheduled; diffs `+added`/`-removed` values and `~changed` same-URL metadata (SHA-256 body hash, ASN, WAF/CDN) |
| **Exploitation Only** | the separate exploitation workflow: sqlmap/ghauri/sstimap/commix/dalfox/crlfuzz/kxss/xss-chrome/nuclei against one parameterized URL, normally sent from the Web UI endpoint detail or parameter index |

The Deep Recon 2026 archetype is the research-backed full-surface extension. Its
stage map, rationale and sources are in
[recon-2026-methodology.md](recon-2026-methodology.md).

Recon archetypes keep broad enumeration coverage inside explicit per-stage caps
for launching stages and finite wall-clock and stall timeouts (default 1800 s
and 300 s). Crawl depth
is bounded to 3 for Katana and 1 for Gospider/Hakrawler; deep-crawler is capped
at 40 URLs and one minute; Naabu scans the top 1,000 ports; and FFUF uses only
the bundled 419-path `@quick-hits` canary list with one worker on live HTTP
hosts. No recon archetype contains an exploitation tool. Use **Exploitation
Only**, or the endpoint **Send to exploitation** action, for an authorized
parameterized URL. Exploitation stages use Warden's reviewed native levels and
thread counts with explicit per-stage caps and finite timeouts; xss-chrome keeps
its finite default parameter and payload budgets (20 parameters, 60 payloads),
framework-playbooks is bounded to 25 paths, and results remain candidates until
`candidate-verify`. WhatWeb defaults to aggression 3 in direct runs and the
archetypes: its 0.6.4 level 4 (heavy) can spin indefinitely on a responsive
target; an explicit aggression 4 is still accepted on a manually edited node.
IDOR, SSRF, open redirect, generic, traversal and NoSQL buckets are
manual-review queues with no automatic validator.

`@quick-hits` is a bundled 419-path canary list, available without a SecLists
checkout; `@common` and other SecLists names report a missing prerequisite when
SecLists is absent. HTTPX's wide preset (`-sc -title -cl -server -asn -location
-fr -pa -ports 80,8080,443,8443,4443,8888 -random-agent -t 15`), body hashing
(`-hash sha256`) and headless screenshots (`-ss -esb -ehb`) are separate opt-ins.
Screenshots are native-only (a metered job with `-ss` is rejected, because the
browser's subrequests would bypass the meter), copied out of the job workspace
into private storage and served through authenticated `/api/screenshot`.

The web console flow is: **Workflows → Load archetype → confirm seed/caps/mode →
review and prune stages → Save + preview → Save + run**, or **Schedule
continuous**. Loading, binding, previewing and opening the schedule table launch
nothing.

---

## 10. Scope, authorization and traffic

- Targets are gated **before launch** and parsed candidates are checked **again
  on ingestion**. An apex rule never implies its subdomains.
- Scope filtering is enabled whenever a scope file is authorized (`--scope FILE
  --authorized`; `--enforce-scope` is an explicit synonym). The daemon still
  needs the explicit `--authorized` acknowledgement at startup. The filter
  controls submitted inputs and ingested results — it cannot intercept an
  arbitrary native tool's recursive traffic.
- HackerOne structured-scope JSON can be converted locally into a scope file
  (`scope-import`); it never contacts the API, and the result still needs review.
- Supported active HTTP adapters route through a shared request meter
  (global/host/job buckets, burst one). HTTPS is mediated with a temporary
  per-job CA while upstream verification stays on; `--upstream-ca` trusts a lab
  CA. There is no direct-network fallback for an adapter without a reviewed route.
- Traffic is classified: shared HTTP metering, native protocol scanning, passive
  provider queries, local processing, external listening, blocked. Native rate
  flags and job reservations are configuration, not measured totals — native
  traffic shows as **not measured**, never as zero requests.
- A metered `httpx` run drops `-pa`: probing every address bypasses the
  loopback proxy, so the probe returned nothing and reported zero requests.
  The run logs `meter_flag_dropped`; native (unmetered) runs keep the flag.
  CONNECT tunnels on any port are proxied, not just 80/443, because a wide
  probe reaches 8443/4443/8888 the same way as 443.
- A stage whose jobs all exit cleanly with no usable rows is reported `empty`
  and logs `pipeline_stage_empty`, so a silent archive API (Wayback returns
  nothing while its CDX endpoint times out) is not mistaken for coverage.
- DNS, SYN, TLS handshakes and passive-provider API traffic are not counted as
  target HTTP requests; TLS/service adapters may correctly report zero.
- Some adapters are gated on principle: raw-socket Smuggler (the meter cannot
  preserve malformed requests), Kiterunner (no verified proxy route), Cloud Enum
  (provider-derived probing). Installing a tool does not override a runtime gate.
- Rotation bindings (`--rotation FILE`) route through an already-deployed
  FireProx/FlareProx gateway. The boolean fields (`cloud_approved`,
  `client_signoff`, `redirects_disabled`, `upstream_tls_verified`,
  `headers_preserved`) are **your assertions**; Warden cannot verify them locally.
  Up to 32 endpoints rotate round-robin, each binding pinned to one
  scheme/host/port, and the meter stays in the path.

---

## 11. Failure handling and bounds

Per-host concurrency, safe retry/backoff, host cooldowns, AIMD on observed HTTP
429, per-(tool, host, cause) circuits and process-tree resource sampling are all
implemented. Unsafe requests are never replayed automatically.

```bash
bash warden.sh why JOB_ID     # explains the failure
bash warden.sh fix JOB_ID     # requests a repair/relaunch; never fabricates success
```

Progress percentages appear only when a tool emits a recognised current/total
counter. CR-only progress and oversized output use bounded buffers. Reaching a
positive output cap stops the producer and marks the job `output_capped`.

| Bound | Default | Opt-out |
| --- | --- | --- |
| Candidate log (`--max-candidates`) | 50,000 rows | `0` keeps everything |
| Per-job output lines (`--max-output-lines`) | follows candidate cap; 200,000 | `0` = job timeout only |
| Stage `max_targets` | unset = every upstream row | positive per-node cap |
| HTTP evidence store | 256 records / 16 MB, 16 KiB body excerpts | — |
| Evidence pins | `min(64, max_records/4)` | least-recently-selected released |
| Custom tool reports | 8 MB each, 128 reports, 32 MB | export before eviction |

There is no run-wide job budget: every stage input launches unless the preset
or builder sets that stage's own `max_targets`. The archetypes ship with
explicit per-stage caps and finite timeouts: alterx is capped at 100
permutations, waymore at 1,000 results, deep-crawler at 40 URLs and one minute,
js-analyze at 200 files and 2 MB per file, and framework-playbooks at 25 paths.
xss-chrome keeps its finite default parameter and payload budgets (20
parameters, 60 payloads). FFUF stays locked to `@quick-hits` with one worker.
Remaining adapter ceilings are tool-native maxima (levels, risk, native thread
counts), Warden platform caps (threads 100, HTTP rate 100,000, workspace
parallel 256) and per-request transport timeouts. An operator can add tighter
caps in a builder or preset.

SQLmap, Ghauri and Commix get private tmpfs home/data/cache/working directories so
their default session files are cleaned instead of escaping the save flow.

---

## 12. Watches, monitors, diffs and notifications

- `W` on a focused, configured tool creates a **watch** after confirming the
  interval (1–86400 s, default 86400). The first successful run is the baseline;
  later runs emit differences; incomplete snapshots are labelled partial.
- Monitors and scheduled pipelines diff two dimensions: the value set
  (`+added`/`-removed`) and reviewed same-URL metadata (`~changed`: body hash,
  ASN, WAF/CDN label).
- `bash warden.sh diff baseline.sqlite [--against new.sqlite --kind service]`
  compares a saved snapshot (or two), reporting added/removed identities with an
  `incomplete` flag when buffers or drops make the comparison partial. It reads
  the file read-only and makes no network request. Neither view proves a removed
  asset is offline.
- Notification delivery is off until explicitly enabled with a reviewed provider
  config (`notify-enable --config FILE --external-approved`). Query values are
  stripped from notification diffs.
- A watch or schedule outlives the TUI but not the daemon.

---

## 13. Candidates, evidence and findings

**Candidates** are normalised observations: asset, service, endpoint,
URL/parameter, finding candidate, script/secret, content — deduplicated and
capped, with dropped counts recorded.

```bash
bash warden.sh candidates
bash warden.sh candidate-get INDEX
bash warden.sh candidate-triage INDEX --state retest --note REFERENCE
bash warden.sh finding-groups [--state STATE]
```

Triage states are `triaged`, `retest`, `accepted`, `rejected`, `duplicate` (the
last three require a note). Triage groups sightings; it never changes `verified`.

**Nuclei's default selection** is a curated subset of the pinned checkout
(`http/takeovers`, `http/exposures`, `http/default-logins`, `http/iot`,
`http/miscellaneous` — about 1.25k templates). The whole checkout is ~14.5k
templates, which cannot finish inside a job timeout at the default meter, so a
run without `--templates` uses the subset. Pass a reviewed path to scan more:

```bash
bash warden.sh run nuclei https://example.com --templates "$HOME/warden/templates/nuclei/http/cves" \
  --templates-approved
```

**Evidence** is opt-in per run:

```bash
bash warden.sh run nuclei https://example.com --templates /path/reviewed.yaml \
  --templates-approved --capture-evidence
bash warden.sh evidence-list --job JOB_ID
bash warden.sh evidence-get EVIDENCE_ID
bash warden.sh candidate-evidence INDEX EVIDENCE_ID
```

Captured records stay in memory until an explicit save/export, up to 256
records/16 MB with 16 KiB body excerpts. Sensitive headers, known keystore values
and profile header values are redacted. Content-encoded and binary bodies are
withheld (metadata and hash remain), and automatic handoff of a withheld body is
blocked. Records are HTTP/1.1 reconstructions after mediation, not original
TCP/TLS bytes; truncation and hashes are explicit, and a matching URL alone never
proves which request triggered a lead.

**The finding boundary** is one command:

```bash
bash warden.sh candidate-verify INDEX --proof REFERENCE   # e.g. HANDOFF-CASE-1234
```

Nothing else promotes a candidate — not a tool's own "Verified" JSON, not triage,
not a restore, not a report import.

Burp handoff uses MCP discovery over SSE with `create_repeater_tab` and needs a
reachable `WARDEN_BURP_MCP_URL` and an explicit approval:

```bash
bash warden.sh candidate-burp INDEX --approved
```

Redacted authentication must be restored manually; truncated or binary requests
cannot be silently replayed as text.

**JavaScript and screenshots.** `js-analyze` writes private artifacts and a JSON
report under `<data-root>/js-analysis`; the web **JavaScript & secrets** page
lists script observations and redacted secret-shaped candidates, and the
**Screenshots** page groups captures by page URL. Captured images stay under
`<data-root>/screenshots`; the authenticated screenshot route accepts only
stored relative paths. Offline reports expose the same JS report summaries.

**Restart history.** The live database is `results/current.sqlite`. A clean
restart moves it into `results/archive/` and starts a new one, then restores the
newest archived session into the live daemon automatically, so previous
candidates and OSINT appear on startup without a manual import. Use
`daemon --fresh` to start empty; `jobs --archived` still counts this session
only. Every archive stays on disk; name one to read its jobs or reopen its
candidates:

```bash
bash warden.sh results-sessions                          # names every archive
bash warden.sh jobs --archived --file archive/warden-20260101-000000-aaaaaa.sqlite
bash warden.sh import-session /path/to/archive.sqlite    # reopen another archive
```

`daemon --fresh` skips automatic restore. `import-session` replaces the live
candidate log with the archive's in-scope rows and merges its OSINT; it refuses
while jobs exist.

---

## 14. Coverage, persistence and reports

- Coverage: 263 bundled checklist rows (labels `C-01` … `M-100`) with
  conservative `attempted` / `candidate` / `blocked` states, plus explicit
  `coverage-mark`. Nothing asserts tested-clean.
- `save PATH` writes a private atomic SQLite snapshot (schema v3) off the event
  loop; existing files need `--force`. There is no automatic migration and no
  periodic checkpoint — state is in memory until you save.
- `restore PATH [--dry-run]` loads a verified v3 snapshot into the running
  daemon. It never imports the snapshot's own scope rules: every row must match
  the current daemon's scope or is counted as skipped. Job IDs and candidate rows
  are kept, so repeating a restore is idempotent; restored jobs are terminal, and
  restored findings carry snapshot SHA-256, path and restore time.
- Exports are explicit: `export PATH ndjson|csv|markdown|html|sarif` with
  `--kind`, `--params-only`, `--job`, `--run`. SARIF is 2.1.0 with every result at
  `note` level, a stable fingerprint, and an explicit manual-verification
  requirement; a verified operator is recorded as a property, never a promoted
  finding.
- Report ingestion: `ingest FILE --format auto|prowler|scoutsuite|pacu
  --resource-scope FILE`. DNS resources must match scope; non-DNS cloud
  identifiers need the explicit allowlist. PASS/CLEAN rows do not become
  candidates; failed checks stay unverified candidates. Importing a report
  contacts no cloud account.
- Database maintenance: `db-prune` deletes assets/services/endpoints whose host
  never answered an HTTP 2xx–5xx and keeps **every** finding candidate; it also
  runs automatically after a successful `httpx` probe, scoped to hosts that probe
  actually tried. `db-clear` deletes every candidate and OSINT record and is
  refused while jobs are queued or running.
- An optional `daemon --journal PRIVATE_PATH` records bounded events; it is not a
  WAL, not recovery, and not a substitute for `save`.

### Offline archives and passive helpers

These commands work without a running daemon and never contact the target
unless `--replay` is explicitly passed:

```bash
bash warden.sh import-traffic capture.har --format auto --output endpoints.jsonl
bash warden.sh import-traffic capture.corpus --format caido --archive results.sqlite
bash warden.sh results view --archive results.sqlite --port 8766
bash warden.sh web --offline --archive results.sqlite --port 8767
bash warden.sh results export --archive results.sqlite --format sarif --output findings.sarif
bash warden.sh results report --archive results.sqlite
bash warden.sh results prune --keep 5 --dry-run
bash warden.sh mcp --archive results.sqlite
bash warden.sh skill export --output warden-skill.md --archive results.sqlite
bash warden.sh external shodan example.com --limit 50
bash warden.sh screenshots groups --root ~/warden/screenshots --json
bash warden.sh screenshots diff before.png after.png --output diff.png
```

- **Traffic import** (`import-traffic`) parses Burp, Caido or HAR captures
  offline into endpoint JSONL. `--limit` bounds unique rows, `--output` writes
  JSONL, and `--archive` appends endpoints to an archive SQLite file. `--replay`
  sends GET endpoints through the scope-gated HTTP client; list each allowed
  domain with `--allow-domain`, and set `--rate` (default 1) and `--timeout`
  (default 5).
- **Offline results** (`results`): `view` serves an archive read-only on a local
  web screen (the same viewer can be started with `web --offline --archive
  FILE`); `export` writes `html`, `markdown`, `csv`, `sarif` or `ndjson` with
  `--kind`, `--params-only`, `--job`, `--run` and `--force`; `report` writes
  `manifest.json` and `report.html` sidecars; `prune --keep N` deletes older
  archives only when you run it (use `--dry-run` to preview, `--workspace NAME`
  for a managed workspace). `results-sessions [--workspace NAME] [--file NAME]
  [--offset N --limit N]` lists archives or reads one archive's candidates.
- **MCP stdio server** (`mcp --archive FILE`) exposes an archive read-only to
  local agents. Tools: `warden_summary`, `warden_query`, `warden_js_reports`
  and `warden_js_report`; resources: `warden://archive/summary` and
  `warden://archive/js-reports`.
- **Agent skill** (`skill export --output FILE [--archive FILE] [--force]`)
  writes a Markdown checklist with operating rules, archive summary when given,
  the framework playbooks and a reporting template. It refuses to replace an
  existing file unless `--force` is passed.
- **Passive external lookup** (`external SOURCE QUERY [--limit N]`) queries
  `shodan`, `fofa`, `censys`, `whoxy`, `reverse-whois`, `rdap`, `bgp` or `saas`.
  It never contacts the target. Provider keys come from the environment and a
  missing key is reported before any request.
- **Screenshots CLI** (`screenshots groups [--root DIR] [--json]` and
  `screenshots diff FIRST SECOND [--output PNG] [--threshold 0..765] [--json]`)
  groups captured images by visual digest and writes highlighted PNG diffs
  when the inputs are comparable.

---

## 15. Web console and REST API

```bash
bash warden.sh web --port 8765
bash warden.sh web --offline --archive results.sqlite --port 8767  # read-only archive viewer
```

- Reads require `X-Warden-Token`, the initial query token, or the console cookie;
  **mutations require the token header** (a cookie alone is not enough).
- POST bodies are JSON, ≤1 MiB, and hit an explicit action allowlist — no
  arbitrary IPC commands, no shell text.
- On load the token leaves the address bar; an HttpOnly/SameSite=Strict cookie
  plus a bootstrap meta element keep reloads working; tokens are never in local
  storage. Switching workspace rotates token and cookie, clears drafts and
  discards stale responses, and any other tab must reload.
- Actions are translated to the same daemon IPC the CLI uses. `status.commands`
  advertises the catalog, and tests compare it with the real dispatcher.
- Page-by-page flows for launching one tool and for building a workflow are in
  sections 7 and 8.

Reads include status/limits/capabilities, workspaces, tools and tool schemas,
saved tool defaults and workflow archetypes/bindings, jobs and bounded job
output, candidates, surface map, grouped `/api/screenshots`, authenticated
`/api/screenshot`, JavaScript/secret candidates, OSINT, IP rotator, runs and
`/api/resume-plan` (read-only), checkpoint runs, monitors and events, coverage,
evidence, presets and recipes, wordlists, param catalog and attack playbooks
(`/api/param-catalog`, `/api/param-attacks`), tool compatibility, audit log,
results sessions, `/api/db`, and `/api/status.schedules`.

Actions are grouped: tool execution (`prepare`, `run`, `smoke`), cancellation
(`stop-job`, `fix`, `stop-run`), runs (`resume-run`, `checkpoint-run-delete`),
scheduling, OSINT/rotation, workflows, presets, workspaces, data (`save`,
`export`, `ingest`, `diff`), candidate review, tool definitions, identities and
settings, alternate inputs, and integrations. Local actions cover workspace
creation/selection/deletion/start, saved tool defaults and wordlists, workflow
bind/unbind, and preset save/preview/run/remove.

Automation example:

```bash
read -rs WARDEN_WEB_TOKEN; echo
curl --fail -sS -H "X-Warden-Token: $WARDEN_WEB_TOKEN" \
  http://127.0.0.1:8765/api/status
curl --fail -sS -H "X-Warden-Token: $WARDEN_WEB_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"action":"prepare","tool":"httpx","target":"http://127.0.0.1:8000/","options":{}}' \
  http://127.0.0.1:8765/api/action
unset WARDEN_WEB_TOKEN
```

`{ok:true, action, result}` means the action ran; readiness is `result.valid`.
A context change returns a new `session_token` that automation must adopt.

The **surface map** is derived from candidates only: host rows with assets,
services, endpoints, findings, parameters and technologies; domain and strict
subdomain rollups (live-only — a child appears when a probe or crawl recorded a
2xx–5xx status); up to 500 endpoint rows and 1000 technology rows with explicit
truncation flags. It performs no DNS or traffic, and its priority score is a
triage hint, not an ROI model.

The console has 31 panels: Mission control, Activity, Scope & readiness,
Assets & services, Open ports, Domains, Subdomains, Technologies, Screenshots,
OSINT crawler, Tracking IDs, Endpoints & parameters, Parameters, JavaScript &
secrets, Content discovery, Workflows, Workflow builder, Runs, Run detail, Jobs
& output, Schedules & monitors, Integrations, Review queue, Validators,
Findings & evidence, Reports & exports, Coverage, Tools & readiness, IP rotator,
Database and Settings. Parameters lists observed names, bucket filters and the
12 review playbooks; Screenshots groups captures and marks visual changes;
JavaScript & secrets separates script observations from secret-shaped
candidates with values hidden.

### What the pages look like

Captured from one loopback session by `scripts/docs_screenshots.py`, so they can
be regenerated (section 19). The TUI capture is in the [README](../README.md).

**Mission control**

![Mission control](images/web-console.png)

**Scope & readiness**

![Scope and readiness](images/web-scope.png)

**Tools & readiness**

![Tools and readiness](images/web-tools.png)

**Jobs & output**

![Jobs and output](images/web-jobs.png)

**Workflow library**

![Workflow library](images/web-workflows.png)

**Workflow runs**

![Workflow runs](images/web-runs.png)

---

## 16. OSINT crawler and IP rotator

**OSINT crawler** — a separate daemon producer, not a candidate view. It starts
when a recon job produces its first in-scope observation, begins at that job's
target and adds discovered URLs on success: bounded GET-only, same registrable
domain, sensitive paths skipped, scope re-checked on every redirect, sharing the
daemon's global/host governor. It extracts emails, phone numbers, postal
addresses, social profiles, documents and cloud buckets with source page and hit
count. `/api/osint`, `osint-scan`, `osint-clear`; extraction is heuristic and
never proves identity or ownership.

**IP rotator** — a live egress pool built from configured public proxy lists.
Every candidate is verified through the proxy (a valid global exit IP) before
joining the pool; dead entries are counted and discarded. Rotation runs through
mubeng (`setup --profile extended`, pinned v0.23.0) on a loopback gateway; a
revalidation rewrites the watched file rather than restarting the listener. A job
opts in with `rotate_ip: true`. Every rotated HTTP and HTTPS request goes
through the loopback mubeng gateway, which rotates upstream proxies and
terminates TLS with its exported CA bundle trusted by the meter. Tools that
cannot use mubeng are rejected or skipped by strict rotation. Scope and rate
limits still apply. Public
proxies are untrusted infrastructure — use rotation for authorized,
low-sensitivity recon.

---

## 17. Integrations

| Integration | What works | What it needs |
| --- | --- | --- |
| BBOT | launch and read-only attach, pinned 2.7.1 | explicit rate for active profiles; attach never runs report content |
| Trickest | Mode A downloaded resolvers/wordlists/reviewed Nuclei templates; Mode B hosted run | inspected workflow binding, token, cloud approval and client sign-off; no live hosted run has been proven |
| Burp | `candidate-burp` Repeater handoff over MCP/SSE | running Burp, reachable `WARDEN_BURP_MCP_URL`, explicit approval |
| Rotation | reviewed FireProx/FlareProx bindings | deployed gateway and your assertions (see §10) |
| Windows kit | read-only `harness-job`/`harness-plan`/`harness-run` over a configured kit root (`/mnt/c/PentestTools`) | reviewed scripts; execute bits on DrvFS are irrelevant — run through `bash` |
| Auth profiles | metered HTTP adapters, injected only at the exact origin | `profile-add`; unavailable for native-protocol providers |
| Session keys | OS keyring when an approved encrypted backend is reachable, else memory | `key-set`; plaintext keyring backends rejected |
| Passive sources | `external` for `shodan`, `fofa`, `censys`, `whoxy`, `reverse-whois`, `rdap`, `bgp`, `saas` | provider keys in environment where needed; no target contact |
| Offline MCP | `mcp --archive FILE` read-only stdio server for an archive | archive path; tools `warden_summary`, `warden_query`, `warden_js_reports`, `warden_js_report` |

Local workflow import (Mode A) is two commands and never evaluates downloaded
commands:

```bash
bash warden.sh workflow-inspect workflow.json
bash warden.sh workflow-import workflow.json lab.example --binding binding.json
```

A changed source hash requires review again; YAML aliases are rejected.

---

## 18. Methodology mapping

| Phase | Warden surfaces |
| --- | --- |
| ASN / owned network | `asnmap`, `amass`, `dnsx`, `naabu`, `nmap`, `masscan`, `tlsx` |
| Subdomains | `subfinder`, `amass` (passive), `assetfinder`, `ctfr`, `github-subdomains`, `puredns`, `shuffledns`, `dnsgen`, `alterx` |
| HTTP map | `httpx` (wide preset, ASN, tech, body hash, screenshots), `whatweb`, `wafw00f`, `graphw00f`, `framework-playbooks` |
| Built-in probes | `git-dumper`, `githack`, `ws-fuzz`, `tracking-relations`, `cero`, `js-analyze` |
| Archives / crawl | `gau`, `waybackurls`, `waymore`, `urlfinder`, `katana`, `gospider`, `hakrawler`, `deep-crawler` |
| JavaScript | `jsluice`, `linkfinder`, `subjs`, `secretfinder`, `js-analyze` |
| Content | `ffuf`, `feroxbuster`, `dirsearch`, `gobuster`, `nomore403` |
| Parameters | `arjun`, `x8`, `url-triage` buckets |
| Validation | `dalfox`, `sqlmap`, `ghauri`, `sstimap`, `commix`, reviewed `nuclei` |
| Access control | manual two-identity review — no automatic IDOR scanner |
| Evidence | candidate verification, HTTP evidence, SARIF/HTML exports |
| Continuous | watches, monitors, schedules, body-hash/ASN/WAF diffs |

Some steps are explicit opt-in helpers rather than the default flow: `external`
queries third-party passive providers and needs their keys; `dmarc-recon` and
`openintel-subs` read local runtime files; `tracking-relations` reads IDs from
already-collected pages; `cero` extracts SAN names from live TLS; `js-analyze`
can use optional headless browser capture when Playwright and Chromium are
present. Still deliberately absent: acquisition and company-data APIs, mobile
APK analysis, a definitive WAF-vs-origin-403 classifier, and unattended
exploitation. Each needs separate design, credentials, licensing or a runtime —
see [the TBHM methodology](tbhm-2026-deep-recon-enum-exploit.md) and
[the Deep Recon 2026 methodology](recon-2026-methodology.md) for the reasoning.

---

## 19. Rebuilding the screenshots and testing

```bash
bash warden.sh --python scripts/docs_screenshots.py      # rebuilds docs/images
python3 scripts/pytest_gate.py                            # the full gate
bash warden.sh --python -m ruff check src tests scripts
bash warden.sh --python scripts/verify_adapters.py
```

`bash install.sh` installs the `dev` extra (pytest and pyflakes) when it runs
from a source checkout, so `scripts/pytest_gate.py` has its runner. A pip
install of a release stays runtime-only; add `pip install -e '.[dev]'` to a
development venv yourself.

Browser tests (13) need Playwright and Chromium. Install them in the development
venv and run the gate:

```bash
pip install -e '.[dev,xss]'
python -m playwright install --with-deps chromium
WARDEN_REQUIRE_BROWSER=1 python3 scripts/pytest_gate.py
```

Without the browser the 13 browser tests skip locally. CI installs the `xss`
extra and Chromium and sets `WARDEN_REQUIRE_BROWSER=1`, so a missing browser
fails the gate instead of silently skipping those tests.

The screenshot script serves a loopback fixture, starts a throwaway daemon, runs
five tools plus a pipeline, and captures the console pages through Firefox
Marionette and the TUI through Textual's own export. It also cuts the README's
tour poster out of `demo/warden-tour.mp4` at 0:30, so the still in
`docs/images/warden-tour.png` is re-derived from the video on every run rather
than kept by hand. Captures stage beside `docs/images` and replace it only after
every one succeeded. It needs `firefox`, ImageMagick (or `rsvg-convert`) and
`ffmpeg`.

---

## 20. What is proven, and what is not

Proven by the repository's own runs (recorded in the git history):

- The full Python suite, ruff and whitespace checks.
- Native input/form/argv sweeps over thousands of combinations; a subset of
  adapters with current positive loopback fingerprints, and the rest explicitly
  marked unverified.
- 30 concurrent daemons × 105 jobs (3,150 local subprocesses), isolated candidate
  stores, rejected cross-instance stop, clean teardown.
- Kernels of the web console: token/cookie handling, stale-action rejection,
  workspace rotation, preset preview/run, synthetic browser smoke.

**Not proven, and never claimed in this repository:**

- Any live hosted Trickest run, real Burp MCP session, or deployed cloud rotation.
- That every adapter, flag or progress parser is certified — presence on `PATH`
  is not compatibility; `adapters` separates verified from unverified.
- That accepting a wordlist makes every byte sequence a valid protocol message.
- That a candidate is a finding, that a removed asset is offline, or that a
  priority score is risk.

Recorded totals differ by run (1,257 / 1,272 / 1,429 tests; the current
collection has 2,336 tests). Treat the older totals as historical observations
and a fresh `pytest` as the current answer. The latest full run with the normal
Kali WSL PATH passed all 2,336 tests, with 0 skipped and 24 subtests passed.

---

## 21. Command cheat sheet

```text
daemon [--scope FILE --authorized] [--no-auto-setup] [--enforce-scope]
       [--meter-http] [--parallel N --host-parallel N --rate-cap N]
       [--host-rate-cap N --max-candidates N --max-output-lines N]
tui | web --port 8765 | status | jobs [--archived [--file NAME]] | candidates | why ID | fix ID | kill ID
results-sessions [--workspace NAME] [--file NAME] | import-session PATH
import-traffic FILE [--format auto|burp|caido|har] [--limit N] [--output PATH]
                 [--archive PATH] [--replay [--allow-domain D] [--rate N] [--timeout S]]
screenshots groups [--root DIR] [--json] | screenshots diff FIRST SECOND [--output PNG] [--threshold N] [--json]
external SOURCE QUERY [--limit N] | mcp --archive FILE
skill export --output FILE [--archive FILE] [--force]
results view --archive FILE [--port N] [--host HOST] [--open]
results export --archive FILE --format html|markdown|csv|sarif|ndjson --output FILE [filters]
results report --archive FILE | results prune --keep N [--dry-run] [--workspace NAME]

run TOOL TARGET [--preview] [-- options]      run-recipe url-params TARGET --tools ...
run-recipe NAME TARGET [--rate N] [--no-wait]   # follows the run and prints its final view
# --rate is bounded by the daemon's declared --rate-cap; restart it with a higher
# --rate-cap N to allow more
run-pipeline FILE | run-progress RUN | run-stop RUN
run-urls TOOL FILE | run-source TOOL PATH --source-root DIR | attach TOOL PATH TARGET
smoke TOOL TARGET --expected KIND | readiness TOOL | adapters | plugins

preset-save|list|show|lint|preview|run|remove
pipeline-preview | pipeline-schedule | pipeline-schedules | pipeline-unschedule
resume-plan RUN | resume-run RUN --fresh-budget 1 --timeout SECONDS

tool-add|list|edit|remove|reload|help|test|export | tool-output JOB [--export PATH]
profile-add|profile-remove | key-set|key-remove | notify-enable

candidate-get|triage|evidence|handoff|burp|verify | finding-groups
evidence-list|evidence-get | coverage | coverage-mark

save PATH | restore PATH [--dry-run] | export PATH FORMAT | diff SNAPSHOT
ingest FILE --format ... | db-prune | db-clear | scope-import FILE --output PATH
```

---

## 22. Repository docs

Everything operational is in this file. What remains alongside it:

| File | Content |
| --- | --- |
| [`docs/playbook.md`](playbook.md) | This page |
| [`docs/tbhm-2026-deep-recon-enum-exploit.md`](tbhm-2026-deep-recon-enum-exploit.md) | The full recon → enumeration → exploitation methodology, with its non-goals |
| [`docs/haddix-methodology.md`](haddix-methodology.md) | Which Haddix steps are implemented, adapted, or deliberately absent |
| [`docs/recon-2026-methodology.md`](recon-2026-methodology.md) | Research-backed full-surface methodology and the `deep-recon-2026` stage map |
| [`SECURITY.md`](../SECURITY.md) | Threat model and how to report a problem |

The dated change notes that used to sit under `docs/` were folded into this
playbook; their history remains in the git log.
