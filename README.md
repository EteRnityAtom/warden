# Warden

A reconnaissance and enumeration console for authorized engagements. One
foreground daemon runs built-in and user-defined tools concurrently and owns
scope, rate limits, jobs, candidates and evidence; a Textual TUI, a CLI and a
loopback web console drive that same daemon over a private socket. Output is
candidates for a human to review — nothing becomes a finding on its own.

**Warden runs on Linux.** The daemon reads `/etc/os-release` (with
`/usr/lib/os-release` as fallback) to identify the distribution and starts on
any Linux host. WSL is optional. Kali Linux on WSL2 remains the main development
and test environment.

Status: alpha, developed against Kali rolling and released as wheels for Python
3.11 through 3.14.

![Warden TUI running on Kali WSL2](docs/images/tui.png)

[![The tour: Jobs & output in the web console, after the tour's own run](docs/images/warden-tour.png)](demo/warden-tour.mp4)

▶ **[The tour](demo/warden-tour.mp4)** (1:20, 1.45 MB) — the web console sets a
target and starts a run, then the CLI and the TUI read that same run and its job
IDs from one daemon. GitHub serves the MP4 as a download rather than a player:
save it and open it in a local player. The still above is one frame of it.

## What it does

- **Parallel tool orchestration.** 66 target adapters plus 6 source scanners
  (Gitleaks, TruffleHog, Semgrep, Opengrep, npm audit and Yarn audit) and your
  own YAML/JSON tool definitions or Python plugins, with a configurable parallel
  limit (`0` = unlimited, no upper maximum) per workspace, each with a visible
  job ID and PID, and stoppable on its own.
- **Pipelines and presets.** Declarative JSON/YAML DAGs with optional per-stage caps,
  preview and lint before anything launches, named presets shared by every
  surface, recurring schedules and durable checkpoints you can plan a resume from.
- **Workflow library and guided runs.** Six reviewed archetypes: five
  enumeration-only recon workflows (including Deep Recon 2026) and a separate
  exploitation-only workflow, a stage builder with in-place stage editing, and
  guided capability runs with editable prefix flags and wordlists.
- **Web operator console.** 31 panels cover mission control, endpoints and
  parameters, JavaScript and secrets, screenshots, integrations, reports,
  database and settings.
- **Built-in analyzers and probes.** JavaScript analysis, framework playbooks,
  `.git` exposure checks, WebSocket probing, passive amass/CT sources, tracking
  IDs and screenshot capture and grouping.
- **Offline archive and passive tools.** Burp/Caido/HAR traffic import, read-only
  archive viewer, NDJSON/CSV/Markdown/HTML/SARIF export, manifest and HTML
  reports, archive retention pruning, an MCP stdio server, agent skill export,
  passive external lookups and screenshot visual diffs.
- **One workspace per engagement.** Its own daemon, socket, data root, scope,
  candidates, keys and limits; switching clears the client so engagements cannot
  mix.
- **Persistent folder per target.** `warden target apple.com --authorized`
  creates one private folder under `targets/apple.com/` that holds the target's
  scope, metadata, socket, candidate log, result database and checkpoints.
  Later starts discover the folder and keep its data.
- **Scope and traffic gates.** Scope is checked before launch and again on
  ingestion, an optional filter can enforce it, and supported HTTP traffic passes
  a shared request meter while native traffic is reported as not measured.
- **Review material.** Deduplicated candidates, a host/domain surface map, opt-in
  request/response evidence with redaction, coverage rows, finding groups and a
  single explicit `candidate-verify` step that records a verified finding.
- **Reports and persistence.** Atomic SQLite snapshots, snapshot diff,
  NDJSON/CSV/Markdown/HTML/SARIF export, and Prowler/ScoutSuite/Pacu ingestion.

## Install

```bash
git clone https://github.com/EteRnityAtom/warden.git
cd warden
bash install.sh
bash warden.sh setup --check
```

`install.sh` runs on Linux with a supported package manager: `apt-get` (Debian,
Ubuntu, Kali), `dnf`/`yum` (Fedora, RHEL, Rocky, AlmaLinux), `pacman` (Arch,
Manjaro), `zypper` (openSUSE, SUSE), or `apk` (Alpine), in WSL or on a normal
Linux host. It creates one self-contained folder at `~/warden` (or the folder
given as the first argument), installs this checkout and runs `warden setup`.
The canonical launcher is `~/warden/bin/warden`; the installer does not write to
`/usr/local/bin` unless `WARDEN_LAUNCHER_DIR` is set explicitly. Automatic tool
installation uses the detected package manager for OS prerequisites and keeps
Warden's own tools, caches, wordlists, templates, reports, target state and
database inside the folder. Tools without an available distribution package
use their pinned upstream source when one is declared; a tool with neither is
listed as a permanent gap. On a distribution with no supported package manager,
install this checkout or a wheel manually as shown below. Tools it cannot
install are listed as gaps; a tool whose install was attempted and failed makes
the installer exit non-zero. Run installed commands as
`~/warden/bin/warden <command>`, or use `bash warden.sh <command>` from the
checkout.

Everything Warden manages lives under the selected folder (`WARDEN_HOME`
overrides it; `XDG_DATA_HOME` selects `<XDG_DATA_HOME>/warden` when
`WARDEN_HOME` is unset):

| Folder | Contents |
| --- | --- |
| `bin/`, `venv/`, `source/` | managed tools, Python environment and installed source |
| `cache/`, `go/`, `cargo/`, `pipx/`, `tmp/`, `logs/` | installer and toolchain caches, temporary files and logs |
| `plugins/`, `custom-tools/`, `presets/`, `resources/`, `wordlists/` | plugins, custom tool definitions, presets, staged inputs and operator wordlists (an optional SecLists copy can live under `wordlists/seclists/`) |
| `templates/nuclei/`, `reports/`, `workspaces/` | pinned Nuclei templates, per-run reports and workspace state |
| `targets/`, `results/current.sqlite`, `results/archive/` | persistent target folders, the live result database and earlier sessions |

Any wordlist path on the local system is accepted as given; Warden also
recognises an optional copy under `wordlists/seclists/` and the distribution
SecLists package without copying the whole tree into the folder.

A startup moves the old `results/current.sqlite` into `results/archive/` and
restores the newest archived session into the live daemon automatically. Use
`warden daemon --fresh` to start empty and `warden results-sessions` (or
`warden import-session`) to inspect or reopen any earlier session.
Distribution packages for OS prerequisites are installed by the system package
manager, not into the folder; build them from source when a fully folder-only
toolchain is required.

`setup --check` prints exactly one JSON document on stdout and exits 0 once the
roster was read. Its `ready`, `unready` and `missing` lists (and the
`nuclei_templates` entry) are the signal for a script; a permanent gap does not
make the check itself fail.

Every tool `warden setup` builds comes from a pinned public source, so a fresh
install needs nothing from a local checkout. That includes Warden's own
[deep_crawler](https://github.com/EteRnityAtom/deep_crawler) repository, which
setup compiles as `deep_crawler` for the `deep-crawler` adapter. To repair a
single tool without rerunning the whole setup, use `warden tool-install <tool>`.

**Or install a prebuilt wheel.** Every [release](https://github.com/EteRnityAtom/warden/releases)
carries one wheel per interpreter, `cp311` through `cp314` for Python 3.11, 3.12,
3.13 and 3.14, each holding compiled extensions instead of the `.py` sources.
They are built for Linux x86_64 only, so on ARM64 Linux (for example ARM Kali)
no published wheel can be installed and the checkout above is the way in.
Download the wheel matching `python3 -V` — the example below is the Python 3.13
one, and the `*` stands for that release's version — then install it into the
venv Warden expects:

```bash
python3 -m venv ~/warden/venv
~/warden/venv/bin/pip install ~/Downloads/warden_recon-*-cp313-cp313-linux_x86_64.whl
~/warden/venv/bin/warden setup
```

A wheel comes without `install.sh` or `warden.sh` — those belong to a checkout —
so run `~/warden/venv/bin/warden <command>` directly. pip refuses a wheel built
for another interpreter or platform, which is what the `cp311` to `cp314` and
`linux_x86_64` tags are for.

To update, pull and reinstall (or install the new release's wheel over the old
one), then restart the daemon and TUI — an already running daemon keeps the code
it started with. `~/warden/bin/warden health` checks the environment; the
playbook covers data locations and a clean start.

## Quick start

```bash
# terminal 1 — the daemon stays in the foreground
bash warden.sh daemon --scope /path/to/scope.txt --authorized

# terminal 2 — same directory
bash warden.sh status
bash warden.sh tui
bash warden.sh web --port 8765     # prints the token URL to open
bash warden.sh run httpx https://example.com --rate 1
```

An apex and its wildcard are separate scope rules. The installed launcher is
`~/warden/bin/warden` (or `bash warden.sh` in the checkout). To keep installs
apart, run `bash install.sh /path/to/folder` or point `WARDEN_HOME` at another
folder; `XDG_DATA_HOME` selects `<XDG_DATA_HOME>/warden` when `WARDEN_HOME` is
unset.

Two example TUI profiles ship in `tui-profiles.example.json`: `recon` maps to
`~/.local/share/warden-recon/warden/run/warden.sock` and `sqli` to
`~/.local/share/warden-sqli/warden/run/warden.sock`, two separate
`XDG_DATA_HOME` data roots for the same checkout.

## Persistent target folders

```bash
bash warden.sh target apple.com --authorized   # create/reopen and start deep recon
bash warden.sh targets                         # discover folders, state and stored data
bash warden.sh targets restore                 # restart targets interrupted by reboot
```

`warden target` accepts a hostname, IP address or `http(s)://host/` URL, requires
`--authorized`, creates or reopens `${WARDEN_HOME:-$HOME/warden}/targets/apple.com/`
(or `${XDG_DATA_HOME:-$HOME/.local/share}/warden/targets/apple.com/` when only
`XDG_DATA_HOME` is set), and submits the recon-only `deep-recon-2026` pipeline. Domains get `host` and `*.host`
scope rules; IP addresses get an exact rule. Use `--no-auto-setup` to skip tool
checking in that daemon. `warden targets restore` and the TUI/web console startup
restart target daemons that were interrupted by a system shutdown. A cleanly
stopped target stays stopped until you run `warden target` again or start it in
the Workspaces panel.

Everything Warden writes for a target stays in its folder:

- `target.json` and `scope.txt` — target identity, last scan and scope.
- `daemon.log`, `run/warden.sock` and `run/candidates.sqlite` — daemon log,
  socket and candidate log. `--persistent-session` keeps the candidate log
  across clean restarts instead of rotating it.
- `data/warden/results/current.sqlite` and `data/warden/results/archive/` —
  live result database and earlier result databases archived on each restart.
- `data/warden/resume/checkpoints.sqlite` — durable pipeline run checkpoints.

Removing a target from the Workspaces panel moves its folder to `targets/.deleted`
and keeps the files. Shared tools, presets and plugins remain shared configuration
outside the target folders.

## Documentation

**[docs/playbook.md](docs/playbook.md)** is the operator guide: a ten-step first
run that says what each command prints, then tools and native flags, custom tools
and plugins, pipelines, presets, schedules and resume, triage buckets and
archetypes, scope and traffic classes, failure handling, watches, the
candidate-to-finding boundary, persistence and exports, the web console and REST
API, the OSINT crawler and IP rotator, integrations, and the limits — including
what the project has and has not proven.

| Document | Content |
| --- | --- |
| [Playbook](docs/playbook.md) | Everything an operator needs |
| [TBHM methodology](docs/tbhm-2026-deep-recon-enum-exploit.md) | Deep recon → enumeration → exploitation, and the explicit non-goals |
| [Haddix coverage](docs/haddix-methodology.md) | Which methodology steps are implemented, adapted or absent |
| [Recon 2026 methodology](docs/recon-2026-methodology.md) | Research-backed full-surface methodology and the Deep Recon 2026 stage map |
| [SECURITY.md](SECURITY.md) | Threat model and how to report a problem |

The README screenshots are rebuilt from a scripted loopback session with
`bash warden.sh --python scripts/docs_screenshots.py`; see the playbook's last
sections for the requirements and for the test commands.

## Requirements

Linux with a readable `/etc/os-release` or `/usr/lib/os-release`, Python 3.11 or
newer, one supported package manager (`apt-get`, `dnf`/`yum`, `pacman`,
`zypper`, or `apk`), and root or passwordless `sudo` for system packages during
setup. WSL is optional. Firefox is only needed to rebuild the screenshots.

## Credits

The methodology is **Jason Haddix**'s — *The Bug Hunter's Methodology*, the
wide-then-deep recon → enumeration → exploitation flow Warden follows.
[docs/haddix-methodology.md](docs/haddix-methodology.md) records which of its
steps are implemented here, which are adapted, and which are absent.

The shape of the tool follows earlier recon frameworks that solved parts of this
problem first: [Osmedeus](https://github.com/j3ssie/Osmedeus) for declarative
workflow orchestration, [Ars0n Framework
v2](https://github.com/R-s0n/ars0n-framework-v2) for one guided pipeline from
asset discovery to reporting, and
[reNgine](https://github.com/yogeshojha/rengine) for a self-hosted scan UI over a
shared database. They are inspirations for how Warden is organized, not
dependencies it installs.

## License

MIT — see [LICENSE](LICENSE).

---

**Warden is still in development.** Adapters, commands, limits and the checklist
change between releases; the [playbook](docs/playbook.md) states what is proven
today and what is not.
