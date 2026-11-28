# Warden

A reconnaissance and enumeration console for authorized engagements. One
foreground daemon runs built-in and user-defined tools concurrently and owns
scope, rate limits, jobs, candidates and evidence; a Textual TUI, a CLI and a
loopback web console drive that same daemon over a private socket. Output is
candidates for a human to review — nothing becomes a finding on its own.

**Warden runs only inside Kali Linux on WSL2.** The daemon checks the platform at
startup and refuses to run anywhere else.

Status: alpha, developed against Kali rolling on Python 3.13 and 3.14.

![Warden TUI running on Kali WSL2](docs/images/tui.png)

## What it does

- **Parallel tool orchestration.** 57 target adapters plus Gitleaks/TruffleHog
  source scans and your own YAML/JSON tool definitions or Python plugins, from
  three jobs up to 256 per workspace, each with a visible job ID and PID, and
  stoppable on its own.
- **Pipelines and presets.** Declarative JSON/YAML DAGs with per-stage caps,
  preview and lint before anything launches, named presets shared by every
  surface, recurring schedules and durable checkpoints you can plan a resume from.
- **One workspace per engagement.** Its own daemon, socket, data root, scope,
  candidates, keys and limits; switching clears the client so engagements cannot
  mix.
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

`install.sh` stops unless it runs inside WSL with a Kali distribution, then
creates a venv under `~/.local/share/warden`, installs this checkout and runs
`warden setup`. Tools it cannot install are listed as gaps; a tool whose install
was attempted and failed makes the installer exit non-zero. Run every command
through `bash warden.sh <command>`.

To update, pull and reinstall, then restart the daemon and TUI — an already
running daemon keeps the code it started with. `bash warden.sh health` checks the
environment; the playbook covers data locations and a clean start.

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

An apex and its wildcard are separate scope rules. To keep installs apart, point
`XDG_DATA_HOME` at another data root.

Two example TUI profiles ship in `tui-profiles.example.json`: `recon` maps to
`~/.local/share/warden-recon/warden/run/warden.sock` and `sqli` to
`~/.local/share/warden-sqli/warden/run/warden.sock`.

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
| [SECURITY.md](SECURITY.md) | Threat model and how to report a problem |

The README screenshots are rebuilt from a scripted loopback session with
`bash warden.sh --python scripts/docs_screenshots.py`; see the playbook's last
sections for the requirements and for the test commands.

## Requirements

Kali Linux on WSL2, Python 3.11 or newer (Kali rolling ships 3.13), and root or
passwordless `sudo` for system packages during setup. Firefox is only needed to
rebuild the screenshots.

## License

MIT — see [LICENSE](LICENSE).
