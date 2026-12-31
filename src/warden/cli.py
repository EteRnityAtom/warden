"""Dependency-free command line client for the Warden daemon."""
from __future__ import annotations

import argparse
import asyncio
import errno
import getpass
import json
import signal
import sys
import threading
import time
from pathlib import Path

from .config.inputs import read_json
from .core import TOOLS, Controller, Rejected
from .daemon import remove_stale_socket, request, run_service
from .environment import (checklist_index, configure_path, data_root, kit_root,
                          results_db_path, resume_db_path)
from .findings import TRIAGE_STATES


def default_socket() -> Path:
    """Private socket inside the selected data root.

    Following ``XDG_DATA_HOME`` keeps separate installs on separate daemons; a
    fixed ``/tmp`` default silently attached every scratch data root to the
    same running daemon. ``warden.sh`` passes no ``--socket``, so the launcher
    and the CLI resolve this one path.
    """
    return data_root() / "run" / "warden.sock"


def daemon_unavailable(socket: Path, error: BaseException) -> str:
    """The CLI's explanation for a daemon it could not reach.

    A refused UNIX-socket connection is not a slow or gated daemon: the path
    exists and nothing is listening on it, which is exactly what a daemon that
    died without unlinking its socket leaves behind. The CLI removes that dead
    file itself (``remove_stale_socket`` only unlinks a socket that nothing
    accepts on), so the next ``daemon`` start finds a clean path instead of
    making the operator delete it by hand.
    """
    if isinstance(error, ConnectionRefusedError) or getattr(error, "errno", None) == errno.ECONNREFUSED:
        if remove_stale_socket(socket):
            return (f"the daemon is dead and {socket} was a stale socket "
                    f"(the file existed but nothing was listening on it); "
                    f"removed the dead socket file, start the daemon")
        return (f"the daemon is dead and {socket} is a stale socket "
                f"(the file exists but nothing is listening on it); "
                f"start the daemon or remove the file")
    if isinstance(error, FileNotFoundError) or getattr(error, "errno", None) == errno.ENOENT:
        return f"no daemon is listening on {socket} (the file does not exist); start the daemon"
    return str(error)


def scope_enforcement(scope, enforce_scope: bool, authorized: bool = False) -> bool:
    """Whether the daemon filters with the supplied scope file.

    Affirming authorization for a scope file is a request to apply it; a
    daemon that reports ``authorized: true`` with ``scope_enforced: false``
    looks gated and is not. ``--authorized`` with no scope affirms nothing, so
    that combination is refused instead of starting an ungated daemon.

    A scope file without ``--authorized`` stays opt-in (a managed workspace
    always passes its file; an empty one means "no scope", and the manager
    adds ``--enforce-scope`` only when the operator asked for it). Callers warn
    when such a file actually contains rules.
    """
    if authorized and scope is None:
        raise ValueError("--authorized requires --scope FILE")
    if enforce_scope and scope is None:
        raise ValueError("--enforce-scope requires --scope FILE")
    return bool(enforce_scope or (authorized and scope is not None))


def follow_run(socket: Path, result: dict, timeout: int, *, poll: float = 1.0,
               report_interval: float = 15.0, stream=None) -> dict:
    """Follow a submitted recipe run, reporting progress until it ends.

    ``run-recipe`` returns as soon as the run is scheduled, so printing that
    submit snapshot alone leaves a detached log showing "running / hosts 0"
    for the whole run. Progress goes to stderr (the JSON stays clean) and is
    flushed: with stdout redirected, a pipe-buffered progress line never
    updated during a 31-minute run. The line is reprinted whenever the stage
    counters move or every ``report_interval`` seconds, so a long probe stage
    does not look stalled.
    """
    stream = stream or sys.stderr
    run_id = result["result"]["id"]
    deadline = (time.monotonic() + max(60, int(timeout) + 60)
                if isinstance(timeout, (int, float)) and timeout > 0 else None)
    seen = None
    last_report = 0.0
    while result["result"].get("state") == "running" and (
            deadline is None or time.monotonic() < deadline):
        time.sleep(poll)
        try:
            snapshot = asyncio.run(request(socket, {"cmd": "run-get", "run": run_id}))
        except (ConnectionError, OSError) as exc:
            result["result"]["wait_error"] = ("daemon unavailable while following the run: "
                                               f"{daemon_unavailable(socket, exc)}")
            break
        if not snapshot.get("ok"):
            result["result"]["wait_error"] = snapshot.get("error", "run-get failed")
            break
        result = snapshot
        state = result["result"].get("state")
        summary = result["result"].get("summary") or {}
        stamp = (state, summary.get("hosts", 0), summary.get("live", 0),
                 summary.get("final_jobs", 0))
        now = time.monotonic()
        if stamp != seen or now - last_report >= report_interval:
            print(f"warden: run {run_id} {state}; hosts={summary.get('hosts', 0)} "
                  f"live={summary.get('live', 0)} "
                  f"final_jobs={summary.get('final_jobs', 0)}",
                  file=stream, flush=True)
            seen, last_report = stamp, now
    return result


def follow_job(socket: Path, job_id: str, timeout: int, *, poll: float = 1.0,
               stream=None) -> dict | None:
    """Wait for one submitted job and return its final state view.

    ``jobs`` is the only IPC call that names a single job, so this polls the
    recent list and matches the id. Progress goes to stderr; the caller keeps
    stdout for the findings.
    """
    stream = stream or sys.stderr
    deadline = (time.monotonic() + max(60, int(timeout) + 60)
                if isinstance(timeout, (int, float)) and timeout > 0 else None)
    seen = None
    while True:
        try:
            reply = asyncio.run(request(socket, {"cmd": "jobs", "limit": 200}))
        except (ConnectionError, OSError) as exc:
            print(f"warden: daemon unavailable while waiting for job {job_id}: "
                  f"{daemon_unavailable(socket, exc)}", file=stream, flush=True)
            return None
        if not reply.get("ok"):
            print(f"warden: job wait failed: {reply.get('error', 'jobs failed')}",
                  file=stream, flush=True)
            return None
        job = next((row for row in reply.get("result") or [] if row.get("id") == job_id), None)
        if job is None:
            print(f"warden: job {job_id} is no longer listed", file=stream, flush=True)
            return None
        state = job.get("state")
        if state not in {"running", "queued"}:
            return job
        stamp = (state, job.get("requests_sent", 0))
        if stamp != seen:
            print(f"warden: job {job_id} {state}; requests={job.get('requests_sent', 0)} "
                  f"elapsed={int(job.get('elapsed_seconds') or 0)}s", file=stream, flush=True)
            seen = stamp
        if deadline is not None and time.monotonic() >= deadline:
            print(f"warden: stopped waiting for {job_id} after {timeout}s; "
                  "the job keeps running in the daemon", file=stream, flush=True)
            return job
        time.sleep(poll)


def client_path(value: str, base: Path | None = None) -> str:
    path = Path(value).expanduser()
    return str((base / path if base is not None and not path.is_absolute() else path).absolute())


def resolve_tool_files(options: dict, base: Path | None = None) -> dict:
    for name in ("wordlist", "templates", "resolvers", "trusted_resolvers", "upstream_ca", "rotation",
                 "fingerprints", "dmarc_db", "openintel_db"):
        value = options.get(name)
        if isinstance(value, str) and not value.startswith("@"):
            options[name] = client_path(value, base)
    return options


def resolve_stage_files(stages: dict, base: Path) -> dict:
    if isinstance(stages, dict):
        for options in stages.values():
            if isinstance(options, dict):
                resolve_tool_files(options, base)
    return stages


def expand_native_options(tool, options):
    from .execution import expand_native as expand

    try:
        return expand(tool, options)
    except Rejected as exc:
        raise SystemExit(f'Native flags: {exc}') from exc


def native_option_values(args):
    """Collect generated per-tool flags shared by run, smoke and monitors."""
    from .adapters.native_options import NATIVE_OPTIONS

    keys = {key for rules in NATIVE_OPTIONS.values() for key in rules}
    return {key: getattr(args, key) for key in sorted(keys)
            if getattr(args, key, None) is not None}


class NativeArgumentParser(argparse.ArgumentParser):
    def parse_args(self, args=None, namespace=None):
        values = list(sys.argv[1:] if args is None else args)
        if '--' in values:
            index = values.index('--')
            # Only run-like commands own a native tail. Preserve argparse's
            # normal -- handling for filenames in every other subcommand.
            command_index = 0
            while command_index < index:
                token = values[command_index]
                if token == '--socket':
                    command_index += 2
                elif token.startswith('--socket='):
                    command_index += 1
                else:
                    break
            if command_index >= index or values[command_index] not in {'run', 'smoke', 'monitor-start'}:
                return super().parse_args(values, namespace)
            result = super().parse_args(values[:index], namespace)
            if getattr(result, 'cmd', None) in {'run', 'smoke', 'monitor-start'}:
                if result.native_args is not None:
                    self.error('Use either --native-args or the -- native flag tail')
                result.native_args = values[index + 1:]
                return result
        return super().parse_args(values, namespace)


def parser():
    p = NativeArgumentParser(prog="warden")
    p.add_argument("--socket", type=Path, default=default_socket())
    sub = p.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("daemon")
    d.add_argument("--scope", type=Path)
    d.add_argument('--enforce-scope', action='store_true', help='Apply the supplied scope file as a target/result filter')
    d.add_argument('--meter-http', dest='meter_http', action='store_true', default=None,
                   help='Enable shared HTTP request metering (persisted next to the daemon socket)')
    d.add_argument('--no-meter-http', dest='meter_http', action='store_false',
                   help='Disable shared HTTP request metering and persist the choice')
    d.add_argument("--authorized", action="store_true", help="affirm engagement authorization for the supplied scope")
    d.add_argument("--parallel", type=int, default=0, help='parallel tool jobs per workspace (0 = unlimited; no upper maximum; default 0)')
    d.add_argument("--rate-cap", type=int, default=0, help='shared HTTP request rate cap (0 = unlimited; no upper maximum; default 0)')
    d.add_argument("--host-rate-cap", type=int, default=None, help='shared per-host HTTP rate cap (0 = unlimited; default 0)')
    d.add_argument("--host-parallel", type=int, default=0, help='parallel tool jobs per host (0 = unlimited; no upper maximum; default 0)')
    d.add_argument("--max-candidates", type=int, default=None,
                   help='candidate log cap (0 = unlimited; default 0)')
    d.add_argument("--max-output-lines", type=int, default=None,
                   help='total stdout/stderr line cap per native job (0 = unlimited; default 0)')
    d.add_argument("--max-attempts", type=int, default=3,
                   help='retry limit per job for transient failures (default 3)')
    d.add_argument("--backoff-base", type=float, default=1.0,
                   help='base seconds for exponential retry backoff (default 1.0)')
    d.add_argument("--checklist-index", type=Path, default=checklist_index())
    d.add_argument("--kit-root", type=Path, default=kit_root())
    d.add_argument("--no-auto-setup", action="store_true",
                   help="start without the default required-tool check and installation")
    d.add_argument('--journal', type=Path, help='explicitly journal bounded events to a private file')
    d.add_argument('--results-db', type=Path,
                   help='SQLite result archive path (default: <data_root>/results/current.sqlite)')
    d.add_argument('--no-results-db', action='store_true', help='disable the live SQLite result archive')
    d.add_argument('--checkpoints', type=Path,
                   help='private resume checkpoint store (default: <data_root>/resume/checkpoints.sqlite)')
    d.add_argument('--no-checkpoints', action='store_true', help='disable durable resume checkpointing')
    d.add_argument('--fresh', action='store_true',
                   help='start an empty live session instead of restoring this folder\'s previous session')
    d.add_argument('--reset-candidates', action='store_true',
                   help='delete the previous session candidate log instead of rotating it aside')
    d.add_argument('--persistent-session', action='store_true',
                   help='keep the candidate log across restarts and archive earlier result databases')
    r = sub.add_parser("run")
    r.add_argument("tool", choices=sorted(TOOLS))
    r.add_argument("target")
    r.add_argument("--preview", action="store_true", help="Validate and show the daemon's run plan without launching")
    r.add_argument('--native-args', help='quoted native flags; alternatively append -- followed by native flags')
    r.add_argument('--exact-args', help='complete native argv after the executable; supports {target}, {host}, {url}')
    r.add_argument("--wordlist")
    r.add_argument('--dmarc-db', dest='dmarc_db',
                   help='dmarc-recon: operator-supplied reverse-lookup SQLite file')
    r.add_argument('--openintel-db', dest='openintel_db',
                   help="openintel-subs: operator-supplied OpenINTEL subs.db snapshot")
    r.add_argument('--fuzz-url', help='FFUF HTTP(S) template with uppercase FUZZ in path, query or hostname')
    r.add_argument('--request-body', help='FFUF body template; native equivalent -d')
    r.add_argument('--headers', help='FFUF JSON array of headers; native -H may be repeated')
    r.add_argument("--resolvers")
    r.add_argument('--fingerprints', help='local Subzy fingerprint JSON; setup provides a pinned default')
    r.add_argument('--scheme', choices=('http', 'https'), help='Subzy request protocol')
    r.add_argument("--trusted-resolvers")
    r.add_argument("--trusted-only", action="store_true")
    r.add_argument("--templates")
    r.add_argument("--templates-approved", action="store_true")
    r.add_argument("--ports")
    r.add_argument("--proxy")
    r.add_argument("--upstream-ca", help="additional trusted upstream CA bundle for metered HTTPS")
    r.add_argument("--capture-evidence", action="store_true", help="retain bounded, redacted HTTP evidence in memory")
    r.add_argument("--rotation", help="reviewed FireProx/FlareProx deployment binding")
    r.add_argument("--profile")
    r.add_argument("--verb")
    r.add_argument("--unsafe-verb-approved", action="store_true")
    r.add_argument("--sensitive-approved", action="store_true")
    r.add_argument("--threads", type=int)
    r.add_argument("--rate", type=int)
    r.add_argument("--timeout", type=int, default=0, help="job timeout in seconds (0 = no limit)")
    r.add_argument("--stall-timeout", type=int,
                   help="No-output limit; omit to let the tool derive it")
    r.add_argument("--attempt-timeout", type=int, default=None,
                   help="Cap one attempt; the job timeout still bounds the whole run")
    for option in ('recursion', 'js-crawl'):
        r.add_argument('--' + option, action='store_true', default=None)
    for option in ('recursion-depth', 'depth', 'timing'):
        r.add_argument('--' + option, type=int)
    r.add_argument('--recursion-strategy', choices=('default', 'greedy'))
    r.add_argument('--scan-type', choices=('connect', 'syn'))
    r.add_argument('--severity')
    r.add_argument('--tags')
    flag_info = sub.add_parser('flags', help='show captured native help and selectable/managed flag dispositions')
    flag_info.add_argument('tool')
    flag_info.add_argument('--json', action='store_true')
    xss = sub.add_parser("xss", help="test one URL for XSS with headless Chrome: GET parameters "
                                    "and POST form fields")
    xss.add_argument("target")
    xss.add_argument("--params", help="extra parameter names to test, comma separated")
    xss.add_argument("--max-params", type=int)
    xss.add_argument("--max-payloads", type=int)
    xss.add_argument("--request-timeout", type=int)
    xss.add_argument("--stop-after-first", action="store_true")
    xss.add_argument("--skip-forms", action="store_true")
    xss.add_argument("--insecure", action="store_true")
    xss.add_argument("--proxy")
    xss.add_argument("--rate", type=int)
    xss.add_argument("--timeout", type=int, default=0)
    source = sub.add_parser("run-source", help="scan an explicitly authorized local source snapshot")
    source.add_argument("tool", choices=("gitleaks", "trufflehog", "semgrep", "opengrep",
                                         "npm-audit", "yarn-audit"))
    source.add_argument("path")
    source.add_argument("--source-root", required=True)
    source.add_argument("--timeout", type=int, default=0)
    urls = sub.add_parser("run-urls", help="run a bounded, scope-checked URL stdin batch")
    urls.add_argument("tool", choices=("kxss",))
    urls.add_argument("file", type=Path)
    urls.add_argument("--rate", type=int, default=1)
    urls.add_argument("--timeout", type=int, default=0)
    b = sub.add_parser("attach-bbot")
    b.add_argument("path")
    b.add_argument("target")
    a = sub.add_parser("attach", help="tail an externally produced output file for a registered tool "
                       "as a read-only job; useful for a tool that is not launchable in Warden today")
    a.add_argument("tool")
    a.add_argument("path")
    a.add_argument("target")
    b = sub.add_parser("launch-bbot")
    b.add_argument("target")
    b.add_argument("--timeout", type=int, default=0)
    b.add_argument("--profile", choices=("passive-subdomains", "active-http"),
                   default="passive-subdomains")
    b.add_argument("--rate", type=int)
    b.add_argument("--keep-raw", action="store_true",
                   help="keep BBOT's NDJSON under the private data root instead of the temporary dir")
    b.add_argument("--skip-keyless", action=argparse.BooleanOptionalAction, default=True,
                   help="exclude keyless, quota-throttled modules such as shodan_idb (default: on)")
    for name in ("kill", "why", "fix"):
        sub.add_parser(name).add_argument("job")
    sub.add_parser("pause")
    sub.add_parser("resume")
    parallel = sub.add_parser("parallel")
    parallel.add_argument("value", type=int)
    parallel.add_argument("--host-parallel", type=int)
    jobs = sub.add_parser('jobs')
    jobs.add_argument('--limit', type=int, default=200)
    jobs.add_argument('--offset', type=int, default=0)
    jobs.add_argument('--state', choices=('active', 'running', 'queued', 'succeeded', 'failed', 'killed', 'quarantined'))
    jobs.add_argument('--active-first', action='store_true')
    jobs.add_argument('--archived', action='store_true',
                      help='read job history from this session\'s results archive '
                           '(live jobs are in-memory and do not survive a restart)')
    jobs.add_argument('--file',
                      help='with --archived: an earlier archive name or path from '
                           'results-sessions (a restart rotates the live archive aside)')
    sub.add_parser("status")
    sub.add_parser("readiness").add_argument("tool", nargs="?")
    e = sub.add_parser("events")
    e.add_argument("--limit", type=int, default=50)
    e.add_argument("--after", type=int, default=None,
                   help="Return the earliest page after this event sequence")
    candidates = sub.add_parser("candidates")
    candidates.add_argument("--offset", type=int, default=0)
    candidates.add_argument("--limit", type=int, default=100)
    candidates.add_argument('--kind', choices=('asset', 'endpoint', 'service', 'finding_candidate'))
    candidates.add_argument('--params-only', action='store_true')
    candidates.add_argument('--job')
    candidates.add_argument('--run', help='restrict results to a recipe/pipeline run')
    drift = sub.add_parser('diff', help='compare a saved snapshot with live state or another snapshot')
    drift.add_argument('snapshot', help='path to a saved Warden snapshot')
    drift.add_argument('--against', help='compare two saved snapshots instead of live state')
    drift.add_argument('--kind', choices=('asset', 'endpoint', 'service', 'finding_candidate'))
    drift.add_argument('--limit', type=int, default=200, help='rows shown per side (1-1000)')
    sub.add_parser("candidate-handoff").add_argument("index", type=int)
    sub.add_parser("candidate-get").add_argument("index", type=int)
    evidence = sub.add_parser("evidence-list")
    evidence.add_argument("--job")
    sub.add_parser("evidence-get").add_argument("id")
    evidence = sub.add_parser("candidate-evidence")
    evidence.add_argument("index", type=int)
    evidence.add_argument("id")
    verify = sub.add_parser("candidate-verify")
    verify.add_argument("index", type=int)
    verify.add_argument("--proof")
    triage = sub.add_parser("candidate-triage", help="record a review decision without verifying")
    triage.add_argument("index", type=int)
    triage.add_argument("--state", choices=TRIAGE_STATES, required=True)
    triage.add_argument("--note", default="")
    triage.add_argument("--reviewer", default="operator")
    groups = sub.add_parser("finding-groups", help="show canonical finding groups and triage")
    groups.add_argument("--state", choices=TRIAGE_STATES)
    groups.add_argument("--limit", type=int, default=200)
    tracking = sub.add_parser("tracking", help="show already-discovered hosts that share a "
                              "GA/GTM/Pixel tracking ID")
    tracking.add_argument("--limit", type=int, default=200)
    tracking.add_argument("--shared-only", action="store_true",
                          help="only IDs seen on more than one host")
    save = sub.add_parser("save")
    save.add_argument("path")
    save.add_argument("--force", action="store_true")
    restore = sub.add_parser("restore", help="load a verified saved snapshot into this daemon")
    restore.add_argument("path", type=Path)
    restore.add_argument("--dry-run", action="store_true",
                         help="verify and count without changing live state")
    session_import = sub.add_parser(
        "import-session", help="reopen an archived results session in this daemon")
    session_import.add_argument("path", type=Path)
    x = sub.add_parser("export")
    x.add_argument("path")
    x.add_argument("format", choices=("ndjson", "csv", "markdown", "html", "sarif"))
    x.add_argument('--kind', choices=('asset', 'endpoint', 'service', 'finding_candidate'))
    x.add_argument('--params-only', action='store_true')
    x.add_argument('--job')
    x.add_argument('--run', help='restrict export to a recipe/pipeline run')
    doctor_parser = sub.add_parser("doctor")
    doctor_parser.add_argument("--kit-root", type=Path, default=kit_root())
    doctor_parser.add_argument("--install-missing", action="store_true",
                               help="install missing commands with the portable setup profile")
    setup_parser = sub.add_parser("setup")
    setup_parser.add_argument("--check", action="store_true",
                              help="inspect required tools without installing")
    setup_parser.add_argument("--profile", choices=("mvp", "extended", "auto"), default="auto")
    tui = sub.add_parser("tui")
    tui.add_argument('--restore-profiles', action='store_true', help='restore removed profile shortcuts')
    tui.add_argument('--profiles', type=Path, help='JSON map of daemon profile names to UNIX sockets')
    web = sub.add_parser('web', help='local operator console with explicit launch, data and workspace actions')
    web.add_argument('--port', type=int, default=8765)
    web.add_argument('--host', default='127.0.0.1', choices=('127.0.0.1', 'localhost', '::1'))
    web.add_argument('--open', action='store_true', help='open the dashboard in a browser')
    web.add_argument('--allow-host', action='append', default=[], metavar='HOST',
                     help='allow an extra Host header hostname (repeatable; loopback is always allowed)')
    web.add_argument('--offline', action='store_true', help='serve one result archive read-only without a daemon')
    web.add_argument('--archive', help='results archive SQLite file for --offline')
    imp = sub.add_parser('import-traffic', help='parse Burp/Caido/HAR traffic offline into endpoint JSONL')
    imp.add_argument('file')
    imp.add_argument('--format', choices=('auto', 'burp', 'caido', 'har'), default='auto')
    imp.add_argument('--limit', type=int, help='maximum unique endpoint records')
    imp.add_argument('--output', help='write JSONL to this file instead of stdout')
    imp.add_argument('--archive', help='append parsed endpoints to this archive (created if missing)')
    imp.add_argument('--replay', action='store_true', help='replay GET endpoints through the scope-gated client')
    imp.add_argument('--allow-domain', action='append', default=[], help='allowed replay domain')
    imp.add_argument('--rate', type=int, default=1, help='replay rate in GET requests per second')
    imp.add_argument('--timeout', type=int, default=5, help='replay request timeout in seconds')
    shots = sub.add_parser('screenshots', help='group screenshots and generate visual PNG diffs')
    shots_sub = shots.add_subparsers(dest='shots_cmd', required=True)
    shots_groups = shots_sub.add_parser('groups', help='group captured screenshots by visual digest')
    shots_groups.add_argument('--root', help='screenshots directory (default: Warden data root)')
    shots_groups.add_argument('--json', action='store_true')
    shots_diff = shots_sub.add_parser('diff', help='compare two screenshots and optionally write a PNG diff')
    shots_diff.add_argument('first')
    shots_diff.add_argument('second')
    shots_diff.add_argument('--output', help='write highlighted PNG diff to this file')
    shots_diff.add_argument('--threshold', type=int, default=12, help='channel delta threshold (0-765)')
    shots_diff.add_argument('--json', action='store_true')
    ext = sub.add_parser('external', help='query a passive external data source')
    ext.add_argument('source', choices=('shodan', 'fofa', 'censys', 'whoxy',
                                        'reverse-whois', 'rdap', 'bgp', 'saas'))
    ext.add_argument('query')
    ext.add_argument('--limit', type=int, default=0, help='maximum rows (0 = no limit)')
    mcp = sub.add_parser('mcp', help='read-only MCP stdio server for an offline result archive')
    mcp.add_argument('--archive', required=True, help='path to a result archive SQLite file')
    skill = sub.add_parser('skill', help='export an AI-agent skill and checklist')
    skill_sub = skill.add_subparsers(dest='skill_cmd', required=True)
    skill_export = skill_sub.add_parser('export', help='write the agent skill/checklist Markdown')
    skill_export.add_argument('--archive', help='optional archive to include in the checklist')
    skill_export.add_argument('--output', required=True)
    skill_export.add_argument('--force', action='store_true', help='replace an existing output file')
    sub.add_parser("tools")
    sub.add_parser("adapters")
    plugins_parser = sub.add_parser("plugins")
    plugins_parser.add_argument("--init", action="store_true",
                                help="write an inactive example spec into the plugin directory")
    add = sub.add_parser('tool-add', help='interactive custom-tool setup or import a YAML/JSON definition')
    add.add_argument('--config', type=Path)
    add.add_argument('--replace', action='store_true')
    sub.add_parser('tool-list', help='list configured custom tools and executable availability')
    sub.add_parser('tool-reload', help='reload custom definitions without stopping active jobs')
    output = sub.add_parser('tool-output', help='read or export the captured custom-tool report')
    output.add_argument('job')
    output.add_argument('--export', type=Path)
    for name in ('tool-edit', 'tool-remove', 'tool-help', 'tool-install', 'tool-export', 'tool-test'):
        custom = sub.add_parser(name)
        custom.add_argument('name')
        if name == 'tool-edit':
            custom.add_argument('--config', type=Path)
        elif name == 'tool-export':
            custom.add_argument('path', type=Path)
        elif name == 'tool-test':
            custom.add_argument('target', nargs='?')
            custom.add_argument('--sample', type=Path)
            custom.add_argument('--native-args')
    ingest = sub.add_parser("ingest")
    ingest.add_argument("path")
    ingest.add_argument("--format", default="auto",
                        choices=("auto", "prowler", "scoutsuite", "pacu"))
    ingest.add_argument("--output", help="write the normalized findings as NDJSON")
    ingest.add_argument("--resource-scope", type=Path,
                        help="allowlist of exact cloud resource identifiers or trailing ARN prefixes")
    ingest.add_argument("--scope", type=Path, help="scope.txt for an offline import/export")
    ingest.add_argument('--enforce-scope', action='store_true')
    ingest.add_argument("--authorized", action="store_true", help="affirm offline import authorization")
    scope_import = sub.add_parser("scope-import", help="convert a local HackerOne structured-scopes export into a scope file")
    scope_import.add_argument("path", type=Path)
    scope_import.add_argument("--output", type=Path, required=True)
    sub.add_parser("health")
    sub.add_parser("recipes")
    results = sub.add_parser("results", help="offline archive viewer, exports, reports and retention")
    results_sub = results.add_subparsers(dest="results_cmd", required=True)
    results_view = results_sub.add_parser("view", help="serve an archive read-only in a local web screen")
    results_view.add_argument("--archive", required=True, help="path to a result archive SQLite file")
    results_view.add_argument("--port", type=int, default=0)
    results_view.add_argument("--host", default="127.0.0.1", choices=("127.0.0.1", "localhost", "::1"))
    results_view.add_argument("--open", action="store_true", help="open the viewer URL in a browser")
    results_view.add_argument("--allow-host", action="append", default=[], metavar="HOST",
                              help="allow an extra Host header hostname (repeatable; loopback is always allowed)")
    results_export = results_sub.add_parser("export", help="export candidates from an archive offline")
    results_export.add_argument("--archive", required=True)
    results_export.add_argument("--format", dest="format_name", required=True,
                                choices=("html", "markdown", "csv", "sarif", "ndjson"))
    results_export.add_argument("--output", required=True)
    results_export.add_argument("--kind", choices=("asset", "endpoint", "service", "finding_candidate"))
    results_export.add_argument("--params-only", action="store_true")
    results_export.add_argument("--job")
    results_export.add_argument("--run", help="restrict export to a recipe/pipeline run")
    results_export.add_argument("--force", action="store_true", help="replace an existing output file")
    results_report = results_sub.add_parser("report", help="write manifest.json and report.html sidecars for an archive")
    results_report.add_argument("--archive", required=True)
    results_prune = results_sub.add_parser("prune", help="explicitly delete old archives beyond a keep count (never automatic)")
    results_prune.add_argument("--keep", type=int, required=True, help="number of newest archives to keep (minimum 1)")
    results_prune.add_argument("--dry-run", action="store_true", help="show what would be deleted without removing files")
    results_prune.add_argument("--workspace", help="managed workspace name (default: this data root)")
    sessions = sub.add_parser("results-sessions",
                              help="list result archives, or one archive's candidates")
    sessions.add_argument("--workspace", help="managed workspace name (default: this data root)")
    sessions.add_argument("--file", help="archive name or path under the results directory")
    sessions.add_argument("--offset", type=int, default=0)
    sessions.add_argument("--limit", type=int, default=100)
    workspaces = sub.add_parser("workspaces", help="list, reconcile or restore managed workspace daemons")
    workspaces.add_argument("action", nargs="?", default="list", choices=("list", "reconcile", "restore"))
    workspaces.add_argument("--startup-timeout", type=float, default=600)
    target = sub.add_parser("target", help="create or reopen a persistent per-target folder and start recon")
    target.add_argument("name", help="target hostname, IP address or http(s) URL")
    target.add_argument("--authorized", action="store_true",
                        help="confirm you are authorized to test this target")
    target.add_argument("--no-auto-setup", action="store_true",
                        help="start the target daemon without checking or installing tools")
    target.add_argument("--meter-http", dest="meter_http", action="store_true", default=None,
                        help="persist shared HTTP request metering for this target daemon")
    target.add_argument("--no-meter-http", dest="meter_http", action="store_false",
                        help="disable shared HTTP request metering for this target daemon")
    target.add_argument("--workflow", default="deep-recon-2026", help="workflow archetype ID (default: deep-recon-2026)")
    target.add_argument("--rotate-ip", action="store_true",
                        help="route all HTTP/HTTPS stages through the live mubeng IP rotator")
    target.add_argument("--startup-timeout", type=float, default=600)
    targets = sub.add_parser("targets", help="list, reconcile or restore persistent target folders")
    targets.add_argument("action", nargs="?", default="list", choices=("list", "reconcile", "restore"))
    targets.add_argument("--startup-timeout", type=float, default=600)
    smoke = sub.add_parser("smoke")
    smoke.add_argument("tool")
    smoke.add_argument("target")
    smoke.add_argument('--native-args', help='quoted native flags; alternatively append -- followed by native flags')
    smoke.add_argument("--expected", default="asset",
                       choices=("asset", "endpoint", "service", "finding_candidate"))
    smoke.add_argument("--wordlist")
    smoke.add_argument('--dmarc-db', dest='dmarc_db')
    smoke.add_argument('--openintel-db', dest='openintel_db')
    smoke.add_argument("--resolvers")
    smoke.add_argument('--fingerprints')
    smoke.add_argument('--scheme', choices=('http', 'https'))
    smoke.add_argument("--trusted-resolvers")
    smoke.add_argument("--trusted-only", action="store_true")
    smoke.add_argument("--templates")
    smoke.add_argument("--templates-approved", action="store_true")
    smoke.add_argument("--ports")
    smoke.add_argument("--proxy")
    smoke.add_argument("--upstream-ca")
    smoke.add_argument("--rate", type=int)
    smoke.add_argument("--threads", type=int)
    smoke.add_argument("--timeout", type=int, default=0, help="job timeout in seconds (0 = no limit)")
    for option in ('recursion', 'js-crawl'):
        smoke.add_argument('--' + option, action='store_true', default=None)
    for option in ('recursion-depth', 'depth', 'timing'):
        smoke.add_argument('--' + option, type=int)
    smoke.add_argument('--recursion-strategy', choices=('default', 'greedy'))
    smoke.add_argument('--scan-type', choices=('connect', 'syn'))
    smoke.add_argument('--severity')
    smoke.add_argument('--tags')
    handoff = sub.add_parser("candidate-burp")
    handoff.add_argument("index", type=int)
    handoff.add_argument("--approved", action="store_true")
    sub.add_parser("burp-inspect")
    trickest = sub.add_parser("trickest-sync")
    trickest.add_argument("--root", type=Path, default=data_root() / "trickest")
    binding = sub.add_parser("trickest-binding")
    binding.add_argument("path")
    hosted = sub.add_parser("run-trickest")
    hosted.add_argument("--binding", required=True)
    hosted.add_argument("--seed", action="append", required=True)
    hosted.add_argument("--cloud-approved", action="store_true")
    hosted.add_argument("--client-signoff", default='')
    hosted.add_argument("--timeout", type=int, default=0)
    inspect = sub.add_parser("trickest-inspect")
    inspect.add_argument("--workflow")
    inspect.add_argument("--space")
    inspect.add_argument("--project")
    inspect.add_argument("--url")
    sub.add_parser("coverage").add_argument("--target")
    c = sub.add_parser("coverage-mark")
    c.add_argument("target")
    c.add_argument("number", type=int)
    c.add_argument("status", choices=("attempted", "candidate", "tested-clean", "not-applicable", "blocked", "verified"))
    c.add_argument("--note", default="")
    h = sub.add_parser("harness")
    h.add_argument("action", choices=("classes", "status", "js-status", "vuln-report"))
    h.add_argument("target_dir", nargs="?")
    hjob = sub.add_parser('harness-job')
    hjob.add_argument('action', choices=('classes', 'status', 'js-status', 'vuln-report'))
    hjob.add_argument('target_dir', nargs='?')
    from .doctor import HARNESSES
    for name in ('harness-plan', 'harness-run'):
        entry = sub.add_parser(name)
        entry.add_argument('name', choices=HARNESSES)
        entry.add_argument('target')
        entry.add_argument('--tools', nargs='+', required=True)
        entry.add_argument('--spec', type=Path, help='per-tool options JSON')
        entry.add_argument('--max-hosts', type=int, default=0)
    inspect_workflow = sub.add_parser('workflow-inspect')
    inspect_workflow.add_argument('path', type=Path)
    inspect_workflow.add_argument('--nodes-path', help='dot-separated node-container keys')
    for name in ('workflow-import', 'workflow-run'):
        entry = sub.add_parser(name)
        entry.add_argument('path', type=Path)
        entry.add_argument('target')
        entry.add_argument('--binding', type=Path, required=True)
    m = sub.add_parser("monitor-start")
    m.add_argument("tool", choices=sorted(TOOLS - {"nuclei"}))
    m.add_argument("target")
    m.add_argument('--native-args', help='quoted native flags; alternatively append -- followed by native flags')
    m.add_argument("--interval", type=int, default=3600)
    m.add_argument("--wordlist")
    m.add_argument("--templates")
    m.add_argument("--ports")
    m.add_argument("--proxy")
    m.add_argument("--profile")
    m.add_argument("--verb")
    m.add_argument("--rate", type=int)
    sub.add_parser("monitor-stop").add_argument("monitor")
    sub.add_parser("monitors")
    schedule = sub.add_parser("pipeline-schedule", help="run a validated pipeline repeatedly under the daemon")
    schedule.add_argument("spec", type=Path)
    schedule.add_argument("--interval", type=int, default=3600, help="seconds between completed runs")
    schedule.add_argument("--name", help="optional schedule label")
    sub.add_parser("pipeline-schedules")
    sub.add_parser("pipeline-unschedule").add_argument("schedule")
    sub.add_parser("run-dag").add_argument("spec", type=Path)
    pipeline_run = sub.add_parser("run-pipeline")
    pipeline_run.add_argument("spec", type=Path)
    pipeline_run.add_argument("--confirm-repairs", action="store_true",
                              help="confirm attack-tool limit repairs shown by pipeline-preview")
    sub.add_parser('pipeline-preview', help='validate workflow dependencies/options and show example argv without launching').add_argument('spec', type=Path)
    sub.add_parser('run-progress', help='show observed workflow stages, job states and counts').add_argument('run')
    plan = sub.add_parser('resume-plan', help='show a read-only resume plan for an unfinished pipeline run')
    plan.add_argument('run')
    plan.add_argument('--fresh-budget', action='store_true',
                      help='show the plan despite an expired original deadline')
    plan.add_argument('--retry-failed', action='store_true',
                      help='plan retries for failed, blocked and killed stages')
    plan.add_argument('--timeout', type=int,
                      help='project the plan with this fresh budget in seconds')
    resume_run = sub.add_parser('resume-run', help='resume an unfinished pipeline run with a fresh budget')
    resume_run.add_argument('run')
    resume_run.add_argument('--fresh-budget', action='store_true',
                            help='allow resume after the original deadline expired')
    resume_run.add_argument('--timeout', type=int,
                            help='fresh budget in seconds; defaults to the original pipeline timeout')
    sub.add_parser('preset-list', help='list saved local pipeline presets')
    for name in ('preset-show', 'preset-save', 'preset-remove', 'preset-preview', 'preset-lint', 'preset-run'):
        entry = sub.add_parser(name, help='manage or explicitly preview/run a named pipeline preset')
        entry.add_argument('name')
        if name == 'preset-save':
            entry.add_argument('spec', type=Path)
            entry.add_argument('--replace', action='store_true')
        elif name in {'preset-preview', 'preset-lint', 'preset-run'}:
            entry.add_argument('--target', help='override the saved target; required for targetless presets')
            if name == 'preset-run':
                entry.add_argument('--confirm-repairs', action='store_true',
                                   help='confirm attack-tool limit repairs shown by preset-preview')
    recipe = sub.add_parser("run-recipe")
    recipe.add_argument("name", choices=("subdomain-web", "subdomain-nuclei", "url-params"))
    recipe.add_argument("target")
    recipe.add_argument("--max-hosts", type=int, default=0)
    recipe.add_argument("--spec", type=Path)
    recipe.add_argument('--tools', nargs='+', help='explicit url-params tools; no other tools are added')
    recipe.add_argument("--rate", type=int,
                        help="request rate for every recipe stage (1..this daemon's rate cap; "
                             "start the daemon with --rate-cap N to allow more)")
    recipe.add_argument("--timeout", type=int, default=0)
    recipe.add_argument('--no-wait', action='store_true',
                        help='print the submit snapshot and return instead of following the run')
    results = sub.add_parser('run-results')
    results.add_argument('run')
    results.add_argument('--offset', type=int, default=0)
    results.add_argument('--limit', type=int, default=100)
    results.add_argument('--params-only', action=argparse.BooleanOptionalAction, default=None)
    sub.add_parser("runs")
    sub.add_parser("run-get").add_argument("run")
    sub.add_parser("run-stop").add_argument("run")
    w = sub.add_parser("wordlists")
    w.add_argument("--search", default="")
    w.add_argument("--limit", type=int, default=100)
    notify = sub.add_parser("notify-enable")
    notify.add_argument("--config", required=True)
    notify.add_argument("--provider")
    notify.add_argument("--external-approved", action="store_true")
    sub.add_parser("notify-disable")
    sub.add_parser("notify-status")
    sub.add_parser("key-set").add_argument("name")
    sub.add_parser("key-remove").add_argument("name")
    sub.add_parser("key-list")
    profile = sub.add_parser("profile-add")
    profile.add_argument("name")
    profile.add_argument("headers_file")
    sub.add_parser("profile-remove").add_argument("name")
    sub.add_parser("profile-list")
    profile_diff = sub.add_parser("profile-diff")
    profile_diff.add_argument("target")
    profile_diff.add_argument("tool", choices=sorted(tool for tool in TOOLS if Controller._uses_meter(tool)))
    profile_diff.add_argument("left")
    profile_diff.add_argument("right")
    from .adapters.native_options import NATIVE_OPTIONS
    for command in (r, smoke, m):
        fields = {key: rule.meta for rules in NATIVE_OPTIONS.values() for key, rule in rules.items()}
        for name, meta in sorted(fields.items()):
            flag = '--' + name.replace('_', '-')
            if flag in command._option_string_actions:
                continue
            kwargs = {'default': None, 'help': f'Tool-specific: {meta.label}; checked for the selected tool'.replace('%', '%%')}
            if meta.kind == 'bool':
                kwargs['action'] = 'store_true'
            elif meta.kind == 'int':
                kwargs['type'] = int
            command.add_argument(flag, **kwargs)
    return p


def main():
    # configure_path() reads the data root, so it refuses an unusable
    # XDG_DATA_HOME as one line before the parser or any command can run.
    configure_path()
    raw_argv = list(sys.argv[1:])
    args = parser().parse_args()
    if args.cmd.startswith('preset-'):
        from .presets import PresetStore

        store = PresetStore()
        try:
            if args.cmd == 'preset-list':
                result = store.list()
            elif args.cmd == 'preset-show':
                result = store.get(args.name)
            elif args.cmd == 'preset-save':
                result = store.import_file(args.name, args.spec, replace=args.replace)
            elif args.cmd == 'preset-remove':
                result = store.remove(args.name)
            else:
                spec = store.resolve(args.name, args.target)
                if args.cmd == 'preset-run' and getattr(args, 'confirm_repairs', False) and isinstance(spec, dict):
                    spec = {**spec, 'confirm_attack_repairs': True}
                result = asyncio.run(request(args.socket, {'cmd': 'run-pipeline' if args.cmd == 'preset-run' else 'pipeline-preview', 'spec': spec}))
            print(json.dumps(result, indent=2))
            if isinstance(result, dict) and (result.get('ok') is False or
                    args.cmd in {'preset-preview', 'preset-lint'} and result.get('result', {}).get('valid') is False):
                raise SystemExit(1)
        except (OSError, ValueError, ConnectionError) as error:
            raise SystemExit(f'preset failed: {error}') from error
        return
    if args.cmd.startswith('tool-'):
        from .custom_tool_setup import handle_cli

        try:
            handle_cli(args)
        except (OSError, ValueError, TimeoutError) as error:
            raise SystemExit(str(error)) from error
        return
    if args.cmd == 'flags':
        from .native_catalog import describe, inventory
        print(json.dumps(inventory().get('tools', {}).get(args.tool), indent=2) if args.json else describe(args.tool))
        return
    if args.cmd == 'web':
        if args.offline:
            if not args.archive:
                raise SystemExit('web --offline requires --archive FILE')
            from .results_view import serve_archive

            try:
                serve_archive(args.archive, port=args.port, host=args.host,
                              open_browser=args.open, allowed_hosts=args.allow_host)
            except (OSError, ValueError) as exc:
                raise SystemExit(f'cannot start offline viewer: {exc}') from exc
            return
        from .redaction import redact
        from .targets import UnifiedWorkspaceManager
        from .web import Dashboard

        try:
            dashboard = Dashboard(args.socket, args.host, args.port, open_browser=args.open,
                                  workspace_manager=UnifiedWorkspaceManager(),
                                  allowed_hosts=args.allow_host)
        except (OSError, ValueError) as exc:
            raise SystemExit(f'cannot start the dashboard: {exc}') from exc
        if getattr(dashboard, 'target_restore_error', ''):
            print(f"warden: target restore skipped: {redact(dashboard.target_restore_error)}",
                  file=sys.stderr)
        for item in getattr(dashboard, 'target_restore', ()):
            if item.get('state') == 'failed':
                print(f"warden: target {item['name']} was not restored: "
                      f"{redact(str(item.get('error', '')))}", file=sys.stderr)
        print(dashboard.base_url, flush=True)
        print(f"warden: authentication URL written to {dashboard.auth_file} (mode 0600)",
              file=sys.stderr, flush=True)
        previous_term = None
        if threading.current_thread() is threading.main_thread():
            def _stop_on_term(_signum, _frame):
                raise KeyboardInterrupt
            previous_term = signal.signal(signal.SIGTERM, _stop_on_term)
        try:
            dashboard.start()
            while dashboard.thread.is_alive():
                dashboard.thread.join(.5)
        except KeyboardInterrupt:
            pass
        finally:
            if previous_term is not None:
                signal.signal(signal.SIGTERM, previous_term)
            # SIGTERM from systemd must also remove the private auth URL.
            dashboard.stop()
        return
    if args.cmd == "setup":
        from .bootstrap import inspect_required, install_required
        from .environment import ensure_data_layout

        if not args.check:
            try:
                ensure_data_layout()
            except Rejected as exc:
                raise SystemExit(f"setup failed: {exc}") from exc
        if args.profile == "auto":
            from .install import ensure_tools, inspect_tools, summary

            if args.check:
                # --check is a query: stdout carries exactly one JSON document
                # and the exit status says whether the inspection ran, not
                # whether every tool is present. A permanent gap (a tool with
                # no source) must not make a scriptable check look like a
                # failure; the report's ready/unready lists carry that answer.
                inventory = inspect_tools()
                print(json.dumps(inventory, indent=2))
                return
            auto = ensure_tools(progress=lambda message: print(message, file=sys.stderr))
            print(json.dumps(auto, indent=2))
            print(summary(auto), file=sys.stderr)
            if auto["degraded"]:
                print("warden: degraded - every installed tool still runs; unavailable tools "
                      "fail only their own jobs", file=sys.stderr)
            return
        try:
            result = (inspect_required(args.profile) if args.check else
                      install_required(args.profile, lambda message: print(message, file=sys.stderr)))
        except Rejected as exc:
            raise SystemExit(f"setup failed: {exc}") from exc
        print(json.dumps(result, indent=2))
        if not args.check and not result["ok"]:
            raise SystemExit(1)
        return
    if args.cmd == "daemon":
        from .daemon_config import (explicit_daemon_options, resolve_settings,
                                    save_settings)
        from .environment import require_linux

        try:
            require_linux()
        except Rejected as exc:
            raise SystemExit(f"daemon setup failed: {exc}") from exc
        from .daemon import socket_path_problem

        # Refuse an unbindable socket before tool setup or saving daemon.json:
        # creating the data root on a failed start hides the real socket error
        # and leaves an empty root behind.
        problem = socket_path_problem(args.socket)
        if problem:
            raise SystemExit(f"daemon failed to start: {problem}")
        try:
            daemon_settings = resolve_settings(
                args.socket, args, explicit_daemon_options(raw_argv))
        except Rejected as exc:
            raise SystemExit(f"daemon failed to start: {exc}") from exc
        # A scope file that is loaded but not enforced produces a daemon that
        # looks gated and is not. Authorizing a scope therefore enforces it, and
        # --authorized without a scope affirms nothing, so both are handled here
        # rather than left to the operator. A managed workspace passes --scope
        # for an empty file and stays opt-in unless it also passes
        # --enforce-scope.
        try:
            enforce_scope = scope_enforcement(args.scope, args.enforce_scope, args.authorized)
        except ValueError as exc:
            raise SystemExit(f"daemon failed to start: {exc}") from exc
        if daemon_settings["meter_http"]:
            print("warden: request meter active for HTTP-capable tools "
                  f"(rate cap={daemon_settings['rate_cap'] or 'unlimited'}/s, "
                  f"host cap={daemon_settings['host_rate_cap'] or 'unlimited'}/s)",
                  file=sys.stderr)
        else:
            print("warden: warning: request meter is OFF; HTTP-capable tools run "
                  "on their direct native route", file=sys.stderr)
        if args.scope is not None and enforce_scope:
            print(f"warden: enforcing scope from {args.scope}", file=sys.stderr)
        elif args.scope is not None:
            # A scope file with rules that is loaded but not applied is exactly
            # the confusing state the field report described.
            from .config.inputs import read_text

            try:
                rules = [line for line in read_text(args.scope).splitlines()
                         if line.strip() and not line.strip().startswith("#")]
            except (OSError, ValueError):
                rules = []
            if rules:
                print(f"warden: warning: {args.scope} is loaded but NOT enforced; "
                      "add --authorized or --enforce-scope", file=sys.stderr)
        environment: dict = {"degraded": False, "tools": {}, "install_enabled": False, "notes": []}
        if args.no_auto_setup:
            environment["notes"].append("auto setup disabled; tools were not checked or installed")
            environment["degraded"] = True
        else:
            from .install import ensure_tools, summary

            environment = ensure_tools(progress=lambda message: print(message, file=sys.stderr))
            print(f"warden: {summary(environment)}", file=sys.stderr)
            if environment["degraded"]:
                print("warden: starting degraded - jobs for unavailable tools fail on their own "
                      "while every other tool keeps working", file=sys.stderr)
        results_db = None if args.no_results_db else (args.results_db or results_db_path())
        checkpoints = None if args.no_checkpoints else (args.checkpoints or resume_db_path())
        # serve() refuses an unusable socket (too deep for sun_path, already in
        # use, or in a permissive directory) with Rejected; operators need that
        # as one line, not a traceback around a clear message.
        try:
            save_settings(args.socket, daemon_settings)
        except (Rejected, OSError) as exc:
            raise SystemExit(f"daemon failed to save configuration: {exc}") from exc
        try:
            asyncio.run(run_service(args.socket, args.scope, True,
                              daemon_settings['parallel'],
                              daemon_settings['rate_cap'], daemon_settings['host_parallel'],
                              daemon_settings['max_candidates'], args.checklist_index,
                              args.kit_root, daemon_settings['host_rate_cap'], environment, args.journal,
                              native_mode=True, enforce_scope=enforce_scope,
                              meter_http=daemon_settings['meter_http'],
                              results_db=results_db, checkpoints=checkpoints,
                              max_output_lines=daemon_settings['max_output_lines'],
                              resume_import=not args.fresh,
                              reset_candidates=args.reset_candidates, auto_prune_dead=True,
                              persistent_session=args.persistent_session,
                              max_attempts=daemon_settings['max_attempts'],
                              backoff_base=daemon_settings['backoff_base']))
        except Rejected as exc:
            raise SystemExit(f"daemon failed to start: {exc}") from exc
        return
    if args.cmd == "import-traffic":
        from .traffic_import import import_traffic_archive, load_traffic, replay_traffic

        if args.limit is not None and args.limit < 1:
            raise SystemExit('import-traffic failed: limit must be a positive integer')
        try:
            rows = load_traffic(args.file, args.format, args.limit)
            archived = (import_traffic_archive(rows, args.archive)
                        if args.archive else None)
            replay_rows = (replay_traffic(rows, args.allow_domain, rate=args.rate,
                                          limit=args.limit or 0, timeout=args.timeout)
                           if args.replay else None)
        except (OSError, ValueError) as exc:
            raise SystemExit(f'import-traffic failed: {exc}') from exc
        output_rows = replay_rows if replay_rows is not None else rows
        text = ''.join(json.dumps(row, separators=(',', ':')) + '\n' for row in output_rows)
        if args.output:
            try:
                Path(args.output).write_text(text, encoding='utf-8')
            except OSError as exc:
                raise SystemExit(f'import-traffic failed: {type(exc).__name__}') from exc
        else:
            sys.stdout.write(text)
        summary = f'import-traffic: {len(rows)} endpoint(s)'
        if archived:
            summary += f"; archive +{archived['added']} / skipped {archived['skipped']}"
        if replay_rows is not None:
            sent = sum(1 for row in replay_rows if 'status' in row)
            summary += f'; replayed {sent}'
        print(summary, file=sys.stderr)
        return
    if args.cmd == "screenshots":
        from . import screenshots

        try:
            if args.shots_cmd == "groups":
                root = Path(args.root).expanduser() if args.root else data_root() / "screenshots"
                result = screenshots.group_screenshot_files(root)
                if args.json:
                    print(json.dumps(result, indent=2))
                else:
                    print(f"screenshots: {result['capture_count']} capture(s), "
                          f"{result['group_count']} visual group(s), "
                          f"{result['duplicate_groups']} duplicate group(s)")
                    for group in result["groups"]:
                        print(f"  {group['count']}x {group['image_sha256'][:16]} "
                              f"jobs={','.join(group['jobs'])}")
                return
            threshold = args.threshold
            if not 0 <= threshold <= 765:
                raise ValueError('threshold must be from 0 to 765')
            result = screenshots.compare_images(args.first, args.second, threshold=threshold)
            if args.output:
                if not result.get("diff_png"):
                    raise ValueError('no visual diff image is available for these files')
                Path(args.output).write_bytes(result["diff_png"])
            public = screenshots.public_comparison(result)
            if args.json:
                print(json.dumps(public, indent=2))
            elif result["identical"]:
                print("screenshots: identical")
            elif result.get("comparable"):
                print(f"screenshots: changed_pixels={result['changed_pixels']} "
                      f"ratio={result['changed_ratio']} bbox={result['bbox']}")
            else:
                print(f"screenshots: differ ({result['method']}); "
                      f"digests {result['first_sha256'][:12]} != {result['second_sha256'][:12]}")
        except (OSError, ValueError) as exc:
            raise SystemExit(f'screenshots failed: {exc}') from exc
        return
    if args.cmd == "external":
        from .external_sources import SourceError, query_source

        try:
            rows = query_source(args.source, args.query, args.limit)
        except SourceError as exc:
            raise SystemExit(f'external lookup failed: {exc}') from exc
        for row in rows:
            print(json.dumps(row, separators=(',', ':'), ensure_ascii=False))
        return
    if args.cmd == "mcp":
        from .mcp_server import main as mcp_main

        raise SystemExit(mcp_main(["--archive", args.archive]))
    if args.cmd == "skill":
        from .agent_export import write_agent_skill

        try:
            result = write_agent_skill(args.output, archive=args.archive, force=args.force)
        except (OSError, ValueError) as exc:
            raise SystemExit(f"skill export failed: {exc}") from exc
        print(json.dumps(result, indent=2))
        return
    if args.cmd == "results":
        from . import results_view

        try:
            if args.results_cmd == "view":
                results_view.serve_archive(args.archive, port=args.port, host=args.host,
                                           open_browser=args.open, allowed_hosts=args.allow_host)
                return
            if args.results_cmd == "export":
                result = results_view.export_archive(
                    args.archive, args.output, args.format_name, kind=args.kind,
                    params_only=args.params_only, job=args.job, run=args.run,
                    force=args.force)
                print(json.dumps(result, indent=2))
                return
            if args.results_cmd == "report":
                result = results_view.write_archive_sidecars(args.archive)
                print(json.dumps(result, indent=2))
                return
            if args.results_cmd == "prune":
                from .targets import UnifiedWorkspaceManager

                if args.workspace:
                    record = UnifiedWorkspaceManager().records().get(args.workspace)
                    if record is None:
                        raise SystemExit(f"unknown managed workspace or target: {args.workspace}")
                    root = Path(record["data"]) / "warden" / "results"
                else:
                    root = data_root() / "results"
                result = results_view.prune_archives(root, args.keep, dry_run=args.dry_run)
                print(json.dumps(result, indent=2))
                return
            raise SystemExit(f"unknown results action: {args.results_cmd}")
        except (OSError, ValueError) as exc:
            raise SystemExit(f"results failed: {exc}") from exc
    if args.cmd == "results-sessions":
        # data_root comes from the module-level import: a local one here would
        # shadow it for the rest of main() (Cython rejects, Python unbinds).
        from .sessions import list_sessions, read_candidates
        from .targets import UnifiedWorkspaceManager

        if args.workspace:
            record = UnifiedWorkspaceManager().records().get(args.workspace)
            if record is None:
                raise SystemExit(f"unknown managed workspace or target: {args.workspace}")
            root = Path(record["data"]) / "warden" / "results"
        else:
            root = data_root() / "results"
        try:
            if args.file:
                print(json.dumps(read_candidates(root, args.file, args.offset, args.limit), indent=2))
            else:
                print(json.dumps(list_sessions(root), indent=2))
        except (OSError, ValueError) as exc:
            raise SystemExit(f"results-sessions failed: {exc}") from exc
        return
    if args.cmd == "workspaces":
        from .workspaces import WorkspaceManager

        manager = WorkspaceManager()

        async def scenario():
            if args.action == "restore":
                return {"restored": await manager.restore(args.startup_timeout)}
            if args.action == "reconcile":
                return {"reconciled": await manager.reconcile()}
            await manager.reconcile()
            rows = []
            for name in manager.records():
                details = await manager.status(name)
                record = details["record"]
                rows.append({"name": name, "state": details["state"], "pid": record.get("pid"),
                             "error": record.get("error", "")})
            return {"workspaces": rows}

        print(json.dumps(asyncio.run(scenario()), indent=2))
        return
    if args.cmd == "targets":
        from .targets import TargetManager

        manager = TargetManager()

        async def target_scenario():
            if args.action == "restore":
                return {"restored": await manager.restore(args.startup_timeout)}
            if args.action == "reconcile":
                return {"reconciled": await manager.reconcile()}
            return {"targets": await manager.list_targets()}

        try:
            print(json.dumps(asyncio.run(target_scenario()), indent=2))
        except (Rejected, OSError, ValueError) as exc:
            raise SystemExit(f"targets failed: {exc}") from exc
        return
    if args.cmd == "target":
        from .targets import (DEFAULT_WORKFLOW, TargetManager, clamp_pipeline_rates,
                              ensure_rotator_ready, target_pipeline, target_recon_pipeline,
                              target_storage_view)

        try:
            if args.workflow == DEFAULT_WORKFLOW and not args.rotate_ip:
                # Keep the documented recon helper as the default hook for
                # callers and tests that replace it.
                spec = target_recon_pipeline(args.name)
            else:
                spec = target_pipeline(args.name, args.workflow, rotate_ip=args.rotate_ip)
            name = spec["target"]
            if not args.authorized:
                raise Rejected('target scans require explicit authorization (--authorized)')
            manager = TargetManager()

            async def target_scenario():
                record = await manager.ensure(name, authorized=args.authorized,
                                              auto_setup=not args.no_auto_setup,
                                              startup_timeout=args.startup_timeout,
                                              meter_http=args.meter_http)
                clamp_pipeline_rates(spec, record.get('limits'))
                if args.rotate_ip:
                    await ensure_rotator_ready(Path(record["socket"]))
                reply = await request(Path(record["socket"]), {"cmd": "run-pipeline", "spec": spec})
                if not reply.get("ok"):
                    raise Rejected(reply.get("error", "pipeline submission failed"))
                result = reply.get("result") or {}
                saved = await manager.record_scan(name, run=result.get("id"), workflow=args.workflow)
                return {"target": name, "directory": record["directory"],
                        "state": record.get("state"), "pid": record.get("pid"),
                        "workflow": args.workflow,
                        "run": result, "storage": target_storage_view(saved)}

            output = asyncio.run(target_scenario())
        except Rejected as exc:
            raise SystemExit(f"target failed: {exc}") from exc
        except (OSError, ConnectionError, ValueError, TimeoutError) as exc:
            raise SystemExit(f"target failed: {exc}") from exc
        for row in (output.get("run") or {}).get("warnings") or ():
            print(f"warning: stage {row.get('node')} will be skipped: {row.get('reason')}",
                  file=sys.stderr)
        print(json.dumps(output, indent=2))
        return
    if args.cmd == "doctor":
        from .doctor import doctor

        report = doctor(args.kit_root)
        if args.install_missing:
            from .install import ensure_tools, summary

            report["install"] = ensure_tools(
                progress=lambda message: print(message, file=sys.stderr))
            print(summary(report["install"]), file=sys.stderr)
            report["install"]["note"] = ("presence is not compatibility; every adapter "
                                         "still needs its own smoke check")
        print(json.dumps(report, indent=2))
        return
    if args.cmd == "adapters":
        from .adapters.registry import compatibility

        print(json.dumps(compatibility(data_root() / "smoke.json", native_mode=True), indent=2))
        return
    if args.cmd == "plugins":
        from .adapters import plugins
        from .adapters.registry import plugin_report

        if args.init:
            try:
                written = plugins.scaffold()
            except FileExistsError as exc:
                raise SystemExit(f"plugin example already exists: {exc}") from exc
            print(f"wrote {written} (inactive: rename without the leading underscore)",
                  file=sys.stderr)
        print(json.dumps(plugin_report(), indent=2))
        return
    if args.cmd == "scope-import":
        from .scope_import import import_hackerone_scope

        try:
            result = import_hackerone_scope(args.path, args.output)
        except (Rejected, OSError) as exc:
            raise SystemExit(f"scope import failed: {exc}") from exc
        print(json.dumps(result, indent=2))
        return
    if args.cmd == "ingest":
        resource_scope = client_path(str(args.resource_scope)) if args.resource_scope else None
        try:
            if args.output or not args.socket.exists():
                from .core import Controller
                from .daemon import load_scope_file

                controller = Controller(load_scope_file(
                    args.scope, enforce=scope_enforcement(args.scope, args.enforce_scope,
                                                          args.authorized)),
                    True, native_mode=True)
                result = controller.ingest(args.path, args.format, resource_scope)
                if args.output:
                    result["export"] = controller.export(args.output, "ndjson")
                else:
                    result["candidates"] = list(controller.candidates)
            else:
                reply = asyncio.run(request(args.socket, {"cmd": "ingest", "path": client_path(args.path),
                                                          "format": args.format,
                                                          "resource_scope": resource_scope}))
                if not reply.get("ok"):
                    raise Rejected(reply.get("error", "daemon rejected report import"))
                result = reply["result"]
        except (Rejected, ConnectionError, OSError) as exc:
            raise SystemExit(f"ingest failed: {exc}") from exc
        print(json.dumps(result, indent=2))
        return
    if args.cmd == "tools":
        from .catalog import inventory
        print(json.dumps(inventory(native_mode=True), indent=2))
        return
    if args.cmd == "trickest-sync":
        from .trickest_sources import sync_sources

        print(json.dumps(asyncio.run(sync_sources(args.root)), indent=2))
        return
    if args.cmd == "trickest-binding":
        from .trickest_hosted import load_binding

        loaded = load_binding(args.path, enforce_review=False)
        print(json.dumps({"reference": loaded.reference, "target_input": loaded.target_input,
                          "output_nodes": loaded.output_nodes, "machines": loaded.machines,
                          "fleet": loaded.fleet, "accepts_list": loaded.accepts_list,
                          "non_recursive_asserted": True}, indent=2))
        return
    if args.cmd == "tui":
        from .targets import UnifiedWorkspaceManager
        from .tui import WardenApp
        from .tui_profiles import load_profiles

        try:
            profiles = load_profiles(args.socket, args.profiles, restore=args.restore_profiles,
                                     manager=UnifiedWorkspaceManager())
        except (OSError, ValueError) as exc:
            raise SystemExit(f'TUI profile setup failed: {exc}') from exc
        socket = args.socket.expanduser().resolve()
        if profiles and socket not in profiles.values():
            socket = next(iter(profiles.values()))
        WardenApp(socket, profiles).run()
        return
    if args.cmd == "xss":
        # A short entry point for the one question "is this page XSS-vulnerable?".
        # The tool itself finds the GET parameters and the POST form fields.
        options = {"timeout": args.timeout}
        for key in ("params", "max_params", "max_payloads", "request_timeout", "proxy", "rate"):
            value = getattr(args, key)
            if value is not None:
                options[key] = value
        for key in ("stop_after_first", "skip_forms", "insecure"):
            if getattr(args, key):
                options[key] = True
        submitted = asyncio.run(request(args.socket, {"cmd": "run", "tool": "xss-chrome",
                                                    "target": args.target, "options": options}))
        if not submitted.get("ok"):
            print(json.dumps(submitted, indent=2))
            raise SystemExit(1)
        job_id = submitted["result"]["id"]
        print(f"warden: job {job_id} submitted; waiting for the scan to finish",
              file=sys.stderr, flush=True)
        job = follow_job(args.socket, job_id, args.timeout)
        if job is None:
            print(json.dumps(submitted["result"], indent=2))
            raise SystemExit(1)
        confirmed = []
        # A confirmed candidate can reach the store a moment after the job
        # state flips to succeeded, so give the log a short grace period.
        deadline = time.monotonic() + 5
        while True:
            reply = asyncio.run(request(args.socket, {"cmd": "candidates", "job": job_id,
                                                      "limit": 200}))
            if not reply.get("ok"):
                print("warden: could not read candidates: "
                      f"{reply.get('error', 'candidates failed')}", file=sys.stderr, flush=True)
                break
            rows = (reply.get("result") or {}).get("rows") or []
            confirmed = []
            for row in rows:
                record = row.get("raw")
                if isinstance(record, str):
                    try:
                        record = json.loads(record)
                    except ValueError:
                        record = None
                if isinstance(record, dict) and record.get("confidence") == "confirmed":
                    confirmed.append(record)
            if confirmed or rows or time.monotonic() >= deadline:
                break
            time.sleep(0.5)
        for record in confirmed:
            print(json.dumps(record, separators=(",", ":")), flush=True)
        print(f"warden: job {job_id} {job.get('state')}; {len(confirmed)} confirmed finding(s)",
              file=sys.stderr, flush=True)
        if job.get("reason"):
            print(f"warden: reason: {job['reason']}", file=sys.stderr, flush=True)
        raise SystemExit(0 if job.get("state") == "succeeded" else 1)
    # The parser spells this one with a hyphen before the noun; the IPC command
    # has always been session-import. Sending the parser name made the daemon
    # answer "unknown command" for the documented escape hatch.
    data = {"cmd": "session-import" if args.cmd == "import-session" else args.cmd}
    if args.cmd == "run":
        options = {"timeout": args.timeout}
        if args.stall_timeout is not None:
            options["stall_timeout"] = args.stall_timeout
        if args.attempt_timeout is not None:
            options["attempt_timeout"] = args.attempt_timeout
        if args.native_args is not None:
            options['native_args'] = args.native_args
        for key in ("wordlist", "resolvers", "trusted_resolvers", "templates", "ports", "proxy", "upstream_ca", "rotation", "profile", "verb", "threads", "rate", "fingerprints", "scheme", 'fuzz_url', 'request_body', 'headers', 'exact_args', 'dmarc_db', 'openintel_db'):
            value = getattr(args, key)
            if value is not None:
                options[key] = value
        if args.unsafe_verb_approved:
            options["unsafe_verb_approved"] = True
        if args.sensitive_approved:
            options["sensitive_approved"] = True
        if args.templates_approved:
            options["templates_approved"] = True
        if args.capture_evidence:
            options["capture_evidence"] = True
        if args.trusted_only:
            options["trusted_only"] = True
        for key in ('recursion', 'recursion_depth', 'recursion_strategy', 'depth', 'js_crawl', 'scan_type', 'timing', 'severity', 'tags'):
            if getattr(args, key) is not None:
                options[key] = getattr(args, key)
        options.update(native_option_values(args))
        data.update(tool=args.tool, target=args.target,
                    options=resolve_tool_files(expand_native_options(args.tool, options)))
        if args.preview:
            data["cmd"] = "prepare-run"
    elif args.cmd == "readiness":
        if args.tool:
            data["tool"] = args.tool
    elif args.cmd == "evidence-list":
        data.update(job=args.job)
    elif args.cmd == "evidence-get":
        data.update(id=args.id)
    elif args.cmd == "candidate-evidence":
        data.update(index=args.index, id=args.id)
    elif args.cmd == "run-source":
        data.update(tool=args.tool, path=client_path(args.path), source_root=client_path(args.source_root),
                    timeout=args.timeout)
    elif args.cmd == "run-urls":
        from .config.url_inputs import read_urls
        try:
            values = read_urls(str(args.file))
        except Rejected as exc:
            raise SystemExit(str(exc)) from exc
        data.update(tool=args.tool, urls=values, options={"rate": args.rate, "timeout": args.timeout})
    elif args.cmd == "attach-bbot":
        data.update(path=client_path(args.path), target=args.target)
    elif args.cmd == "attach":
        data.update(tool=args.tool, path=client_path(args.path), target=args.target)
    elif args.cmd == "launch-bbot":
        data.update(target=args.target, timeout=args.timeout,
                    profile=args.profile, rate=args.rate,
                    keep_raw=args.keep_raw, skip_keyless=args.skip_keyless)
    elif args.cmd == "run-trickest":
        data.update(binding=client_path(args.binding), seeds=args.seed,
                    cloud_approved=args.cloud_approved,
                    client_signoff=args.client_signoff, timeout=args.timeout)
    elif args.cmd == "trickest-inspect":
        data.update(workflow=args.workflow, space=args.space,
                    project=args.project, url=args.url)
    elif args.cmd == "smoke":
        options = {"timeout": args.timeout}
        if args.native_args is not None:
            options['native_args'] = args.native_args
        for key in ("wordlist", "resolvers", "trusted_resolvers", "templates", "ports", "rate", "threads", "proxy", "upstream_ca", "fingerprints", "scheme", "dmarc_db", "openintel_db"):
            value = getattr(args, key)
            if value is not None:
                options[key] = value
        if args.templates_approved:
            options["templates_approved"] = True
        if args.trusted_only:
            options["trusted_only"] = True
        for key in ('recursion', 'recursion_depth', 'recursion_strategy', 'depth', 'js_crawl', 'scan_type', 'timing', 'severity', 'tags'):
            if getattr(args, key) is not None:
                options[key] = getattr(args, key)
        options.update(native_option_values(args))
        data.update(tool=args.tool, target=args.target, expected=args.expected,
                    options=resolve_tool_files(expand_native_options(args.tool, options)))
    elif args.cmd == "candidate-burp":
        data.update(index=args.index, approved=args.approved)
    elif args.cmd in ("kill", "why", "fix"):
        data["job"] = args.job
    elif args.cmd == "parallel":
        data.update(value=args.value, host_parallel=args.host_parallel)
    elif args.cmd == "save":
        data.update(path=client_path(args.path), force=args.force)
    elif args.cmd == "restore":
        data.update(path=client_path(args.path), dry_run=args.dry_run)
    elif args.cmd == "import-session":
        data.update(path=client_path(args.path))
    elif args.cmd == "export":
        data.update(path=client_path(args.path), format=args.format, kind=args.kind,
                    params_only=args.params_only, job=args.job)
        if args.run:
            data['run'] = args.run
    elif args.cmd == "events":
        data["limit"] = args.limit
        if args.after is not None:
            data["after"] = args.after
    elif args.cmd == "jobs":
        data.update(limit=args.limit, offset=args.offset, state=args.state,
                    active_first=args.active_first, archived=args.archived)
        if args.file:
            data['file'] = args.file
    elif args.cmd == "candidates":
        data.update(offset=args.offset, limit=args.limit, kind=args.kind,
                    params_only=args.params_only, job=args.job)
        if args.run:
            data['run'] = args.run
    elif args.cmd == 'diff':
        data.update(path=client_path(args.snapshot), kind=args.kind, limit=args.limit)
        if args.against:
            data['against'] = client_path(args.against)
    elif args.cmd == 'run-results':
        data.update(run=args.run, offset=args.offset, limit=args.limit)
        if args.params_only is not None:
            data['params_only'] = args.params_only
    elif args.cmd in {"candidate-handoff", "candidate-get"}:
        data["index"] = args.index
    elif args.cmd == "candidate-verify":
        data.update(index=args.index, proof=args.proof or input("Proof reference: "))
    elif args.cmd == "candidate-triage":
        data.update(index=args.index, state=args.state, note=args.note,
                    reviewer=args.reviewer)
    elif args.cmd == "finding-groups":
        data.update(state=args.state, limit=args.limit)
    elif args.cmd == "tracking":
        data.update(limit=args.limit, shared_only=args.shared_only)
    elif args.cmd == "coverage":
        data["target"] = args.target
    elif args.cmd == "coverage-mark":
        data.update(target=args.target, number=args.number, status=args.status, note=args.note)
    elif args.cmd in {"harness", 'harness-job'}:
        target_dir = (client_path(args.target_dir) if args.target_dir and
                      args.action in {"status", "vuln-report"} else args.target_dir)
        data.update(action=args.action, target_dir=target_dir)
    elif args.cmd in {'harness-plan', 'harness-run'}:
        data.update(name=args.name, target=args.target, tools=args.tools, max_hosts=args.max_hosts)
        if args.spec:
            data['options'] = resolve_stage_files(read_json(args.spec), args.spec.absolute().parent)
    elif args.cmd == 'workflow-inspect':
        data['path'] = client_path(str(args.path))
        if args.nodes_path is not None:
            data['nodes_path'] = args.nodes_path.split('.') if args.nodes_path else []
    elif args.cmd in {'workflow-import', 'workflow-run'}:
        data.update(path=client_path(str(args.path)), binding=client_path(str(args.binding)), target=args.target)
    elif args.cmd == "monitor-start":
        options = {}
        if args.native_args is not None:
            options['native_args'] = args.native_args
        for key in ("wordlist", "templates", "ports", "proxy", "profile", "verb", "rate"):
            value = getattr(args, key)
            if value is not None:
                options[key] = value
        options.update(native_option_values(args))
        data.update(tool=args.tool, target=args.target, interval=args.interval,
                    options=resolve_tool_files(expand_native_options(args.tool, options)))
    elif args.cmd == "monitor-stop":
        data["monitor"] = args.monitor
    elif args.cmd == "pipeline-schedule":
        from .config.inputs import read_document

        try:
            data['spec'] = read_document(args.spec)
        except (OSError, ValueError) as error:
            raise SystemExit(f'invalid pipeline file: {error}') from error
        if isinstance(data['spec'], dict) and isinstance(data['spec'].get('nodes'), list):
            for node in data['spec'].get('nodes', []):
                if isinstance(node, dict) and isinstance(node.get('options'), dict):
                    resolve_tool_files(node['options'], args.spec.absolute().parent)
        data.update(interval=args.interval, name=args.name)
    elif args.cmd == "pipeline-unschedule":
        data["schedule"] = args.schedule
    elif args.cmd == "run-dag":
        try:
            data["nodes"] = read_json(args.spec)
            if isinstance(data["nodes"], list):
                for node in data["nodes"]:
                    if isinstance(node, dict) and isinstance(node.get("options"), dict):
                        resolve_tool_files(node["options"], args.spec.absolute().parent)
        except (OSError, ValueError) as exc:
            raise SystemExit(f"invalid DAG file: {exc}") from exc
    elif args.cmd in {'run-pipeline', 'pipeline-preview'}:
        from .config.inputs import read_document

        try:
            data['spec'] = read_document(args.spec)
        except (OSError, ValueError) as error:
            raise SystemExit(f'invalid pipeline file: {error}') from error
        if isinstance(data['spec'], dict) and isinstance(data['spec'].get('nodes'), list):
            for node in data['spec'].get('nodes', []):
                if isinstance(node, dict) and isinstance(node.get('options'), dict):
                    resolve_tool_files(node['options'], args.spec.absolute().parent)
        if args.cmd == 'run-pipeline' and getattr(args, 'confirm_repairs', False) and isinstance(data.get('spec'), dict):
            data['spec']['confirm_attack_repairs'] = True
    elif args.cmd == "run-recipe":
        data.update(name=args.name, target=args.target, max_hosts=args.max_hosts,
                    tools=args.tools, timeout=args.timeout)
        if args.spec:
            try:
                data["options"] = read_json(args.spec)
                resolve_stage_files(data["options"], args.spec.absolute().parent)
            except (OSError, ValueError) as exc:
                raise SystemExit(f"invalid recipe options file: {exc}") from exc
        if args.rate is not None:
            # A recipe is a sequence of tool stages, so --rate applies to every
            # stage that can take one instead of being rejected by the parser.
            from .config.recipes import RECIPES

            options = data.setdefault("options", {})
            if args.name in RECIPES:
                targets = RECIPES[args.name].stages
            else:
                targets = tuple(args.tools or ())
            for stage in targets:
                if isinstance(options.get(stage), dict) or stage not in options:
                    options.setdefault(stage, {}).setdefault("rate", args.rate)
    elif args.cmd in {"run-stop", "run-get", 'run-progress'}:
        data["run"] = args.run
    elif args.cmd == "resume-plan":
        data.update(run=args.run, fresh_budget=args.fresh_budget,
                    retry_failed=args.retry_failed, timeout=args.timeout)
    elif args.cmd == "resume-run":
        data.update(run=args.run, fresh_budget=args.fresh_budget,
                    timeout=args.timeout)
    elif args.cmd == "wordlists":
        data.update(search=args.search, limit=args.limit)
    elif args.cmd == "notify-enable":
        data.update(config=client_path(args.config), provider=args.provider,
                    external_approved=args.external_approved)
    elif args.cmd == "key-set":
        data.update(name=args.name, value=getpass.getpass(f"{args.name}: "))
    elif args.cmd == "key-remove":
        data["name"] = args.name
    elif args.cmd == "profile-add":
        data.update(name=args.name, headers_file=client_path(args.headers_file))
    elif args.cmd == "profile-remove":
        data["name"] = args.name
    elif args.cmd == "profile-diff":
        data.update(target=args.target, tool=args.tool, left=args.left, right=args.right)
    try:
        result = asyncio.run(request(args.socket, data))
    except (ConnectionError, OSError) as exc:
        raise SystemExit(f"daemon unavailable: {daemon_unavailable(args.socket, exc)}") from exc
    if result.get("ok") and args.cmd in {"run-pipeline", "run-dag"}:
        # A stage whose tool cannot launch is known before the run starts. Say
        # it on stderr so an operator sees the gap without reading the report
        # below: a whole urlfinder stage once died this way, 100 jobs at a time.
        run = result.get("result") if isinstance(result.get("result"), dict) else {}
        for row in run.get("warnings") or ():
            print(f"warning: stage {row.get('node')} will be skipped: {row.get('reason')}",
                  file=sys.stderr)
    if (args.cmd == "run-recipe" and result.get("ok") and not args.no_wait
            and isinstance(result.get("result"), dict)
            and isinstance(result["result"].get("id"), str)):
        result = follow_run(args.socket, result, args.timeout)
    print(json.dumps(result, indent=2))
    if not result.get("ok"):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
