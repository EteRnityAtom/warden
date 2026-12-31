"""Line-delimited JSON IPC over a local UNIX socket."""
from __future__ import annotations

import asyncio
import errno
import json
import os
import signal
import socket as socket_module
import stat
import uuid
from pathlib import Path

from .core import Controller, Rejected, Scope
from .environment import checklist_index as bundled_checklist_index
from .environment import data_root, ensure_data_layout, kit_root as default_kit_root
from .harness import HarnessReader
from .wordlists import list_wordlists

# Linux stores a UNIX socket path in a 108-byte sun_path array including the
# terminator, so 107 bytes is the longest path the kernel will bind. The default
# socket follows XDG_DATA_HOME, which makes that ceiling reachable.
UNIX_SOCKET_PATH_LIMIT = 107

# Public IPC contract. Tests compare this set with the actual dispatcher branches
# so a newly added command cannot silently drift from either client metadata.
COMMANDS = frozenset({
    'attach', 'attach-bbot', 'burp-inspect', 'candidate-burp', 'candidate-evidence',
    'candidate-get', 'candidate-handoff', 'candidate-triage', 'candidate-verify', 'candidates',
    'coverage', 'coverage-mark', 'db', 'db-clear', 'db-prune', 'diff', 'events',
    'evidence-get', 'evidence-list',
    'export', 'finding-groups', 'fix', 'harness', 'harness-job', 'harness-plan', 'harness-run',
    'health', 'ingest', 'iprotator', 'iprotator-refresh', 'iprotator-start',
    'iprotator-stop', 'jobs', 'key-list', 'key-remove', 'key-set', 'kill',
    'bbot-raw-prune', 'launch-bbot', 'monitor-start', 'monitor-stop', 'monitors', 'notify-disable',
    'osint', 'osint-clear', 'osint-scan', 'osint-start', 'osint-stop',
    'notify-enable', 'notify-status', 'parallel', 'pause', 'pipeline-preview',
    'checkpoint-run-delete', 'checkpoint-runs', 'pipeline-schedule', 'pipeline-schedules', 'pipeline-unschedule',
    'prepare-run', 'profile-add', 'profile-diff', 'profile-list', 'profile-remove',
    'readiness', 'recipes', 'restore', 'resume', 'resume-plan', 'resume-run', 'run', 'run-dag', 'run-get', 'run-pipeline',
    'session-import',
    'run-progress', 'run-recipe', 'run-results', 'run-source', 'run-stop',
    'run-trickest', 'run-urls', 'runs', 'save', 'smoke', 'status', 'stop-jobs', 'surface',
    'tool-install',
    'tool-list', 'tool-output', 'tool-reload', 'tool-remove', 'tool-save', 'tool-schema',
    'tracking',
    'trickest-inspect', 'why', 'wordlists', 'workflow-import', 'workflow-inspect',
    'workflow-run', 'workspace-prepare-stop',
})

# Keep checkpoint maintenance off the request path while still bounding the
# durable store on a long-running daemon.  Startup also prunes immediately.
CHECKPOINT_PRUNE_INTERVAL_SECONDS = 60 * 60


async def run_service(*args, **kwargs):
    """Translate service-manager SIGTERM into orderly async cleanup."""
    loop = asyncio.get_running_loop()
    task = asyncio.current_task()
    previous = signal.getsignal(signal.SIGTERM)

    def cancel_once():
        if not task.done() and not task.cancelling():
            task.cancel()

    loop.add_signal_handler(signal.SIGTERM, cancel_once)
    try:
        await serve(*args, **kwargs)
    except asyncio.CancelledError:
        pass
    finally:
        loop.remove_signal_handler(signal.SIGTERM)
        signal.signal(signal.SIGTERM, previous)


def load_scope_file(path: Path | None, enforce: bool = True) -> Scope:
    from .config.inputs import read_text

    return Scope(read_text(path).splitlines() if path is not None else [], enforce=enforce)


def _resume_marker(candidate_path: Path) -> Path:
    return Path(str(candidate_path) + ".resume.json")


def _read_resume_marker(candidate_path: Path) -> dict | None:
    """Return the archive a previous import asked us to keep across restarts."""
    try:
        data = json.loads(_resume_marker(candidate_path).read_text())
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("archive"), str):
        return None
    return data if data["archive"].strip() else None


CANDIDATE_ROTATION_SUFFIXES = ("", "-wal", "-shm")


def _rotate_candidates(candidate_path: Path) -> Path | None:
    """Rename the last session's candidate log aside instead of deleting it.

    The log and its WAL companions move together, so the rotated file still
    opens with the commits that were only in the WAL. The previous rotation is
    replaced, which bounds the cost at one extra copy of the largest log.
    """
    previous = candidate_path.with_name(candidate_path.name + ".previous")
    for suffix in CANDIDATE_ROTATION_SUFFIXES:
        try:
            Path(str(previous) + suffix).unlink()
        except FileNotFoundError:
            pass
    kept = False
    for suffix in CANDIDATE_ROTATION_SUFFIXES:
        source = Path(str(candidate_path) + suffix)
        try:
            os.replace(source, Path(str(previous) + suffix))
        except FileNotFoundError:
            continue
        kept = kept or suffix == ""
    return previous if kept else None


def _clean_marker(candidate_path: Path) -> Path:
    """Present only when the previous daemon reached an orderly shutdown."""
    return Path(str(candidate_path) + ".clean.json")


def _write_resume_marker(candidate_path: Path, archive_path: str) -> None:
    path = _resume_marker(candidate_path)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps({"archive": archive_path}))
    tmp.replace(path)


def _socket_accepts(path: Path) -> bool:
    """True when something is accepting connections on this UNIX socket path."""
    probe = socket_module.socket(socket_module.AF_UNIX, socket_module.SOCK_STREAM)
    probe.settimeout(2.0)
    try:
        probe.connect(str(path))
    except OSError:
        return False
    finally:
        probe.close()
    return True


def socket_path_problem(path: Path) -> str | None:
    """Why the kernel cannot bind this UNIX socket path, else None.

    The default socket follows ``XDG_DATA_HOME``, so a deep data root can exceed
    ``sun_path``. Without this check the daemon fails at ``bind`` and the client
    at connect with a bare ``OSError: AF_UNIX path too long``, which says nothing
    about the socket path or the data root that produced it.
    """
    size = len(os.fsencode(path))
    if size <= UNIX_SOCKET_PATH_LIMIT:
        return None
    return (f"socket path is {size} bytes, over the {UNIX_SOCKET_PATH_LIMIT}-byte UNIX socket "
            f"limit: {path}; choose a shorter socket path or data root")


def _claim_socket(path: Path) -> tuple[socket_module.socket, tuple[int, int]]:
    """Bind the daemon socket path, replacing only a provably stale socket.

    Startup used to connect-probe the path and unlink it on refusal, so a second
    daemon could bind between the probe and the unlink and have its live
    listener deleted. Ownership now comes from the bind itself: a path is only
    removed after a bind failed, the path is still a socket, and nothing accepts
    on it. A lock file serialises that probe/unlink/bind sequence between
    Warden daemons, and the returned inode identity lets shutdown prove the path
    is still this daemon's own before removing it.
    """
    import fcntl

    lock_fd = os.open(str(path) + ".lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        for _attempt in range(4):
            bound = socket_module.socket(socket_module.AF_UNIX, socket_module.SOCK_STREAM)
            try:
                bound.bind(str(path))
            except OSError as exc:
                bound.close()
                if exc.errno not in (errno.EADDRINUSE, errno.EEXIST):
                    raise
            else:
                # The path's own filesystem inode is what shutdown compares
                # with os.lstat(path). fstat on an AF_UNIX fd reports the
                # sockfs inode, which never matches the path on Linux.
                info = os.lstat(path)
                return bound, (info.st_dev, info.st_ino)
            try:
                existing = os.lstat(path)
            except FileNotFoundError:
                continue
            if not stat.S_ISSOCK(existing.st_mode):
                raise Rejected(f"daemon socket path exists and is not a socket: {path}")
            if _socket_accepts(path):
                raise Rejected("daemon already running on this socket")
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
        raise Rejected("daemon socket is held by another process")
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)


def remove_stale_socket(path: Path) -> bool:
    """Unlink a socket file that nothing accepts on, else leave it alone.

    A daemon that died without unlinking its socket leaves the file behind, and
    every later CLI command then reports a dead daemon until someone removes
    it. The CLI calls this on a refused connection so the next ``daemon`` start
    is clean. Only a socket path with no listener is removed: the daemon's own
    ``.lock`` file is taken first, so a start that already holds it (and has
    bound the path but not yet accepted) is never pulled out from under it.
    """
    import fcntl

    lock_fd = None
    try:
        try:
            lock_fd = os.open(str(path) + ".lock", os.O_RDWR | os.O_CREAT, 0o600)
        except OSError:
            # No lock means no proof that the socket is safe to remove. The
            # caller is already reporting a dead daemon, so a removal failure
            # must not replace that report with a traceback.
            return False
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return False  # a daemon is starting on this path right now
        try:
            current = os.lstat(path)
        except OSError:
            return False  # already gone, so there is nothing to remove
        if not stat.S_ISSOCK(current.st_mode):
            return False
        if _socket_accepts(path):
            return False
        try:
            os.unlink(path)
        except OSError:
            return False
        return True
    finally:
        if lock_fd is not None:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            except OSError:
                pass
            os.close(lock_fd)


async def serve(socket: Path, scope_file: Path, authorized: bool, parallel: int, rate: int,
                host_parallel: int = 0, max_candidates: int | None = None,
                checklist_index: Path | None = None,
                kit_root: Path | None = None,
                host_rate_cap: int | None = None,
                startup: dict | None = None, journal: Path | None = None,
                *, native_mode=False, enforce_scope=True, meter_http=False,
                results_db: Path | None = None, checkpoints: Path | None = None,
                max_output_lines: int | None = None, resume_import: bool = True,
                reset_candidates: bool = False, auto_prune_dead: bool = False,
                persistent_session: bool = False, max_attempts: int = 3,
                backoff_base: float = 1.0):
    os.umask(0o077)
    if type(persistent_session) is not bool:
        raise Rejected('persistent_session must be a boolean')
    problem = socket_path_problem(socket)
    if problem:
        raise Rejected(problem)
    if results_db is not None:
        ensure_data_layout()
    checklist_index = checklist_index or bundled_checklist_index()
    kit_root = kit_root or default_kit_root()
    scope = await asyncio.to_thread(load_scope_file, scope_file, enforce_scope)
    # Check the socket before touching candidates.sqlite. A second daemon
    # pointed at a live socket must not unlink the first daemon's result log.
    socket.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    parent = socket.parent.stat()
    if parent.st_uid != os.getuid() or stat.S_IMODE(parent.st_mode) & 0o077:
        raise Rejected("socket directory must be owned by this user and private")
    # Refuse before touching this session's candidate log when a daemon is
    # already live. Nothing is unlinked here: only _claim_socket removes a
    # path, and only at bind time once the path is provably stale.
    if socket.exists() and _socket_accepts(socket):
        raise Rejected("daemon already running on this socket")
    checkpoint_store = None
    if checkpoints is not None:
        from .store.checkpoints import CheckpointStore

        checkpoint_store = CheckpointStore(checkpoints)
        checkpoint_store.open()
        checkpoint_store.claim_owner()
    from .store.candidates import CandidateStore

    candidate_path = Path(os.environ.get("WARDEN_CANDIDATE_DB")
                          or (Path(socket).parent / "candidates.sqlite")).expanduser()
    candidate_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    # A daemon start is a new live session unless a session import asked for
    # its candidate log to survive restarts. After an orderly stop the last log
    # is rotated aside (never deleted); only --reset-candidates deletes it.
    # After a hard kill the log is adopted, so a workspace brought back by
    # `warden workspaces restore` still holds the candidates it collected.
    clean_shutdown = _clean_marker(candidate_path).is_file()
    resume = _read_resume_marker(candidate_path) if resume_import else None
    resume_state = {"active": resume is not None}
    if resume is None:
        if reset_candidates:
            for suffix in ("", "-wal", "-shm"):
                Path(str(candidate_path) + suffix).unlink(missing_ok=True)
        elif clean_shutdown and not persistent_session:
            _rotate_candidates(candidate_path)
        _clean_marker(candidate_path).unlink(missing_ok=True)
        _resume_marker(candidate_path).unlink(missing_ok=True)
    candidate_store = CandidateStore(candidate_path)
    controller = Controller(scope, authorized, parallel, rate, host_parallel, max_candidates,
                            checklist_index=checklist_index, host_rate_cap=host_rate_cap, journal=journal,
                            native_mode=native_mode, meter_http=meter_http,
                            checkpoint_store=checkpoint_store, max_output_lines=max_output_lines,
                            candidate_store=candidate_store,
                            auto_prune_dead=auto_prune_dead,
                            max_attempts=max_attempts, backoff_base=backoff_base)
    controller.event("meter_configuration",
                     enabled=controller.default_meter_http,
                     mode=("shared-meter" if controller.default_meter_http
                           else "native-direct"),
                     rate_cap=controller.rate_cap,
                     host_rate_cap=controller.host_rate_cap)
    if resume is not None:
        # OSINT lives in memory only; reload it from the same archive while the
        # candidate log is kept on disk.
        try:
            from .store import archive as archived_session

            resolved = await asyncio.to_thread(archived_session.open_archive, resume["archive"])
            records = await asyncio.to_thread(archived_session.read_osint, resolved, scope)
            hosts = await asyncio.to_thread(archived_session.read_osint_hosts, resolved, scope)
            controller.osint.restore(records, hosts=hosts)
            controller.event("session_resumed", archive=str(resolved),
                             candidates=len(controller.candidates),
                             osint=len(controller.osint.records),
                             osint_hosts=len(hosts))
        except Exception as exc:  # noqa: BLE001 - resume must not stop the daemon
            controller.event("session_resume_failed", archive=resume["archive"],
                             error=f"{type(exc).__name__}: {exc}"[:300])
    if checkpoint_store is not None:
        async def prune_checkpoints(trigger: str) -> None:
            try:
                removed = await asyncio.to_thread(checkpoint_store.prune)
            except Exception as exc:  # noqa: BLE001 - maintenance must not stop the daemon
                controller.event("checkpoint_error", action="prune", trigger=trigger,
                                 error=f"{type(exc).__name__}: {exc}"[:300])
                return
            if removed:
                controller.event("checkpoint_pruned", trigger=trigger, runs=removed)

        from .resume import reconcile_orphans

        try:
            reconciled = await asyncio.to_thread(reconcile_orphans, checkpoint_store)
            if reconciled.get("actions"):
                controller.event("checkpoint_reconciled", actions=len(reconciled["actions"]),
                                 runs=reconciled.get("runs", []))
            for run in checkpoint_store.list_runs(states={"running"}):
                checkpoint_store.mark_run_state(
                    run["run_id"], "interrupted", reason="daemon restarted")
        except Exception as exc:  # noqa: BLE001 - report startup reconciliation failure
            controller.event("checkpoint_error", action="startup",
                             error=f"{type(exc).__name__}: {exc}"[:300])
        await prune_checkpoints("startup")
    checkpoint_task = None
    if checkpoint_store is not None:
        prune_interval = max(0.05, float(CHECKPOINT_PRUNE_INTERVAL_SECONDS))

        async def checkpoint_heartbeat():
            loop = asyncio.get_running_loop()
            next_prune = loop.time() + prune_interval
            while True:
                await asyncio.sleep(2)
                try:
                    await asyncio.to_thread(checkpoint_store.heartbeat)
                except Exception as exc:  # noqa: BLE001 - lease loss is reported
                    controller.event("checkpoint_error", action="heartbeat",
                                     error=f"{type(exc).__name__}: {exc}"[:300])
                    return
                if loop.time() >= next_prune:
                    await prune_checkpoints("periodic")
                    next_prune = loop.time() + prune_interval

        checkpoint_task = asyncio.create_task(checkpoint_heartbeat())
    if results_db is not None:
        destination = Path(results_db)
        had_database = destination.exists() or destination.is_symlink()
        previous_archive = None
        if destination.is_symlink():
            error = "results database path must not be a symlink"
            controller.results_db_status.update(enabled=True, path=str(destination),
                                                state="error", error=error)
            controller.event("results_db_error", error=error)
        else:
            archive_error = None
            if destination.is_file():
                # Every start rotates an existing current.sqlite, whether the
                # previous stop was clean or not, so a new session can never
                # overwrite the previous database.
                try:
                    from .environment import archive_previous_results

                    previous_archive = archive_previous_results(destination)
                except OSError as exc:
                    archive_error = str(exc)[:300]
                    controller.event("results_db_archive_error", error=archive_error)
            if archive_error is not None:
                controller.results_db_status.update(
                    enabled=True, path=str(destination), state="error",
                    error="previous results archive could not be rotated; database left untouched")
            else:
                try:
                    controller.start_results_archive(destination)
                except Exception as exc:  # noqa: BLE001 - archive failure is reported, not fatal
                    controller.results_db_status.update(enabled=True, path=str(destination),
                                                        state="error", error=str(exc)[:400])
                    controller.event("results_db_error", error=str(exc)[:400])
        if (destination.name == "current.sqlite" and resume is None
                and resume_import and not controller.candidates
                and not destination.is_symlink()
                and (previous_archive is not None or not had_database)):
            # Every startup finds this folder's latest completed session without
            # a manual import. Never import an older archive over a database that
            # was already present but could not be rotated. --fresh disables this
            # path; archived files stay in results/archive/ untouched.
            try:
                from .sessions import latest_archive

                source = previous_archive or await asyncio.to_thread(
                    latest_archive, destination.parent)
                if source is not None and Path(source).is_file():
                    restored = await controller.session_import(str(source))
                    controller.event("session_restored", archive=restored["path"],
                                     candidates=restored["candidates"],
                                     osint=restored["osint"],
                                     osint_hosts=restored["osint_hosts"])
            except Exception as exc:  # noqa: BLE001 - restore must not stop the daemon
                controller.event("session_restore_failed",
                                 error=f"{type(exc).__name__}: {exc}"[:300])
    # Tool availability at startup; a degraded environment is reported, never fatal.
    controller.environment = startup or {}
    instance_id = uuid.uuid4().hex
    harness = HarnessReader(scope, kit_root)

    handlers: set[asyncio.Task] = set()

    async def handle(reader, writer):
        handlers.add(asyncio.current_task())
        try:
            await dispatch(reader, writer)
        finally:
            handlers.discard(asyncio.current_task())
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    async def dispatch(reader, writer):
        try:
            line = await asyncio.wait_for(reader.readline(), 10)
            request = json.loads(line)
            if not isinstance(request, dict) or not isinstance(request.get("cmd"), str):
                raise Rejected("IPC request must be an object with a text cmd")
            cmd = request.get("cmd")
            if cmd not in COMMANDS:
                raise Rejected('unknown command')
            if request.get('expected_instance') is not None and request['expected_instance'] != instance_id:
                raise Rejected('daemon instance changed; refresh the selected workspace before controlling jobs')
            if controller.closing and cmd not in {
                    'status', 'jobs', 'why', 'events', 'candidates', 'surface', 'candidate-get', 'candidate-handoff',
                    'evidence-list', 'evidence-get', 'tool-output', 'tool-list', 'tool-schema', 'save', 'export', 'workspace-prepare-stop', 'key-list',
                    'profile-list', 'coverage', 'health', 'monitors', 'pipeline-schedules', 'runs', 'run-get', 'run-results', 'readiness', 'pipeline-preview', 'run-progress', 'resume-plan', 'checkpoint-runs', 'diff', 'finding-groups', 'tracking'}:
                raise Rejected('workspace is stopping; only inspection and saving are available')
            if cmd == 'tool-reload':
                from .adapters.registry import read_custom, reload_custom

                incoming = await asyncio.to_thread(read_custom)
                result = reload_custom(incoming)
            elif cmd == 'tool-save':
                from .adapters.registry import reload_custom
                from .custom_tools import save as save_definition

                overwrite = request.get('overwrite', False)
                if type(overwrite) is not bool:
                    raise Rejected('overwrite must be true or false')
                definition = request.get('definition')
                if not isinstance(definition, dict):
                    raise Rejected('definition must be a custom-tool object')
                path = await asyncio.to_thread(save_definition, definition, overwrite=overwrite)
                result = {'path': str(path), 'reload': reload_custom()}
            elif cmd == 'tool-install':
                from .adapters import registry
                from .custom_tool_setup import install

                adapter = registry.get(request.get('name', ''))
                if adapter is None or not hasattr(adapter, 'definition'):
                    raise Rejected('unknown custom tool')
                result = await install(adapter.definition)
            elif cmd == 'tool-remove':
                from .adapters import registry
                from .custom_tools import directory as custom_directory

                adapter = registry.get(request.get('name', ''))
                path = getattr(adapter, 'definition_path', None)
                if path is None:
                    raise Rejected('unknown custom tool')
                if path.parent != custom_directory().absolute():
                    raise Rejected('remove the shared definition from its owning custom-tools directory')
                path.unlink()
                registry.reload_custom()
                result = {'removed': request['name'], 'reload': registry.custom_report()}
            elif cmd == 'tool-list':
                from .adapters.registry import custom_report

                result = {'tools': custom_report()}
            elif cmd == 'tool-schema':
                from dataclasses import asdict

                from .adapters.registry import get
                from .tool_options import tool_schema

                name = request.get('tool')
                if not isinstance(name, str):
                    raise Rejected('tool must be a name')
                adapter = get(name)
                if adapter is None:
                    raise Rejected('unknown tool')
                from .inputs import default_input
                from .prefix_flags import (DIRECTORY_BRUTEFORCE_TOOLS, default_prefix_flags,
                                           pinned_prefix_flags)

                schema = tool_schema(name, None if controller.native_mode else controller.rate_cap)
                default_inputs = {}
                for key, meta in schema.items():
                    if meta.required:
                        value = default_input(name, key)
                        if value:
                            default_inputs[key] = value
                result = {'tool': name, 'options': {key: asdict(meta) for key, meta in schema.items()},
                    'defaults': adapter.defaults() if hasattr(adapter, 'defaults') else {},
                    'default_prefix_flags': default_prefix_flags(name),
                    'pinned_prefix_flags': pinned_prefix_flags(name),
                    'default_inputs': default_inputs,
                    'directory_bruteforce': name in DIRECTORY_BRUTEFORCE_TOOLS}
            elif cmd == 'tool-output':
                result = controller.tool_reports.get(request['job'], request.get('offset', 0), request.get('limit', 240000))
            elif cmd == "prepare-run":
                from .planning import prepare
                from .tool_defaults import apply_defaults

                options = apply_defaults(request["tool"], request.get("options", {}), controller)
                result = await prepare(controller, request["tool"], request["target"], options)
            elif cmd == "readiness":
                from .planning import build_tool_lookup, readiness, readiness_tools
                from .tool_defaults import apply_defaults

                options = request.get("options", {})
                requested = request.get("tool")
                tools = [requested] if requested else readiness_tools()
                lookup = None if requested else build_tool_lookup()
                # The deck is a launch preview: judge every tool the way run
                # will, so a saved default can satisfy a required option.
                result = [readiness(controller, tool, apply_defaults(tool, options, controller),
                                    tool_lookup=lookup)
                          for tool in tools]
            elif cmd == "run":
                from .tool_defaults import apply_defaults

                # A single-tool launch inherits the saved defaults for its tool
                # the same way a workflow stage does; a value the operator
                # passed here still wins, and prepare-run merges identically so
                # a prepared plan still matches.
                options = apply_defaults(request["tool"], request.get("options", {}), controller)
                if request.get("plan") is not None:
                    from .planning import prepare

                    checked = await prepare(controller, request["tool"], request["target"], options)
                    if not checked["valid"] or checked["plan"] != request["plan"]:
                        raise Rejected("run plan changed or is no longer ready; prepare the run again")
                result = await controller.submit(request["tool"], request["target"], options)
            elif cmd == "run-source":
                result = await controller.submit_source(request["tool"], request["path"], request["source_root"],
                                                         request.get("timeout", 300))
            elif cmd == "run-urls":
                result = await controller.run_urls(request["tool"], request["urls"], request.get("options", {}))
            elif cmd == "attach-bbot":
                result = await controller.attach_bbot(request["path"], request["target"])
            elif cmd == "attach":
                result = await controller.attach(request["tool"], request["path"], request["target"])
            elif cmd == "launch-bbot":
                result = await controller.launch_bbot(request["target"], request.get("timeout", 0),
                                                      request.get("profile", "passive-subdomains"),
                                                      request.get("rate"),
                                                      request.get("keep_raw", False),
                                                      request.get("skip_keyless", True))
            elif cmd == "bbot-raw-prune":
                result = await controller.prune_bbot_raw()
            elif cmd == "run-trickest":
                result = await controller.launch_trickest(
                    request["binding"], request["seeds"],
                    request.get("cloud_approved", False), request.get("client_signoff", ""),
                    request.get("timeout", 0))
            elif cmd == "trickest-inspect":
                result = await controller.inspect_trickest(request.get("workflow"),
                                                           request.get("space"),
                                                           request.get("project"),
                                                           request.get("url"))
            elif cmd == "kill":
                result = await controller.kill(request["job"])
            elif cmd == "fix":
                result = await controller.fix(request["job"])
            elif cmd == "pause":
                result = await controller.pause()
            elif cmd == 'workspace-prepare-stop':
                identity = os.environ.get('WARDEN_MANAGED_WORKSPACE_ID')
                if not identity or request.get('workspace') != identity:
                    raise Rejected('this daemon is not the requested managed workspace')
                save_path = request.get('save_path')
                if save_path is not None and (not isinstance(save_path, str) or not save_path.strip()
                                             or any(ord(c) < 32 for c in save_path)):
                    raise Rejected('save_path must be a file path')
                if type(request.get('discard', False)) is not bool:
                    raise Rejected('discard must be true or false')
                if save_path is None and request.get('discard') is not True and (
                        controller.jobs or controller.candidates or controller.monitors or controller.runs
                        or controller.coverage.records):
                    raise Rejected('workspace has unsaved state; choose Save and stop or explicitly discard it')
                controller.closing = True
                pending = [task for task in handlers if task is not asyncio.current_task()]
                for task in pending:
                    task.cancel()
                await asyncio.gather(*pending, return_exceptions=True)
                # The final snapshot streams from the candidate log, so it must
                # be written before close() releases that store.
                snapshot = await controller.save_async(save_path) if save_path else None
                await controller.close()
                result = {'ready_to_stop': True, 'snapshot': snapshot}
            elif cmd == "resume":
                result = await controller.resume()
            elif cmd == "parallel":
                result = await controller.set_parallel(request["value"],
                                                       request.get("host_parallel"))
            elif cmd == "jobs" and request.get("archived"):
                from .sessions import archived_jobs, resolve as resolve_session

                if type(request.get("archived")) is not bool:
                    raise Rejected("archived must be a boolean")
                archive = controller.results_db_status.get("path")
                if not archive:
                    raise Rejected("results archive is disabled for this session")
                # A restart rotates this session's archive aside, so the new
                # live archive starts empty. --file names an earlier archive
                # from results-sessions instead of silently mixing sessions.
                selected = request.get("file")
                if selected is not None:
                    if not isinstance(selected, str) or not selected.strip():
                        raise Rejected("session file must be a name or path")
                    try:
                        archive = str(await asyncio.to_thread(
                            resolve_session, Path(archive).parent, selected))
                    except ValueError as exc:
                        raise Rejected(str(exc)) from exc
                result = await asyncio.to_thread(
                    archived_jobs, Path(archive), limit=request.get("limit", 200),
                    offset=request.get("offset", 0), state=request.get("state"))
            elif cmd == "jobs":
                limit = int(request.get("limit", 200))
                if not 1 <= limit <= 500:
                    raise Rejected("job limit must be from 1 to 500")
                offset = request.get('offset', 0)
                if type(offset) is not int or offset < 0:
                    raise Rejected('job offset must be a nonnegative integer')
                state = request.get('state')
                if state is not None and (not isinstance(state, str) or state not in {
                        'active', 'running', 'queued', 'succeeded', 'failed', 'killed', 'quarantined'}):
                    raise Rejected('invalid job state filter')
                if type(request.get('active_first', False)) is not bool:
                    raise Rejected('active_first must be a boolean')
                pool = list(controller.jobs.values())
                if state:
                    pool = [job for job in pool if job.state in (
                        {'running', 'queued'} if state == 'active' else {state})]
                if request.get('active_first'):
                    pool.reverse()
                    pool.sort(key=lambda job: 0 if job.state == 'running' else 1 if job.state == 'queued' else 2)
                    result = [job.view() for job in pool[offset:offset + limit]]
                else:
                    result = [job.view() for job in pool[max(0, len(pool) - offset - limit):len(pool) - offset]] if offset < len(pool) else []
            elif cmd == "events":
                limit = int(request.get("limit", 50))
                if not 1 <= limit <= 2000:
                    raise Rejected("event limit must be from 1 to 2000")
                if request.get("after") is None:
                    # An ordinary request still means "the recent tail"; paging
                    # begins only when the caller supplies a cursor.
                    tail = list(controller.events)[-limit:]
                    result = {"events": tail,
                              "next_after": controller.event_seq,
                              "has_more": False,
                              "evicted": controller.events_evicted,
                              "oldest": controller.events[0]["seq"] if controller.events else None,
                              "retained": len(controller.events)}
                else:
                    result = controller.events_page(request.get("after"), limit)
            elif cmd == "surface":
                # A full surface walk takes tens of seconds on a large campaign.
                # Build it in the background so a cold console page gets an
                # immediate envelope instead of a web timeout or 503. A minute
                # keeps the console close to live: it renders the snapshot age
                # and the countdown, and refresh=1 asks for a rebuild now.
                result = await asyncio.to_thread(
                    controller.surface_snapshot, request.get("limit", 1000),
                    request.get("search", ""), background=True, max_age=60,
                    refresh=bool(request.get("refresh")),
                    endpoint_limit=request.get("endpoint_limit", 200),
                    endpoint_offset=request.get("endpoint_offset", 0),
                    endpoint_search=request.get("endpoint_search", ""),
                    parameter_limit=request.get("parameter_limit", 0))
            elif cmd == "db":
                result = await asyncio.to_thread(controller.database_view)
            elif cmd == "db-prune":
                # A full scan and delete over millions of rows belongs in a
                # worker thread; holding the daemon loop would stall every IPC
                # client for the length of the prune.
                result = await asyncio.to_thread(controller.prune_dead_candidates)
                controller.event("dead_candidates_pruned", auto=False, **result)
            elif cmd == "db-clear":
                result = await asyncio.to_thread(controller.clear_database)
                controller.event("database_cleared", **result)
                # Clearing ends any imported-session lifetime. Leaving the
                # marker would make the next daemon start reload the OSINT
                # archive this clear just discarded.
                try:
                    _resume_marker(candidate_path).unlink(missing_ok=True)
                except OSError as exc:
                    controller.event("session_resume_marker_failed",
                                     error=f"{type(exc).__name__}: {exc}"[:300])
                resume_state["active"] = False
            elif cmd == "stop-jobs":
                # Delete-all is refused while the log is still being appended;
                # this is the console's one-click path to a quiet workspace.
                result = await controller.stop_jobs()
            elif cmd == "candidates":
                result = await asyncio.to_thread(
                    controller.candidates_view, request.get("offset", 0),
                    request.get("limit", 100), request.get("kind"),
                    request.get("params_only", False), request.get("job"),
                    request.get("run"), request.get("scripts", False))
            elif cmd == 'run-results':
                run = controller.runs.get(request['run'])
                if run is None:
                    raise Rejected('unknown run')
                params = request.get('params_only', run.get('params_only', False))
                # A parameter URL is a property of the value, not of the candidate
                # kind. Do not discard finding candidates here; the core predicate
                # enforces the actual query-parameter rule.
                result = await asyncio.to_thread(
                    controller.candidates_view, request.get('offset', 0),
                    request.get('limit', 100), request.get('kind'), params,
                    None, request['run'])
            elif cmd == "candidate-get":
                result = controller.candidate_get(request["index"])
            elif cmd == "candidate-handoff":
                result = controller.candidate_handoff(request["index"])
            elif cmd == "candidate-evidence":
                result = controller.candidate_evidence(request["index"], request["id"])
            elif cmd == "candidate-triage":
                result = controller.candidate_triage(request["index"], request["state"],
                                                     request.get("note", ""),
                                                     request.get("reviewer", "operator"))
            elif cmd == "finding-groups":
                result = controller.finding_groups_view(request.get("state"),
                                                        request.get("limit", 200))
            elif cmd == "tracking":
                result = await asyncio.to_thread(
                    controller.tracking_view, request.get("limit", 200),
                    request.get("shared_only", False))
            elif cmd == "evidence-list":
                result = controller.evidence.summaries(request.get("job"))
            elif cmd == "evidence-get":
                result = controller.evidence.get(request["id"])
            elif cmd == "candidate-verify":
                result = controller.candidate_verify(request["index"], request["proof"])
            elif cmd == "why":
                job = controller.jobs.get(request["job"])
                if not job:
                    raise Rejected("unknown job")
                result = {**job.view(), "stderr": list(job.stderr)}
            elif cmd == "diff":
                result = await controller.diff_snapshot_async(request["path"], request.get("kind"),
                                                               request.get("limit", 200), request.get("against"))
            elif cmd == "save":
                result = await controller.save_async(request["path"], request.get("force", False))
            elif cmd == "session-import":
                result = await controller.session_import(request["path"])
                try:
                    _write_resume_marker(candidate_path, result["path"])
                except OSError as exc:
                    controller.event("session_resume_marker_failed",
                                     error=f"{type(exc).__name__}: {exc}"[:300])
                resume_state["active"] = True
            elif cmd == "restore":
                result = await controller.restore_async(request["path"], request.get("dry_run", False))
            elif cmd == "export":
                result = await controller.export_async(request["path"], request["format"], request.get("kind"),
                                                       request.get("params_only", False), request.get("job"), request.get("run"))
            elif cmd == "status":
                from .planning import protocol

                result = {"authorized": controller.authorized, "jobs": len(controller.jobs),
                          'instance_id': instance_id,
                          'native_mode': controller.native_mode, 'scope_enforced': controller.scope.enforce,
                          'meter_http': controller.default_meter_http,
                          'meter_mode': ('shared-meter' if controller.default_meter_http
                                         else 'native-direct'),
                          'scope_rules': [str(rule) for rule in controller.scope.rules],
                          'daemon_pid': os.getpid(),
                          # The daemon reports what it bound, not what the client asked
                          # for, so several profiles can be told apart by one call.
                          'socket_path': str(socket),
                          'data_root': str(data_root()),
                          'capacity': {'workspaces': 0, 'parallel_per_workspace': controller.parallel,
                                       'host_parallel': controller.host_parallel, 'rate_cap': controller.rate_cap,
                                       'host_rate_cap': controller.host_rate_cap},
                          'protocol': protocol(),
                          'commands': sorted(COMMANDS),
                          'capabilities': {'custom_tools': True, 'tool_write': True, 'candidate_filters': True, 'prepare_run': True, 'event_pages': True,
                                           'async_snapshots': True, 'snapshot_restore': True, 'pipelines': True, 'pipeline_schedules': True, 'run_filters': True, 'surface': True,
                                           'results_archive': True,
                                           'managed_workspace_stop': bool(os.environ.get('WARDEN_MANAGED_WORKSPACE_ID')),
                                           'job_process_identity': True, 'active_job_view': True},
                          'checkpointing': controller.checkpoints is not None,
                          'journal': controller.journal.status() if controller.journal else {'enabled': False},
                          'results_db': dict(controller.results_db_status),
                          'persistent_session': persistent_session,
                          'key_storage': controller.secrets.storage_status(),
                          'closing': controller.closing,
                          'workspace_id': os.environ.get('WARDEN_MANAGED_WORKSPACE_ID'),
                          'workspace_unsaved': bool(controller.jobs or controller.candidates or controller.monitors
                                                    or controller.runs or controller.coverage.records),
                          "candidates": len(controller.candidates), "dropped": controller.dropped,
                          "candidate_cap": controller.max_candidates,
                          "candidate_storage": controller.candidates.stats(),
                          "output_line_cap": controller.max_output_lines,
                          "parallel": controller.parallel,
                          "state_limits": dict(controller.state_limits),
                          "http_evidence": {"records": len(controller.evidence.records),
                                            "bytes": controller.evidence.bytes,
                                            "dropped": controller.evidence.dropped,
                                            "pinned": len(controller.evidence.pinned),
                                            "pin_cap": controller.evidence.max_pinned},
                          "paused": not controller.launch_gate.is_set(),
                          "host_parallel": controller.host_parallel, "rate_cap": controller.rate_cap,
                          "host_rate_cap": controller.host_rate_cap,
                          "running_jobs": controller.running_jobs,
                          'queued_jobs': sum(job.state == 'queued' for job in controller.jobs.values()),
                          "host_running_jobs": controller.host_running_jobs,
                          "reserved_rate": controller.reserved_rate,
                          "host_reserved_rate": controller.host_reserved_rate,
                          "request_meter": {"enabled": controller.default_meter_http,
                                            "admitted": controller.request_governor.admitted,
                                            "rate_cap": controller.rate_cap,
                                            "host_rate_cap": controller.host_rate_cap,
                                            "burst": 1},
                          "scope_warnings": controller.scope_warnings,
                          "v32_categories": len(controller.coverage.categories),
                          "assets": len(controller.assets), "endpoints": len(controller.endpoints),
                          "parameters": len(controller.parameters), "services": len(controller.services),
                          "monitors": len(controller.monitors), "schedules": len(controller.schedules),
                          "osint": {"state": controller.osint.state,
                                    "records": len(controller.osint.records),
                                    "queued": len(controller.osint.queue),
                                    "pages": controller.osint.stats["pages"]},
                          "rotator": {"state": controller.rotator.state,
                                      "engine": "mubeng",
                                      "gateway": controller.rotator.gateway.state,
                                      "available": controller.rotator.available,
                                      "pool": len(controller.rotator.pool),
                                      "candidates": controller.rotator.candidates},
                          "runs": len(controller.runs),
                          "tool_coverage": len(controller.tool_coverage),
                          "profiles": len(controller.profiles.names()),
                          "environment": getattr(controller, "environment", {}),
                          "notifications": controller.notifications_status()}
            elif cmd == "recipes":
                from .config.recipes import catalogue

                result = catalogue()
            elif cmd == "health":
                from .health.supervisor import health_report

                result = health_report(controller)
            elif cmd == "smoke":
                result = await controller.smoke(request["tool"], request["target"],
                                                request.get("options", {}),
                                                request.get("expected", "asset"))
            elif cmd == "candidate-burp":
                from .integrations.burp import push_candidate

                result = await push_candidate(controller, request["index"],
                                              request.get("approved", False))
            elif cmd == "burp-inspect":
                from .integrations.burp import endpoint_from_env, inspect

                endpoint = endpoint_from_env()
                if endpoint is None:
                    raise Rejected("Burp MCP is not configured; set WARDEN_BURP_MCP_URL")
                result = await inspect(endpoint)
            elif cmd == "coverage":
                result = controller.coverage_view(request.get("target"))
            elif cmd == "coverage-mark":
                if not controller.authorized:
                    raise Rejected("authorization gate is closed")
                result = controller.coverage.mark(request["target"], request["number"],
                                                  request["status"], request.get("note", ""))
                controller.event("coverage_mark", **result)
            elif cmd == "profile-add":
                result = controller.profiles.add(request["name"], request["headers_file"])
                controller.event("profile_added", name=result["name"], headers=result["headers"])
            elif cmd == "profile-remove":
                result = controller.profiles.remove(request["name"])
                controller.event("profile_removed", name=result["name"])
            elif cmd == "profile-list":
                result = controller.profiles.names()
            elif cmd == "profile-diff":
                result = controller.profile_diff(request["target"], request["tool"],
                                                 request["left"], request["right"])
            elif cmd == "harness":
                result = await harness.run(request["action"], request.get("target_dir"))
            elif cmd == 'harness-job':
                result = await harness.submit(controller, request['action'], request.get('target_dir'))
            elif cmd in {'harness-plan', 'harness-run'}:
                from .workflows import harness_plan

                result = await asyncio.to_thread(harness_plan, controller, harness.root, request['name'],
                    request['target'], request['tools'], request.get('options', {}), request.get('max_hosts', 0))
                if cmd == 'harness-run':
                    plan = result
                    result = await controller.run_pipeline(plan['pipeline'])
                    controller.runs[result['id']]['summary']['harness_sha256'] = plan['source_sha256']
            elif cmd == 'workflow-inspect':
                from .workflows import inspect_workflow

                result = await asyncio.to_thread(inspect_workflow, request['path'], request.get('nodes_path'))
            elif cmd in {'workflow-import', 'workflow-run'}:
                from .workflows import import_workflow

                result = await asyncio.to_thread(import_workflow, controller, request['path'], request['binding'], request['target'])
                if cmd == 'workflow-run':
                    imported = result
                    result = await controller.run_pipeline(imported['pipeline'])
                    controller.runs[result['id']]['summary'].update(source_sha256=imported['source_sha256'],
                                                                   binding_sha256=imported['binding_sha256'])
            elif cmd == "monitor-start":
                result = await controller.monitor_start(request["tool"], request["target"],
                                                        request.get("options", {}),
                                                        request.get("interval", 3600))
            elif cmd == "monitor-stop":
                result = await controller.monitor_stop(request["monitor"])
            elif cmd == "iprotator":
                result = controller.rotator.view(request.get("limit", 200))
            elif cmd == "iprotator-start":
                result = controller.rotator.start()
            elif cmd == "iprotator-stop":
                result = await controller.rotator.stop()
            elif cmd == "iprotator-refresh":
                result = controller.rotator.refresh_soon()
            elif cmd == "osint":
                result = controller.osint.view(request.get("kind"),
                                               request.get("search", ""),
                                               request.get("limit", 200))
            elif cmd == "osint-start":
                result = controller.osint.start()
            elif cmd == "osint-stop":
                result = await controller.osint.stop()
            elif cmd == "osint-scan":
                result = await controller.osint_scan(request.get("target"))
            elif cmd == "osint-clear":
                result = controller.osint.clear()
            elif cmd == "monitors":
                result = [controller._monitor_view(monitor) for monitor in controller.monitors.values()]
            elif cmd == "pipeline-schedule":
                result = await controller.pipeline_schedule(request["spec"],
                                                             request.get("interval", 3600),
                                                             request.get("name"))
            elif cmd == "pipeline-schedules":
                result = controller.pipeline_schedules()
            elif cmd == "pipeline-unschedule":
                result = await controller.pipeline_unschedule(request["schedule"])
            elif cmd == "run-dag":
                result = await controller.run_dag(request["nodes"])
            elif cmd == "run-pipeline":
                result = await controller.run_pipeline(request['spec'])
            elif cmd == "resume-plan":
                # A resumed run can hold hundreds of thousands of durable rows.
                # Building the plan in a worker thread keeps the owner lease,
                # IPC and signal handling alive while it reads them.
                result = await asyncio.to_thread(
                    controller.resume_plan,
                    request["run"], fresh_budget=request.get("fresh_budget", False),
                    retry_failed=request.get("retry_failed", False),
                    timeout=request.get("timeout"))
            elif cmd == "resume-run":
                result = await controller.resume_run(
                    request["run"], fresh_budget=request.get("fresh_budget", False),
                    timeout=request.get("timeout"))
            elif cmd == "checkpoint-runs":
                result = controller.checkpoint_runs(limit=request.get("limit", 100))
            elif cmd == "checkpoint-run-delete":
                # The controller moves only the SQLite cascade to a worker;
                # run-state changes stay on this event loop.
                result = await controller.delete_checkpoint_run(request["run"])
            elif cmd == 'pipeline-preview':
                from .pipeline_inspect import preview

                result = await preview(controller, request['spec'])
            elif cmd == 'run-progress':
                from .pipeline_inspect import progress

                result = progress(controller, request['run'])
            elif cmd == "run-recipe":
                result = await controller.run_recipe(request["name"], request["target"],
                                                     request.get("options", {}),
                                                     request.get("max_hosts", 0), request.get('tools'),
                                                     request.get('timeout', 0))
            elif cmd == "runs":
                result = [controller._run_view(run, detail=False)
                          for run in list(controller.runs.values())[-200:]]
            elif cmd == "run-get":
                run = controller.runs.get(request["run"])
                if not run:
                    raise Rejected("unknown run")
                result = controller._run_view(run)
            elif cmd == "run-stop":
                result = await controller.stop_run(request["run"])
            elif cmd == "wordlists":
                result = await list_wordlists(request.get("search", ""), request.get("limit", 100))
            elif cmd == "notify-enable":
                result = await controller.notifications_enable(request["config"],
                                                               request.get("external_approved", False),
                                                               request.get("provider"))
            elif cmd == "notify-disable":
                result = await controller.notifications_disable()
            elif cmd == "notify-status":
                result = controller.notifications_status()
            elif cmd == "key-set":
                result = controller.secrets.set(request["name"], request["value"])
            elif cmd == "key-remove":
                result = controller.secrets.remove(request["name"])
            elif cmd == "key-list":
                result = controller.secrets.names()
            elif cmd == "ingest":
                result = await controller.ingest_async(request["path"], request.get("format", "auto"),
                                                       request.get("resource_scope"))
            else:
                raise Rejected("unknown command")
            response = {"ok": True, "result": result}
        except (Rejected, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
            response = {"ok": False, "error": str(exc)}
        except Exception as exc:  # noqa: BLE001 - malformed IPC must not terminate the server
            response = {"ok": False, "error": f"internal error: {type(exc).__name__}: {exc}"}
        try:
            writer.write((json.dumps(response) + "\n").encode())
            await writer.drain()
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    # Claim the path by binding it immediately before it starts listening, so
    # the path only exists once this daemon is about to accept on it. Nothing
    # is removed until a bind has failed *and* the path is provably stale
    # (nobody accepts on it) and still a socket, so two daemons racing for one
    # path cannot delete each other's live listener. ``bound_identity`` names
    # the inode this daemon bound; shutdown compares it before unlinking.
    bound, bound_identity = _claim_socket(socket)
    server = await asyncio.start_unix_server(handle, sock=bound, limit=2_000_000)
    os.chmod(socket, 0o600)
    try:
        async with server:
            await server.serve_forever()
    finally:
        active = list(handlers)
        for task in active:
            task.cancel()
        await asyncio.gather(*active, return_exceptions=True)
        if checkpoint_task is not None:
            checkpoint_task.cancel()
            await asyncio.gather(checkpoint_task, return_exceptions=True)
        await controller.close()
        try:
            # Tells the next start that this stop was orderly, so it may rotate
            # the candidate log into a new session; without it the log is kept.
            _clean_marker(candidate_path).touch()
        except OSError:
            pass
        # Point the next restart at the final archive, so OSINT records and
        # per-host HTTP statuses captured after the import are not lost.
        if (resume_state["active"] and controller.results_db_path is not None
                and Path(controller.results_db_path).is_file()):
            try:
                _write_resume_marker(candidate_path, str(controller.results_db_path))
            except OSError:
                pass
        if checkpoint_store is not None:
            checkpoint_store.close()
        # Only remove the socket file if it still names this daemon's own
        # inode. A slow shutdown (closing jobs, archiving, etc.) can outlast a
        # restart script that already decided this path looked stale and
        # replaced it with a new daemon's socket; unlinking unconditionally
        # here would delete that live daemon's listener and strand its web
        # console behind repeated connection-refused/missing-socket errors.
        # A path that no longer matches, or cannot be read, is left alone: the
        # next start reclaims a stale socket explicitly, while deleting a live
        # listener cannot be undone.
        try:
            current = os.lstat(socket)
        except OSError:
            current = None
        if current is not None and (current.st_dev, current.st_ino) == bound_identity:
            socket.unlink(missing_ok=True)


async def request(socket: Path, data: dict) -> dict:
    if data.get('cmd') in {'export', 'candidates'} and data.get('run') is not None:
        status = await request(socket, {'cmd': 'status'})
        if not status.get('result', {}).get('capabilities', {}).get('run_filters'):
            raise ConnectionError('run filtering requires the updated daemon; save state and restart it first')
    if data.get('cmd') in {'export', 'candidates'} and (data.get('kind') is not None or
                                      data.get('params_only') or data.get('job') is not None):
        status = await request(socket, {'cmd': 'status'})
        if not status.get('result', {}).get('capabilities', {}).get('candidate_filters'):
            raise ConnectionError('candidate filtering requires the updated daemon; save state and restart it first')
    # Smoke tools have their own wall-clock/retry bounds and can also wait for
    # scheduler admission. A fixed 60-second RPC deadline loses their verdict.
    # Surface and candidate views walk the whole candidate log on a large
    # campaign; give them room instead of failing the console poll.
    heavy = {"surface", "candidates", "run-results"}
    # Pruning walks and rewrites millions of rows; clearing rewrites the log.
    # Both are operator-triggered, so they get a generous ceiling instead of
    # the ordinary 60-second RPC deadline.
    timeout = (None if data.get("cmd") in {"smoke", "session-import"}
               else 900 if data.get("cmd") in {"db-prune", "db-clear"}
               else 180 if data.get("cmd") in heavy
               else 90 if data.get("cmd") == "trickest-inspect" else 60)
    encoded = (json.dumps(data) + "\n").encode()
    if len(encoded) > 2_000_000:
        raise ConnectionError("request exceeded the IPC size limit")
    problem = socket_path_problem(socket)
    if problem:
        raise ConnectionError(problem)
    reader, writer = await asyncio.open_unix_connection(str(socket))

    async def read_reply() -> bytes:
        # Surface replies grow with the endpoint inventory and can exceed a
        # fixed StreamReader line limit. Read chunks until the daemon's single
        # newline-terminated JSON reply is complete; memory is already bounded
        # by the response object the daemon built.
        buffer = bytearray()
        while True:
            chunk = await reader.read(65536)
            if not chunk:
                break
            buffer.extend(chunk)
            if b"\n" in chunk:
                break
        return bytes(buffer)

    try:
        writer.write(encoded)
        await writer.drain()
        try:
            line = await asyncio.wait_for(read_reply(), timeout)
        except TimeoutError as exc:
            raise ConnectionError(f"daemon did not reply within {timeout} seconds") from exc
        if b"\n" in line:
            line = line.split(b"\n", 1)[0] + b"\n"
        if not line or not line.endswith(b"\n"):
            raise ConnectionError("daemon closed the connection without a complete reply")
        try:
            response = json.loads(line)
            if not isinstance(response, dict) or type(response.get("ok")) is not bool:
                raise ValueError("invalid response envelope")
            return response
        except (ValueError, UnicodeError) as exc:
            raise ConnectionError("daemon returned invalid JSON") from exc
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass
