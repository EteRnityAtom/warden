"""Durable checkpoint storage for resumable Phase 1 runs.

The store is deliberately separate from the v3 session snapshot.  It records
the run plan, per-target inputs, job identities and bounded progress so a
daemon restart can build a resume plan without pretending that an interrupted
external tool checkpoint is available.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

SCHEMA_VERSION = 1
TERMINAL_RUN_STATES = frozenset({"succeeded", "failed", "killed"})
RESUMABLE_RUN_STATES = frozenset({"interrupted", "partial", "blocked"})
RUN_STATES = frozenset({
    "running", "interrupted", "resuming", "succeeded", "partial", "failed",
    "killed", "blocked",
})
NODE_STATES = frozenset({
    "queued", "running", "interrupted", "succeeded", "empty", "partial",
    "failed", "skipped", "blocked", "killed",
})
INPUT_STATES = frozenset({
    "pending", "running", "interrupted", "succeeded", "failed", "skipped",
    "blocked",
})
JOB_STATES = frozenset({
    "queued", "running", "interrupted", "resuming", "succeeded", "failed",
    "killed", "quarantined", "blocked",
})
RUN_KINDS = frozenset({"pipeline", "dag", "recipe", "url-list"})
RETENTION_TERMINAL_SECONDS = 7 * 24 * 60 * 60
RETENTION_INTERRUPTED_SECONDS = 30 * 24 * 60 * 60
MAX_STORE_BYTES = 256 * 1024 * 1024
_DEFAULT_LEASE_SECONDS = 10.0
# Stage outputs are persisted in bounded batches: one transaction per value
# made a large stage scan the table for every row and blocked the daemon.
NODE_OUTPUT_BATCH = 500

# These values cannot be reconstructed without either replaying arbitrary
# command text or exposing credentials.  A checkpoint may record the job and
# mark it blocked, but must not store a misleading "resumable" invocation.
UNSAFE_OPTION_KEYS = frozenset({
    "access_key", "api_key", "apikey", "auth", "auth_file", "auth_headers",
    "authorization", "basic_auth", "bearer", "client_cert", "client_key",
    "cookie", "cookies", "exact_args", "fuzz_url", "headers", "jwt",
    "native_extra", "private_key", "proxy", "proxy_file", "request_body",
    "rotation", "secret_files", "secure_proxy", "session", "session_cookie",
})
_UNSAFE_OPTION_FRAGMENTS = ("password", "secret", "token", "authorization",
                           "credential", "cookie", "header", "proxy")

SCHEMA = """
PRAGMA user_version=1;

CREATE TABLE IF NOT EXISTS resume_meta(
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS resume_owner(
    owner_id TEXT PRIMARY KEY,
    pid INTEGER NOT NULL,
    started_at REAL NOT NULL,
    heartbeat_at REAL NOT NULL,
    lease_until REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS resume_runs(
    run_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK(kind IN ('pipeline','dag','recipe','url-list')),
    target TEXT NOT NULL,
    spec_json TEXT NOT NULL,
    spec_sha256 TEXT NOT NULL,
    scope_sha256 TEXT NOT NULL,
    authorization_required INTEGER NOT NULL,
    created_at REAL NOT NULL,
    started_at REAL,
    ended_at REAL,
    deadline_at REAL,
    state TEXT NOT NULL CHECK(state IN (
        'running','interrupted','resuming','succeeded','partial','failed','killed','blocked')),
    resume_of TEXT,
    reason TEXT NOT NULL DEFAULT '',
    owner_id TEXT,
    lease_until REAL,
    last_seq INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS resume_nodes(
    run_id TEXT NOT NULL,
    node_id TEXT NOT NULL,
    ordinal INTEGER NOT NULL,
    tool TEXT NOT NULL,
    target TEXT NOT NULL,
    options_json TEXT NOT NULL,
    dependencies_json TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN (
        'queued','running','interrupted','succeeded','empty','partial',
        'failed','skipped','blocked','killed')),
    resume_mode TEXT NOT NULL CHECK(resume_mode IN (
        'input-replay','restart','blocked')),
    reason TEXT NOT NULL DEFAULT '',
    started_at REAL,
    ended_at REAL,
    PRIMARY KEY(run_id, node_id),
    FOREIGN KEY(run_id) REFERENCES resume_runs(run_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS resume_inputs(
    input_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    node_id TEXT NOT NULL,
    ordinal INTEGER NOT NULL,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN (
        'pending','running','interrupted','succeeded','failed','skipped','blocked')),
    job_id TEXT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    UNIQUE(run_id, node_id, ordinal),
    FOREIGN KEY(run_id, node_id) REFERENCES resume_nodes(run_id, node_id)
        ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS resume_jobs(
    job_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    node_id TEXT NOT NULL,
    attempt INTEGER NOT NULL DEFAULT 1,
    resume_count INTEGER NOT NULL DEFAULT 0,
    tool TEXT NOT NULL,
    target TEXT NOT NULL,
    profile TEXT NOT NULL DEFAULT 'unauth',
    options_json TEXT NOT NULL,
    command_sha256 TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN (
        'queued','running','interrupted','resuming','succeeded',
        'failed','killed','quarantined','blocked')),
    launch_token TEXT NOT NULL UNIQUE,
    pid INTEGER,
    pid_start_ticks INTEGER,
    pgid INTEGER,
    started_at REAL,
    last_output_at REAL,
    ended_at REAL,
    returncode INTEGER,
    reason TEXT NOT NULL DEFAULT '',
    cause TEXT NOT NULL DEFAULT '',
    remediation TEXT NOT NULL DEFAULT '',
    checkpoint_id TEXT,
    FOREIGN KEY(run_id, node_id) REFERENCES resume_nodes(run_id, node_id)
        ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS resume_checkpoints(
    checkpoint_id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL,
    generation INTEGER NOT NULL,
    created_at REAL NOT NULL,
    state_json TEXT NOT NULL,
    input_cursor_json TEXT NOT NULL,
    partial_outputs_json TEXT NOT NULL,
    native_state_path TEXT,
    native_state_sha256 TEXT,
    artifact_bytes INTEGER NOT NULL DEFAULT 0,
    UNIQUE(job_id, generation),
    FOREIGN KEY(job_id) REFERENCES resume_jobs(job_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS resume_node_outputs(
    output_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    node_id TEXT NOT NULL,
    ordinal INTEGER NOT NULL,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    producer_job TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('available','partial','truncated')),
    digest TEXT NOT NULL,
    UNIQUE(run_id, node_id, kind, value),
    FOREIGN KEY(run_id, node_id) REFERENCES resume_nodes(run_id, node_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS resume_runs_state ON resume_runs(state);
CREATE INDEX IF NOT EXISTS resume_jobs_state ON resume_jobs(state);
CREATE INDEX IF NOT EXISTS resume_inputs_status
    ON resume_inputs(run_id, node_id, status);
CREATE INDEX IF NOT EXISTS resume_node_outputs_node
    ON resume_node_outputs(run_id, node_id, ordinal);
"""


class CheckpointError(RuntimeError):
    """A checkpoint operation would violate durability or ownership rules."""


def _canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      default=str)


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _require_text(value, name: str, limit: int = 8192, *, allow_empty=False):
    if not isinstance(value, str) or len(value) > limit or (not allow_empty and not value):
        raise CheckpointError(f"{name} must be a nonempty string up to {limit} characters")
    return value


def _unsafe_key(key) -> bool:
    if not isinstance(key, str) or key in UNSAFE_OPTION_KEYS:
        return True
    lowered = key.casefold()
    return any(fragment in lowered for fragment in _UNSAFE_OPTION_FRAGMENTS)


def unsafe_option_keys(options, _prefix: str = "") -> set[str]:
    """Return option paths that cannot safely be checkpointed.

    Walk nested request objects as well as top-level tool options: FFUF can
    carry credentials in ``headers``, ``request_body`` or ``fuzz_url``, and a
    future adapter may nest the same material.  Returning paths keeps the
    operator-facing reason useful without exposing the value.
    """
    if not isinstance(options, (dict, list)):
        return {"options"} if _prefix == "" else set()
    unsafe = set()
    if isinstance(options, list):
        for index, value in enumerate(options):
            unsafe.update(unsafe_option_keys(value, f"{_prefix}[{index}]"))
        return unsafe
    for key, value in options.items():
        path = f"{_prefix}.{key}" if _prefix else str(key)
        if _unsafe_key(key):
            unsafe.add(path)
            continue
        unsafe.update(unsafe_option_keys(value, path))
    return unsafe


def sanitize_options(options):
    """Strip unsafe request material recursively before JSON persistence."""
    if isinstance(options, dict):
        return {key: sanitize_options(value) for key, value in options.items()
                if not _unsafe_key(key)}
    if isinstance(options, list):
        return [sanitize_options(value) for value in options]
    return options


class CheckpointStore:
    """SQLite checkpoint store with one active owner lease.

    Writes use a process-local lock around a single connection.  This avoids a
    second connection accidentally committing half a run transition while the
    daemon loop is still using the store.
    """

    def __init__(self, path: str | Path, *, owner_id: str | None = None,
                 pid: int | None = None, clock=time.time,
                 lease_seconds: float = _DEFAULT_LEASE_SECONDS,
                 max_bytes: int = MAX_STORE_BYTES):
        self.path = Path(path).expanduser()
        self.owner_id = owner_id or uuid.uuid4().hex
        self.pid = os.getpid() if pid is None else int(pid)
        self.clock = clock
        self.lease_seconds = max(0.1, float(lease_seconds))
        self.max_bytes = max(1, int(max_bytes))
        self._db: sqlite3.Connection | None = None
        self._lock = threading.RLock()

    def __enter__(self):
        return self.open()

    def __exit__(self, exc_type, exc, traceback):
        self.close()

    def open(self) -> "CheckpointStore":
        self.path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        try:
            if self.path.stat().st_mode & 0o077:
                self.path.chmod(0o600)
        except OSError:
            pass
        db = sqlite3.connect(str(self.path), timeout=5, check_same_thread=False)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA journal_mode=WAL")
            # A daemon killed hard leaves its WAL behind (the interrupted host
            # left a 30 MB one). Fold it into the main file at open so the next
            # process starts from a settled database instead of growing it.
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA busy_timeout=5000")
            db.executescript(SCHEMA)
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version != SCHEMA_VERSION:
                raise CheckpointError(
                    f"checkpoint schema version {version} is not supported "
                    f"(expected {SCHEMA_VERSION})")
        except BaseException:
            db.close()
            raise
        self._db = db
        return self

    def close(self) -> None:
        with self._lock:
            db, self._db = self._db, None
            if db is None:
                return
            try:
                db.execute("DELETE FROM resume_owner WHERE owner_id=?", (self.owner_id,))
                db.commit()
            except sqlite3.Error:
                db.rollback()
            finally:
                db.close()

    @property
    def db(self) -> sqlite3.Connection:
        if self._db is None:
            raise CheckpointError("checkpoint store is not open")
        return self._db

    @contextmanager
    def _transaction(self):
        with self._lock:
            db = self.db
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
            except BaseException:
                db.rollback()
                raise
            else:
                db.commit()

    def _now(self) -> float:
        return float(self.clock())

    @staticmethod
    def _owner_alive(pid) -> bool:
        """True when the recorded lease owner process still exists.

        A daemon killed with SIGKILL never clears its lease, so a live lease
        whose PID is gone is a stale claim left by a crashed host, not another
        daemon still working: refusing it is what stopped a hard-killed
        workspace from being restored at all.
        """
        try:
            os.kill(int(pid), 0)
        except (TypeError, ValueError):
            return False
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        return True

    def claim_owner(self) -> dict:
        now = self._now()
        with self._transaction() as db:
            row = db.execute("SELECT * FROM resume_owner LIMIT 1").fetchone()
            if (row is not None and row["owner_id"] != self.owner_id
                    and row["lease_until"] > now and self._owner_alive(row["pid"])):
                raise CheckpointError(
                    f"checkpoint store is owned by another daemon until {row['lease_until']:.0f}")
            db.execute("DELETE FROM resume_owner")
            db.execute("INSERT INTO resume_owner VALUES(?,?,?,?,?)",
                       (self.owner_id, self.pid, now, now, now + self.lease_seconds))
        return {"owner_id": self.owner_id, "pid": self.pid,
                "lease_until": now + self.lease_seconds}

    def heartbeat(self) -> dict:
        now = self._now()
        with self._transaction() as db:
            cursor = db.execute(
                "UPDATE resume_owner SET heartbeat_at=?, lease_until=? WHERE owner_id=?",
                (now, now + self.lease_seconds, self.owner_id))
            if cursor.rowcount != 1:
                raise CheckpointError("checkpoint owner lease was lost")
        return {"owner_id": self.owner_id, "lease_until": now + self.lease_seconds}

    def owner(self) -> dict | None:
        with self._lock:
            row = self.db.execute("SELECT * FROM resume_owner LIMIT 1").fetchone()
            return dict(row) if row is not None else None

    def create_run(self, *, run_id: str, kind: str, target: str, spec: dict,
                   scope_sha256: str, authorization_required: bool = False,
                   created_at: float | None = None, deadline_at: float | None = None,
                   nodes=(), resume_of: str | None = None) -> dict:
        _require_text(run_id, "run ID", 128)
        _require_text(target, "run target", 8192)
        if kind not in RUN_KINDS:
            raise CheckpointError("unknown checkpoint run kind")
        if not isinstance(spec, dict):
            raise CheckpointError("run spec must be an object")
        _require_text(scope_sha256, "scope fingerprint", 128)
        if resume_of is not None:
            _require_text(resume_of, "resume source run", 128)
        created = self._now() if created_at is None else float(created_at)
        safe_spec = sanitize_options(spec)
        spec_json = _canonical(safe_spec)
        spec_sha = _digest(spec_json)
        with self._transaction() as db:
            db.execute(
                "INSERT INTO resume_runs(run_id,kind,target,spec_json,spec_sha256,"
                "scope_sha256,authorization_required,created_at,started_at,deadline_at,"
                "state,resume_of,owner_id,lease_until,last_seq) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,0)",
                (run_id, kind, target, spec_json, spec_sha, scope_sha256,
                 int(bool(authorization_required)), created, created, deadline_at,
                 "running", resume_of, self.owner_id, created + self.lease_seconds))
            for ordinal, node in enumerate(nodes or ()):
                self._insert_node(db, run_id, ordinal, node)
        return self.get_run(run_id)

    def _insert_node(self, db, run_id: str, ordinal: int, node: dict) -> None:
        if not isinstance(node, dict):
            raise CheckpointError("checkpoint node must be an object")
        node_id = _require_text(node.get("node_id"), "node ID", 128)
        tool = _require_text(node.get("tool"), "node tool", 128)
        target = _require_text(node.get("target", ""), "node target", 8192)
        mode = node.get("resume_mode", "restart")
        if mode not in {"input-replay", "restart", "blocked"}:
            raise CheckpointError("unknown node resume mode")
        options = node.get("options") or {}
        unsafe = unsafe_option_keys(options)
        state = node.get("state", "queued")
        reason = str(node.get("reason", ""))
        if unsafe:
            state = "blocked"
            reason = "unsafe option(s): " + ", ".join(sorted(unsafe))
        if state not in NODE_STATES:
            raise CheckpointError("unknown node state")
        db.execute(
            "INSERT INTO resume_nodes(run_id,node_id,ordinal,tool,target,options_json,"
            "dependencies_json,state,resume_mode,reason) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (run_id, node_id, ordinal, tool, target, _canonical(sanitize_options(options)),
             _canonical(node.get("dependencies") or []), state, mode, reason[:2000]))

    @staticmethod
    def _input_rows(run_id: str, node_id: str, kind: str, values, now: float):
        return [(_digest(f"{run_id}\0{node_id}\0{ordinal}\0{value}")[:32], run_id, node_id,
                 ordinal, kind, value, "pending", now, now)
                for ordinal, value in enumerate(values)]

    @staticmethod
    def _input_mapping(rows) -> dict[str, str]:
        return {str(row[5]): str(row[0]) for row in rows}

    def add_inputs(self, run_id: str, node_id: str, values, *,
                   kind: str = "endpoint") -> int:
        """Materialize a node's input list before launching any target job.

        The write is atomic: every value is validated first, then all rows go
        in with one ``executemany`` inside a single transaction. Callers that
        must not hold the event loop run this in a worker thread.
        """
        _require_text(kind, "input kind", 64)
        validated = [_require_text(str(value), "input value", 8192) for value in values]
        now = self._now()
        with self._transaction() as db:
            run = db.execute("SELECT 1 FROM resume_runs WHERE run_id=?", (run_id,)).fetchone()
            if run is None:
                raise CheckpointError("unknown checkpoint run")
            existing = db.execute(
                "SELECT ordinal FROM resume_inputs WHERE run_id=? AND node_id=?",
                (run_id, node_id)).fetchone()
            if existing is not None:
                raise CheckpointError("node inputs were already materialized")
            db.executemany(
                "INSERT INTO resume_inputs(input_id,run_id,node_id,ordinal,kind,value,"
                "status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)",
                self._input_rows(run_id, node_id, kind, validated, now))
        return len(validated)

    def materialize_inputs(self, run_id: str, node_id: str, values, *,
                           kind: str = "endpoint") -> dict[str, str]:
        """Materialize inputs and return the value-to-input-id mapping.

        Fresh inputs are written once and the mapping is derived from the rows
        as they are inserted, so the values are not read back from SQLite. A
        node that already has inputs (a resumed run) is read exactly once.
        """
        _require_text(kind, "input kind", 64)
        validated = [_require_text(str(value), "input value", 8192) for value in values]
        now = self._now()
        with self._transaction() as db:
            if db.execute("SELECT 1 FROM resume_runs WHERE run_id=?",
                          (run_id,)).fetchone() is None:
                raise CheckpointError("unknown checkpoint run")
            existing = db.execute(
                "SELECT input_id,value FROM resume_inputs WHERE run_id=? AND node_id=?",
                (run_id, node_id)).fetchall()
            if existing:
                return {str(row["value"]): str(row["input_id"]) for row in existing}
            rows = self._input_rows(run_id, node_id, kind, validated, now)
            db.executemany(
                "INSERT INTO resume_inputs(input_id,run_id,node_id,ordinal,kind,value,"
                "status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)", rows)
            return self._input_mapping(rows)

    def start_job(self, *, run_id: str, node_id: str, tool: str, target: str,
                  options=None, command=None, profile: str = "unauth",
                  input_id: str | None = None, job_id: str | None = None,
                  launch_token: str | None = None) -> dict:
        """Persist a launchable job and mark its input running before spawn."""
        job_id = job_id or uuid.uuid4().hex[:12]
        _require_text(job_id, "job ID", 128)
        _require_text(tool, "job tool", 128)
        _require_text(target, "job target", 8192)
        _require_text(profile, "job profile", 64)
        _require_text(node_id, "node ID", 128)
        options = options or {}
        unsafe = unsafe_option_keys(options)
        state = "blocked" if unsafe else "queued"
        reason = ("resume-blocked options: " + ", ".join(sorted(unsafe))
                  if unsafe else "")
        token = launch_token or uuid.uuid4().hex
        command_json = _canonical(command or [])
        now = self._now()
        with self._transaction() as db:
            if db.execute("SELECT 1 FROM resume_nodes WHERE run_id=? AND node_id=?",
                          (run_id, node_id)).fetchone() is None:
                raise CheckpointError("unknown checkpoint node")
            if input_id is not None:
                cursor = db.execute(
                    "UPDATE resume_inputs SET status=?,job_id=?,updated_at=? "
                    "WHERE input_id=? AND run_id=? AND node_id=? "
                    "AND status IN ('pending','interrupted')",
                    (("blocked" if unsafe else "running"), job_id, now, input_id, run_id, node_id))
                if cursor.rowcount != 1:
                    raise CheckpointError("input is not pending or interrupted")
            db.execute(
                "INSERT INTO resume_jobs(job_id,run_id,node_id,attempt,resume_count,tool,"
                "target,profile,options_json,command_sha256,state,launch_token,reason) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (job_id, run_id, node_id, 1, 0, tool, target, profile,
                 _canonical(sanitize_options(options)), _digest(command_json),
                 state, token, reason))
        return self.get_job(job_id)

    def get_job(self, job_id: str) -> dict | None:
        with self._lock:
            row = self.db.execute("SELECT * FROM resume_jobs WHERE job_id=?",
                                  (job_id,)).fetchone()
            return dict(row) if row is not None else None

    def mark_job_running(self, job_id: str, *, pid: int | None = None,
                         pid_start_ticks: int | None = None,
                         pgid: int | None = None) -> dict:
        now = self._now()
        with self._transaction() as db:
            cursor = db.execute(
                "UPDATE resume_jobs SET state='running',pid=?,pid_start_ticks=?,pgid=?,"
                "started_at=COALESCE(started_at,?) WHERE job_id=? "
                "AND state IN ('queued','interrupted','resuming','running')",
                (pid, pid_start_ticks, pgid, now, job_id))
            if cursor.rowcount != 1:
                raise CheckpointError("job cannot transition to running")
        return self.get_job(job_id)

    def record_checkpoint(self, job_id: str, *, state=None, input_cursor=None,
                          partial_outputs=None, native_state_path: str | None = None,
                          native_state_sha256: str | None = None,
                          artifact_bytes: int = 0) -> dict:
        now = self._now()
        with self._transaction() as db:
            row = db.execute("SELECT 1 FROM resume_jobs WHERE job_id=?", (job_id,)).fetchone()
            if row is None:
                raise CheckpointError("unknown checkpoint job")
            generation = db.execute(
                "SELECT COALESCE(MAX(generation),0)+1 FROM resume_checkpoints WHERE job_id=?",
                (job_id,)).fetchone()[0]
            checkpoint_id = uuid.uuid4().hex
            db.execute(
                "INSERT INTO resume_checkpoints(checkpoint_id,job_id,generation,created_at,"
                "state_json,input_cursor_json,partial_outputs_json,native_state_path,"
                "native_state_sha256,artifact_bytes) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (checkpoint_id, job_id, generation, now,
                 _canonical(sanitize_options(state or {})),
                 _canonical(sanitize_options(input_cursor or {})),
                 _canonical(sanitize_options(partial_outputs or [])),
                 native_state_path, native_state_sha256, max(0, int(artifact_bytes))))
            db.execute("UPDATE resume_jobs SET checkpoint_id=?,last_output_at=? WHERE job_id=?",
                       (checkpoint_id, now, job_id))
        return {"checkpoint_id": checkpoint_id, "job_id": job_id, "generation": generation}

    def finish_job(self, job_id: str, state: str, *, returncode: int | None = None,
                   reason: str = "", cause: str = "", remediation: str = "") -> dict:
        if state not in {"succeeded", "failed", "killed", "quarantined"}:
            raise CheckpointError("finish_job requires a terminal job state")
        input_status = {"succeeded": "succeeded", "failed": "failed",
                        "killed": "interrupted", "quarantined": "failed"}[state]
        now = self._now()
        with self._transaction() as db:
            row = db.execute("SELECT * FROM resume_jobs WHERE job_id=?", (job_id,)).fetchone()
            if row is None:
                raise CheckpointError("unknown checkpoint job")
            db.execute(
                "UPDATE resume_jobs SET state=?,returncode=?,reason=?,cause=?,remediation=?,"
                "ended_at=? WHERE job_id=?",
                (state, returncode, str(reason)[:4000], str(cause)[:200],
                 str(remediation)[:4000], now, job_id))
            db.execute(
                "UPDATE resume_inputs SET status=?,updated_at=? WHERE job_id=? "
                "AND status IN ('running','interrupted','pending')",
                (input_status, now, job_id))
        return self.get_job(job_id)

    def interrupt_job(self, job_id: str, reason: str = "daemon interrupted") -> dict:
        now = self._now()
        with self._transaction() as db:
            row = db.execute("SELECT * FROM resume_jobs WHERE job_id=?", (job_id,)).fetchone()
            if row is None:
                raise CheckpointError("unknown checkpoint job")
            db.execute(
                "UPDATE resume_jobs SET state='interrupted',reason=?,ended_at=? "
                "WHERE job_id=? AND state IN ('queued','running','resuming')",
                (str(reason)[:4000], now, job_id))
            db.execute(
                "UPDATE resume_inputs SET status='interrupted',updated_at=? "
                "WHERE job_id=? AND status='running'", (now, job_id))
        return self.get_job(job_id)

    def block_job(self, job_id: str, reason: str) -> dict:
        now = self._now()
        with self._transaction() as db:
            row = db.execute("SELECT * FROM resume_jobs WHERE job_id=?", (job_id,)).fetchone()
            if row is None:
                raise CheckpointError("unknown checkpoint job")
            db.execute("UPDATE resume_jobs SET state='blocked',reason=?,ended_at=? WHERE job_id=?",
                       (str(reason)[:4000], now, job_id))
            db.execute(
                "UPDATE resume_inputs SET status='blocked',updated_at=? "
                "WHERE job_id=? AND status IN ('running','pending','interrupted')",
                (now, job_id))
        return self.get_job(job_id)

    def add_node_outputs(self, *, run_id: str, node_id: str, items, producer_job: str,
                         status: str = "available") -> int:
        """Persist a batch of node outputs with one ordinal probe and commit.

        A stage can collect tens of thousands of values. Writing them one row
        per transaction scanned the table for every ordinal and kept the
        daemon's event loop busy for hours, so the ordinal base is computed
        once per batch and the rows are inserted with a single ``executemany``
        against the ``(run_id, node_id, ordinal)`` index.
        """
        if status not in {"available", "partial", "truncated"}:
            raise CheckpointError("invalid node output status")
        _require_text(run_id, "run ID", 128)
        _require_text(node_id, "node ID", 128)
        _require_text(producer_job, "producer job", 128)
        batch = []
        for item in items or ():
            if not isinstance(item, (tuple, list)) or len(item) != 2:
                raise CheckpointError("node output item must be a (kind, value) pair")
            kind, value = item
            _require_text(kind, "node output kind", 64)
            batch.append((kind, _require_text(str(value), "node output", 8192)))
        if not batch:
            return 0
        with self._transaction() as db:
            base = db.execute(
                "SELECT COALESCE(MAX(ordinal),-1)+1 FROM resume_node_outputs "
                "WHERE run_id=? AND node_id=?", (run_id, node_id)).fetchone()[0]
            db.executemany(
                "INSERT OR IGNORE INTO resume_node_outputs(output_id,run_id,node_id,ordinal,"
                "kind,value,producer_job,status,digest) VALUES(?,?,?,?,?,?,?,?,?)",
                [(_digest(f"{run_id}\0{node_id}\0{kind}\0{value}")[:32], run_id, node_id,
                  base + offset, kind, value, producer_job, status,
                  _digest(f"{kind}\0{value}"))
                 for offset, (kind, value) in enumerate(batch)])
        return len(batch)

    def add_node_output(self, *, run_id: str, node_id: str, kind: str, value: str,
                        producer_job: str, status: str = "available") -> dict:
        self.add_node_outputs(run_id=run_id, node_id=node_id, producer_job=producer_job,
                              status=status, items=[(kind, value)])
        output_id = _digest(f"{run_id}\0{node_id}\0{kind}\0{str(value)}")[:32]
        with self._lock:
            row = self.db.execute("SELECT * FROM resume_node_outputs WHERE output_id=?",
                                  (output_id,)).fetchone()
        if row is None:
            raise CheckpointError("node output was not stored")
        return dict(row)

    def set_node_state(self, run_id: str, node_id: str, state: str, *,
                       reason: str = "") -> dict:
        if state not in NODE_STATES:
            raise CheckpointError("unknown node state")
        now = self._now()
        with self._transaction() as db:
            cursor = db.execute(
                "UPDATE resume_nodes SET state=?,reason=?,started_at=CASE "
                "WHEN started_at IS NULL AND ?='running' THEN ? ELSE started_at END,"
                "ended_at=CASE WHEN ? IN ('succeeded','empty','partial','failed','skipped',"
                "'blocked','killed') THEN ? ELSE ended_at END WHERE run_id=? AND node_id=?",
                (state, str(reason)[:4000], state, now, state, now, run_id, node_id))
            if cursor.rowcount != 1:
                raise CheckpointError("unknown checkpoint node")
        return self.get_node(run_id, node_id)

    def get_node(self, run_id: str, node_id: str) -> dict | None:
        with self._lock:
            row = self.db.execute(
                "SELECT * FROM resume_nodes WHERE run_id=? AND node_id=?",
                (run_id, node_id)).fetchone()
            return dict(row) if row is not None else None

    def finish_run(self, run_id: str, state: str, *, reason: str = "") -> dict:
        if state not in {"succeeded", "partial", "failed", "killed", "blocked"}:
            raise CheckpointError("invalid terminal run state")
        now = self._now()
        with self._transaction() as db:
            cursor = db.execute(
                "UPDATE resume_runs SET state=?,reason=?,ended_at=?,lease_until=NULL "
                "WHERE run_id=?", (state, str(reason)[:4000], now, run_id))
            if cursor.rowcount != 1:
                raise CheckpointError("unknown checkpoint run")
        return self.get_run(run_id)

    def mark_run_state(self, run_id: str, state: str, *, reason: str = "") -> dict:
        if state not in RUN_STATES:
            raise CheckpointError("unknown run state")
        with self._transaction() as db:
            cursor = db.execute(
                "UPDATE resume_runs SET state=?,reason=?,"
                "ended_at=CASE WHEN ? IN ('succeeded','partial','failed','killed','blocked') "
                "THEN ? ELSE ended_at END WHERE run_id=?",
                (state, str(reason)[:4000], state, self._now(), run_id))
            if cursor.rowcount != 1:
                raise CheckpointError("unknown checkpoint run")
        return self.get_run(run_id)

    def get_run(self, run_id: str) -> dict | None:
        with self._lock:
            row = self.db.execute("SELECT * FROM resume_runs WHERE run_id=?",
                                  (run_id,)).fetchone()
            if row is None:
                return None
            result = dict(row)
            result["spec"] = json.loads(result.pop("spec_json"))
            return result

    def load_run(self, run_id: str, *, include_inputs: bool = True,
                 include_jobs: bool = True,
                 include_outputs: bool = True) -> dict | None:
        """Load one durable run, skipping the row kinds the caller never reads."""
        run = self.get_run(run_id)
        if run is None:
            return None
        with self._lock:
            nodes = [dict(row) for row in self.db.execute(
                "SELECT * FROM resume_nodes WHERE run_id=? ORDER BY ordinal,node_id",
                (run_id,))]
            inputs = [] if not include_inputs else [dict(row) for row in self.db.execute(
                "SELECT * FROM resume_inputs WHERE run_id=? ORDER BY node_id,ordinal",
                (run_id,))]
            jobs = [] if not include_jobs else [dict(row) for row in self.db.execute(
                "SELECT * FROM resume_jobs WHERE run_id=? ORDER BY started_at,job_id",
                (run_id,))]
            outputs = [] if not include_outputs else [dict(row) for row in self.db.execute(
                "SELECT * FROM resume_node_outputs WHERE run_id=? ORDER BY node_id,ordinal",
                (run_id,))]
        return {"run": run, "nodes": nodes, "inputs": inputs, "jobs": jobs,
                "outputs": outputs}

    def resume_input_buckets(self, run_id: str) -> dict[str, list[tuple]]:
        """Count a run's inputs per node by own status and job state/profile.

        The resume plan classifies hundreds of thousands of rows; grouping them
        in SQL keeps that work to a few hundred aggregated rows.
        """
        with self._lock:
            rows = self.db.execute(
                "SELECT i.node_id, i.status, j.state, j.profile, COUNT(*)"
                " FROM resume_inputs i LEFT JOIN resume_jobs j ON j.job_id = i.job_id"
                " WHERE i.run_id=?"
                " GROUP BY i.node_id, i.status, j.state, j.profile"
                " ORDER BY i.node_id, i.status, j.state, j.profile", (run_id,)).fetchall()
        buckets = {}
        for node_id, status, job_state, job_profile, count in rows:
            buckets.setdefault(node_id, []).append((status, job_state, job_profile, count))
        return buckets

    def resume_input_summary(self, run_id: str, limit: int, allows) -> tuple[dict, dict]:
        """Sample inputs per node and count the values a scope rejects.

        Both come from one streamed scan: a stage can hold six figures of
        inputs, so only the sample and the per-bucket counters are retained.
        Scope rules are Python objects (CIDRs, hostname patterns), so the only
        exact test is per value.
        """
        if type(limit) is not int or limit < 1:
            raise CheckpointError("sample limit must be a positive integer")
        samples, outside = {}, {}
        with self._lock:
            cursor = self.db.execute(
                "SELECT i.node_id, i.input_id, i.value, i.status, i.job_id,"
                " j.state, j.profile, j.reason"
                " FROM resume_inputs i LEFT JOIN resume_jobs j ON j.job_id = i.job_id"
                " WHERE i.run_id=? ORDER BY i.node_id, i.ordinal", (run_id,))
            for node_id, input_id, value, status, job_id, job_state, job_profile, reason in cursor:
                rows = samples.setdefault(node_id, [])
                if len(rows) < limit:
                    rows.append({"input_id": input_id, "value": value, "status": status,
                                 "job_id": job_id, "job_state": job_state,
                                 "job_profile": job_profile, "job_reason": reason})
                if not allows(value):
                    key = (node_id, status, job_state, job_profile)
                    outside[key] = outside.get(key, 0) + 1
        return samples, outside

    def resume_job_summary(self, run_id: str,
                           limit: int) -> tuple[dict[str, int], dict[str, list[dict]]]:
        """Count a run's jobs per node and keep the first ``limit`` of each."""
        counts, samples = {}, {}
        with self._lock:
            cursor = self.db.execute(
                "SELECT node_id, job_id, state FROM resume_jobs WHERE run_id=?"
                " ORDER BY node_id, started_at, job_id", (run_id,))
            for node_id, job_id, state in cursor:
                counts[node_id] = counts.get(node_id, 0) + 1
                rows = samples.setdefault(node_id, [])
                if len(rows) < limit:
                    rows.append({
                        "job_id": job_id, "state": state,
                        "mode": "restart" if state in {"running", "interrupted", "queued"}
                        else ("blocked" if state == "blocked" else "skip")})
        return counts, samples

    def resume_blocked_job_reasons(self, run_id: str) -> dict[str, list[str]]:
        """Distinct blocked-job reasons per node, for jobs that own an input."""
        reasons = {}
        with self._lock:
            rows = self.db.execute(
                "SELECT i.node_id, j.reason FROM resume_inputs i"
                " JOIN resume_jobs j ON j.job_id = i.job_id"
                " WHERE i.run_id=? AND j.state='blocked'"
                " GROUP BY i.node_id, j.reason ORDER BY i.node_id, j.reason",
                (run_id,)).fetchall()
        for node_id, reason in rows:
            reasons.setdefault(node_id, []).append(reason or "job is blocked")
        return reasons

    def resume_job_page(self, run_id: str, after_job_id: str | None,
                        limit: int = 2000) -> list[dict]:
        """One page of a run's jobs for bounded scans, ordered by job id."""
        sql = ("SELECT job_id, node_id, reason, options_json FROM resume_jobs"
               " WHERE run_id=?")
        args = [run_id]
        if after_job_id is not None:
            sql += " AND job_id > ?"
            args.append(after_job_id)
        sql += " ORDER BY job_id LIMIT ?"
        args.append(limit)
        with self._lock:
            rows = [dict(row) for row in self.db.execute(sql, args)]
        return rows

    def outputs_for_nodes(self, run_id: str, node_ids) -> list[dict]:
        """Read node outputs for selected nodes only (a resume keeps a subtree)."""
        ids = [str(node_id) for node_id in node_ids]
        if not ids:
            return []
        with self._lock:
            rows = self.db.execute(
                "SELECT node_id,kind,value FROM resume_node_outputs WHERE run_id=?"
                " AND node_id IN (" + ",".join("?" for _ in ids) +
                ") ORDER BY node_id,ordinal", (run_id, *ids)).fetchall()
        return [dict(row) for row in rows]

    def list_runs(self, states=None, limit: int = 100) -> list[dict]:
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise CheckpointError("run limit must be from 1 to 1000")
        sql = "SELECT * FROM resume_runs"
        args = []
        if states:
            states = tuple(states)
            if any(state not in RUN_STATES for state in states):
                raise CheckpointError("unknown run state filter")
            sql += " WHERE state IN (" + ",".join("?" for _ in states) + ")"
            args.extend(states)
        sql += " ORDER BY created_at DESC LIMIT ?"
        args.append(limit)
        with self._lock:
            rows = [dict(row) for row in self.db.execute(sql, args)]
        for row in rows:
            row["spec"] = json.loads(row.pop("spec_json"))
        return rows

    def stage_durations(self, tool: str, *, limit: int = 10) -> list[float]:
        """Recent successful stage durations for one tool, newest first.

        Only stages that reached a successful or empty terminal state count:
        a killed or failed stage was cut off by the run deadline, so using it
        as a runtime would understate how long the work actually needs.
        """
        _require_text(tool, "stage tool", 128)
        if type(limit) is not int or not 1 <= limit <= 100:
            raise CheckpointError("duration limit must be from 1 to 100")
        with self._lock:
            rows = self.db.execute(
                "SELECT ended_at - started_at AS elapsed FROM resume_nodes "
                "WHERE tool=? AND state IN ('succeeded','empty') "
                "AND started_at IS NOT NULL AND ended_at IS NOT NULL "
                "AND ended_at > started_at ORDER BY ended_at DESC LIMIT ?",
                (tool, limit)).fetchall()
        return [float(row["elapsed"]) for row in rows]

    def jobs_for_run(self, run_id: str) -> list[dict]:
        with self._lock:
            return [dict(row) for row in self.db.execute(
                "SELECT * FROM resume_jobs WHERE run_id=? ORDER BY started_at,job_id",
                (run_id,))]

    def running_jobs(self) -> list[dict]:
        with self._lock:
            return [dict(row) for row in self.db.execute(
                "SELECT * FROM resume_jobs WHERE state IN ('queued','running','resuming') "
                "ORDER BY started_at,job_id")]

    def inputs_for_node(self, run_id: str, node_id: str) -> list[dict]:
        with self._lock:
            return [dict(row) for row in self.db.execute(
                "SELECT * FROM resume_inputs WHERE run_id=? AND node_id=? ORDER BY ordinal",
                (run_id, node_id))]

    def delete_run(self, run_id: str) -> bool:
        """Delete one run and its durable child rows.

        Callers must refuse a run that is still executing.  This removes only
        persisted checkpoint history; candidates, evidence and reports live in
        separate stores and are never touched.
        """
        _require_text(run_id, "run ID", 128)
        with self._transaction() as db:
            cursor = db.execute("DELETE FROM resume_runs WHERE run_id=?", (run_id,))
            deleted = cursor.rowcount == 1
        return deleted

    def prune(self, *, now: float | None = None, max_bytes: int | None = None) -> int:
        """Remove old terminal runs and old interrupted checkpoints.

        Active and running runs are never pruned.  If the database is still too
        large, the oldest terminal runs are removed until the cap is met.
        """
        current = self._now() if now is None else float(now)
        limit = self.max_bytes if max_bytes is None else max(1, int(max_bytes))
        removed = 0
        terminal_cutoff = current - RETENTION_TERMINAL_SECONDS
        interrupted_cutoff = current - RETENTION_INTERRUPTED_SECONDS
        with self._transaction() as db:
            for row in db.execute(
                    "SELECT run_id FROM resume_runs WHERE "
                    "(state IN ('succeeded','failed','killed') AND "
                    "COALESCE(ended_at,created_at) < ?) OR "
                    "(state IN ('interrupted','partial','blocked') AND "
                    "COALESCE(ended_at,created_at) < ?)",
                    (terminal_cutoff, interrupted_cutoff)).fetchall():
                db.execute("DELETE FROM resume_runs WHERE run_id=?", (row["run_id"],))
                removed += 1
        while self.size_bytes() > limit:
            with self._transaction() as db:
                row = db.execute(
                    "SELECT run_id FROM resume_runs WHERE state IN "
                    "('succeeded','failed','killed') ORDER BY COALESCE(ended_at,created_at) "
                    "LIMIT 1").fetchone()
                if row is None:
                    break
                db.execute("DELETE FROM resume_runs WHERE run_id=?", (row["run_id"],))
                removed += 1
        return removed

    def size_bytes(self) -> int:
        total = 0
        for suffix in ("", "-wal", "-shm"):
            try:
                total += Path(str(self.path) + suffix).stat().st_size
            except OSError:
                pass
        return total

    def checkpoint_count(self, job_id: str) -> int:
        with self._lock:
            return self.db.execute(
                "SELECT COUNT(*) FROM resume_checkpoints WHERE job_id=?",
                (job_id,)).fetchone()[0]
