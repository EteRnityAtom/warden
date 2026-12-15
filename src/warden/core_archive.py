"""Results archive persistence, session import and snapshot restore."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import time
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from .errors import Rejected
from .store.candidates import URL_PREFIXES

LOGGER = logging.getLogger(__name__)


class ArchiveMixin:
    """Controller archive, session import and snapshot restore operations."""

    def start_results_archive(self, path=None, interval: float = 5.0):
        """Continuously write the live result set to a private SQLite archive."""
        from .environment import results_db_path

        if self._archive_task is not None:
            return self.results_db_status
        if interval <= 0:
            raise Rejected("archive interval must be positive")
        destination = (Path(path).expanduser() if path is not None else results_db_path())
        # Do not chmod an arbitrary existing directory supplied by the operator;
        # only a newly created archive directory gets the private mode.
        destination.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.results_db_path = destination
        self.results_db_status.update(enabled=True, path=str(destination), state="waiting", error="")
        self._archive_dirty = True
        self._archive_task = asyncio.create_task(self._archive_loop(interval))
        return self.results_db_status

    async def _archive_loop(self, interval: float) -> None:
        while not self.closing:
            await asyncio.sleep(interval)
            if self._archive_dirty and not self.closing:
                await self._archive_once()

    async def _archive_once(self) -> None:
        if self.results_db_path is None:
            return
        from .persistence import capture

        self._archive_dirty = False
        self.results_db_status.update(state="saving", error="")
        from .osint import _valid_address

        osint_records = [dict(row) for row in self.osint.records.values()
                         if row.get("kind") != "address" or _valid_address(str(row.get("value", "")))]
        # Only a fetch that actually produced a status is an observation; a
        # queued page whose request failed has a page count but no code.
        osint_hosts = [
            {"host": host, "status": code,
             "pages": self.osint.host_pages.get(host, 0)}
            for host, code in sorted(self.osint.host_status.items())
        ]
        try:
            snapshot = capture(self)
            result = await asyncio.to_thread(snapshot.save, str(self.results_db_path), True)
            await asyncio.to_thread(self._archive_osint, self.results_db_path,
                                    osint_records, osint_hosts)
        except asyncio.CancelledError:
            self._archive_dirty = True
            raise
        except Exception as exc:  # noqa: BLE001 - one failed archive must not stop scans
            LOGGER.warning("results archive save failed", exc_info=True)
            self._archive_dirty = True
            self.results_db_status.update(state="error", error=str(exc)[:400])
            return
        self.results_db_status.update(state="ready", saves=self.results_db_status["saves"] + 1,
                                      last_saved=time.time(), error="",
                                      jobs=result.get("jobs", 0),
                                      candidates=result.get("candidates", 0),
                                      runs=len(self.runs), osint=len(osint_records))

    @staticmethod
    def _archive_osint(path: Path, records: list[dict], hosts=()) -> None:
        import sqlite3

        def status_of(value):
            return value if type(value) is int and 100 <= value <= 599 else None

        def pages_of(value):
            return value if type(value) is int and value > 0 else 0

        with sqlite3.connect(path) as db:
            db.execute("CREATE TABLE IF NOT EXISTS osint_records(kind TEXT, value TEXT, "
                       "host TEXT, first_seen REAL, last_seen REAL, count INTEGER, "
                       "sources TEXT, hosts TEXT, PRIMARY KEY(kind,value))")
            db.execute("DELETE FROM osint_records")
            db.executemany("INSERT INTO osint_records VALUES(?,?,?,?,?,?,?,?)", [
                (row.get("kind"), row.get("value"), row.get("host"), row.get("first_seen"),
                 row.get("last_seen"), row.get("count", 0), json.dumps(row.get("sources", [])),
                 json.dumps(row.get("hosts", []))) for row in records
                if row.get("kind") and row.get("value")])
            # The crawler's per-host observations are memory-only unless they
            # are written with the records.  Persist both the numeric status
            # and page count so a restored session can show real codes.
            db.execute("CREATE TABLE IF NOT EXISTS osint_hosts(host TEXT PRIMARY KEY, "
                       "status INTEGER, pages INTEGER)")
            db.execute("DELETE FROM osint_hosts")
            db.executemany("INSERT OR REPLACE INTO osint_hosts VALUES(?,?,?)", [
                (row.get("host"), status_of(row.get("status")), pages_of(row.get("pages")))
                for row in hosts
                if isinstance(row, dict) and isinstance(row.get("host"), str)
                and row.get("host")])
            db.commit()

    async def session_import(self, path: str) -> dict:
        """Reopen an archived results session in this live workspace.

        The archive is the daemon's own results database. Candidates stream in
        batches so a large session never materializes as one list; the archived
        OSINT records are merged once the candidate rows have landed. Reopening
        replaces the live candidate log, so importing the same archive twice is
        idempotent instead of doubling every row.
        """
        if not self.authorized or self.closing:
            raise Rejected("authorization gate is closed or daemon is shutting down")
        if not isinstance(path, str) or not path.strip():
            raise Rejected("session archive path is required")
        from .store import archive

        resolved = await asyncio.to_thread(archive.open_archive, path)
        if self.jobs:
            raise Rejected("cannot reopen a session while jobs exist; start a new session first")
        added = {"candidates": 0, "osint": 0, "osint_hosts": 0}
        stats: dict = {}
        # Hold the archive writer: a snapshot of a half-imported store would
        # checkpoint thousands of rows into the results database.
        self._archive_dirty = False
        # Reopening is a replace, not a merge: a second import of the same
        # archive must leave the same number of candidates behind. A prune
        # record from the previous log no longer describes any imported row.
        self.candidates = []
        self._last_auto_prune = None
        self._candidate_store.delete_meta("last_auto_prune")

        def load_candidates():
            batch = []
            for row in archive.stream_candidates(resolved, self.scope, stats=stats):
                batch.append(row)
                if len(batch) >= archive.BATCH:
                    self.candidates.extend(batch)
                    added["candidates"] += len(batch)
                    batch.clear()
            if batch:
                self.candidates.extend(batch)
                added["candidates"] += len(batch)

        try:
            await asyncio.to_thread(load_candidates)
            records = await asyncio.to_thread(archive.read_osint, resolved, self.scope, stats=stats)
            hosts = await asyncio.to_thread(archive.read_osint_hosts, resolved, self.scope,
                                            stats=stats)
            added["osint"] = self.osint.restore(records, hosts=hosts)
            added["osint_hosts"] = len(hosts)
        finally:
            # A failed import still leaves a partial log that must be archived.
            self._archive_dirty = True
        self._invalidate_surface()
        self.event("session_imported", archive=str(resolved),
                   candidates=added["candidates"], osint=added["osint"],
                   osint_hosts=added["osint_hosts"])
        return {"path": str(resolved), "candidates": added["candidates"],
                "osint": added["osint"], "osint_hosts": added["osint_hosts"],
                "candidates_total": len(self.candidates),
                "osint_total": len(self.osint.records),
                "skipped": stats.get("skipped", 0),
                "truncated": bool(stats.get("truncated"))}

    async def restore_async(self, path: str, dry_run: bool = False) -> dict:
        """Merge an explicitly saved snapshot into this daemon.

        The snapshot is read and verified off the event loop. Its own scope
        rules, monitors, runs, keys and events are never imported; every kept
        row must match the running daemon's current scope.
        """
        if not self.authorized:
            raise Rejected("authorization gate is closed")
        if type(dry_run) is not bool:
            raise Rejected("dry run must be true or false")
        if self.closing:
            raise Rejected("daemon is closing")
        from .store.restore import read_snapshot

        parsed = await asyncio.to_thread(read_snapshot, path, self.scope)
        return self._apply_restore(parsed, dry_run)

    @staticmethod
    def _restore_candidate_key(candidate: dict) -> tuple:
        """Exact restore identity for non-findings, including kind and raw."""
        raw = candidate.get("raw") or ""
        return (candidate.get("tool"), candidate.get("profile", "unauth"),
                candidate.get("kind"), candidate.get("value"),
                hashlib.sha256(raw.encode()).hexdigest())

    def _restore_candidate_surface(self, candidate: dict) -> None:
        from .core import host_of

        kind, value = candidate["kind"], candidate["value"]
        if kind == "service":
            self.services.add(value)
            self.assets.add(host_of(value))
        elif value.startswith(URL_PREFIXES):
            self.endpoints.add(value)
            self.assets.add(host_of(value))
            for name, _ in parse_qsl(urlsplit(value).query, keep_blank_values=True):
                self.parameters.add((value, name))
        elif kind == "asset":
            self.assets.add(value.lower())

    def _apply_restore(self, parsed: dict, dry_run: bool) -> dict:
        from .core import Job

        added = {name: 0 for name in
                 ("jobs", "candidates", "assets", "endpoints", "parameters", "services")}
        skipped = {**parsed["skipped"], "duplicate": 0, "capacity": 0}
        snapshot_sha = parsed.get("sha256", "")
        restored_at = time.time()
        provenance = {"origin": "restored", "snapshot_sha256": snapshot_sha,
                      "snapshot_path": parsed["path"], "restored_at": restored_at}
        jobs_remaining = (None if not self.state_limits["jobs"]
                          else self.state_limits["jobs"] - len(self.jobs))
        for row in parsed["jobs"]:
            identity = row["id"]
            if identity in self.jobs:
                continue
            if jobs_remaining is not None and added["jobs"] >= jobs_remaining:
                skipped["capacity"] += 1
                continue
            added["jobs"] += 1
            if dry_run:
                continue
            job = Job(identity, row["tool"], row["target"], [],
                      profile=row["profile"], state=row["state"], started=row["started"],
                      ended=row["ended"], last_output=row["last_output"],
                      returncode=row["returncode"], lines=row["lines"], candidates=0,
                      dropped=row["dropped"], attempts=row["attempts"],
                      rss_bytes=row["rss_bytes"], cpu_seconds=row["cpu_seconds"],
                      reason=row["reason"], cause=row["cause"],
                      remediation=row["remediation"], requests_sent=row["requests_sent"],
                      rate=row["rate"])
            job.native_mode = self.native_mode
            self.jobs[identity] = job

        for name in ("assets", "endpoints", "services"):
            incoming = set(parsed[name])
            target = getattr(self, name)
            added[name] = len(incoming - target)
            if not dry_run:
                target.update(incoming)
        incoming = {tuple(pair) for pair in parsed["parameters"]}
        added["parameters"] = len(incoming - self.parameters)
        if not dry_run:
            self.parameters.update(incoming)

        candidates_remaining = (None if self.max_candidates is None
                                else self.max_candidates - len(self.candidates))
        seen_findings = set()
        seen_restore = {self._restore_candidate_key(candidate) for candidate in self.candidates}
        merged = 0
        for candidate in parsed["candidates"]:
            finding = candidate["kind"] == "finding_candidate"
            if finding:
                self._prepare_finding(candidate, provenance=provenance)
                marker = candidate["finding_id"]
                anchor = self._finding_anchor(candidate)
                if marker in seen_findings or anchor is not None:
                    skipped["duplicate"] += 1
                    if not dry_run and anchor is not None:
                        if self._record_restore_observation(anchor, candidate, parsed):
                            merged += 1
                    continue
            else:
                marker = self._restore_candidate_key(candidate)
                if marker in seen_restore:
                    skipped["duplicate"] += 1
                    continue
            if (candidates_remaining is not None
                    and added["candidates"] >= candidates_remaining):
                skipped["capacity"] += 1
                continue
            if finding:
                seen_findings.add(marker)
            else:
                seen_restore.add(marker)
            added["candidates"] += 1
            if dry_run:
                continue
            self.candidates.append(candidate)
            job = self.jobs.get(candidate["job"])
            if job is not None:
                job.candidates += 1
            if finding:
                self._register_finding(candidate)
                self.candidates.persist(candidate)
            else:
                key = self._candidate_key(candidate["tool"], candidate.get("profile", "unauth"),
                                          candidate["value"])
                self.candidate_index[key] = candidate
                self.seen_candidates.add(key)
            self._restore_candidate_surface(candidate)

        if not dry_run and (any(added.values()) or merged):
            self._archive_dirty = True
            self._invalidate_surface()
            self.event("restore", path=parsed["path"], snapshot_sha256=snapshot_sha,
                       merged=merged, **added)
        return {"path": parsed["path"], "dry_run": dry_run, "restored": added,
                "skipped": skipped, "merged": merged,
                "truncated": parsed.get("truncated", False),
                "candidates_total": len(self.candidates) + (added["candidates"] if dry_run else 0),
                "jobs_total": len(self.jobs) + (added["jobs"] if dry_run else 0)}
