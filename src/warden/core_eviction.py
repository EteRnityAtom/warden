"""Candidate eviction, dead-inventory pruning and workspace clearing."""

from __future__ import annotations

import asyncio
import logging
import time

from .errors import Rejected

LOGGER = logging.getLogger(__name__)


class EvictionMixin:
    """Controller retention and eviction operations."""

    def _candidate_capacity_reached(self) -> bool:
        return (self.max_candidates is not None
                and len(self.candidates) >= self.max_candidates)

    def _make_candidate_room(self, kind: str) -> bool:
        """Make room for one kind by pruning the lowest-value over-quota row.

        A kind may borrow idle quota while the log has room. Once the log is
        full, an over-quota kind or a lower-priority kind gives up its oldest
        row. Findings are highest priority and verified findings are never
        auto-pruned.
        """
        if self.max_candidates is None or len(self.candidates) < self.max_candidates:
            return True
        if self.max_candidates <= 3:
            return False
        from .capacity import CANDIDATE_KIND_PRIORITY, candidate_kind_limits

        limits = candidate_kind_limits(self.max_candidates) or {}
        counts = self.candidates.kind_counts()
        unused = sum(max(0, limits.get(name, 0) - counts.get(name, 0))
                     for name in limits if name != kind)
        if counts.get(kind, 0) >= limits.get(kind, 0) + unused:
            return False
        new_priority = CANDIDATE_KIND_PRIORITY.get(kind, 0)
        donors = [(name, count) for name, count in counts.items()
                  if name != kind and count > 0
                  and (count > limits.get(name, 0)
                       or CANDIDATE_KIND_PRIORITY.get(name, 0) < new_priority)]
        if not donors:
            return False
        over = [(name, count) for name, count in donors
                if count > limits.get(name, 0)]
        pool = over or donors
        victim = min(pool, key=lambda item: (
            CANDIDATE_KIND_PRIORITY.get(item[0], 0), -item[1], item[0]))[0]
        ids = self.candidates.oldest_ids(
            victim, 1, allow_verified=victim != "finding_candidate")
        if not ids:
            return False
        deleted = self.candidates.delete_ids(ids)
        if not deleted.get("removed"):
            return False
        self.candidate_evictions += deleted["removed"]
        for key in self.candidate_index.discard_encoded(deleted.get("removed_keys", ())):
            self.seen_candidates.discard(key)
        self._invalidate_surface()
        self._archive_dirty = True
        self.event("candidate_evicted", reason="candidate buffer full: kind limit",
                   victim_kind=victim, replaced_by=kind, removed=deleted["removed"])
        return True

    def _finish_run_probe_coverage(self, jobs) -> None:
        """Queue the hosts a finished run's successful HTTP probes covered."""
        from .core_surface import _surface_host_of

        if not self.auto_prune_dead or self.closing:
            return
        hosts = set()
        for job in jobs:
            if job.tool != "httpx" or job.state != "succeeded":
                continue
            # Batched probes carry every input on the job; target alone is
            # only the first batch member. Standalone jobs use target.
            targets = getattr(job, "stdin_targets", None) or [job.target]
            # A host whose probe timed out or was otherwise unreachable has no
            # verification outcome, so pruning a batch that also succeeded for
            # other hosts must not delete its inventory.
            failed = {str(host).lower() for host in getattr(job, "failed_hosts", ())}
            for target in targets:
                host = _surface_host_of(target)
                if host and host.lower() not in failed:
                    hosts.add(host)
        if not hosts:
            return
        self._prune_hosts_pending.update(hosts)
        self._schedule_dead_prune()

    def _schedule_dead_prune(self) -> None:
        """Scan once for every covered host queued so far."""
        if not self._prune_hosts_pending:
            return
        task = self._prune_task
        if task is not None and not task.done():
            return

        async def prune() -> None:
            try:
                # Let a burst of batched probe jobs finish before one scan.
                # This keeps pruning prompt without scanning the log per job.
                await asyncio.sleep(1.0)
                while True:
                    hosts, self._prune_hosts_pending = self._prune_hosts_pending, set()
                    if not hosts:
                        break
                    epoch = self._prune_epoch
                    result = await asyncio.to_thread(self.prune_dead_candidates, hosts)
                    if epoch != self._prune_epoch:
                        continue
                    record = {"time": time.time(),
                              "removed": result.get("removed", 0),
                              "covered_hosts": result.get("covered_hosts"),
                              "live_hosts": result.get("live_hosts")}
                    self._last_auto_prune = record
                    try:
                        await asyncio.to_thread(self._candidate_store.set_meta,
                                                "last_auto_prune", record)
                    except Exception as exc:  # noqa: BLE001 - the scan already happened
                        LOGGER.warning("failed to persist automatic prune record",
                                       exc_info=True)
                        self.event("auto_prune_record_failed",
                                   error=f"{type(exc).__name__}: {exc}"[:300])
                    self.event("dead_candidates_pruned", auto=True, **result)
                    if not self._prune_hosts_pending:
                        break
            except Exception as exc:  # noqa: BLE001 - cleanup must not fail a run
                LOGGER.warning("automatic dead-candidate prune failed", exc_info=True)
                self.event("dead_prune_failed",
                           error=f"{type(exc).__name__}: {exc}"[:300])
            finally:
                self._prune_task = None

        self._prune_task = asyncio.create_task(prune())

    def _forget_candidate_indexes(self) -> None:
        """Forget dedupe state so a pruned value can be discovered again."""
        if hasattr(self, "candidate_index"):
            self.candidate_index.clear()
        if hasattr(self, "seen_candidates"):
            self.seen_candidates.clear()

    def prune_dead_candidates(self, hosts: set[str] | None = None) -> dict:
        """Delete inventory whose host never answered with an HTTP status."""
        from .core_surface import _surface_endpoint_probe, _surface_host_of

        covered = ({host for host in hosts if isinstance(host, str) and host}
                   if hosts is not None else None)
        live = {host for host, code in dict(self.osint.host_status or {}).items()
                if (covered is None or host in covered)
                and type(code) is int and 200 <= code <= 500}
        for candidate in self.candidates:
            if candidate.get("kind") not in {"endpoint", "finding_candidate"}:
                continue
            value = candidate.get("value")
            if not isinstance(value, str) or not value:
                continue
            host = _surface_host_of(value)
            if host is None or (covered is not None and host not in covered):
                continue
            status, _size = _surface_endpoint_probe(candidate)
            if status is not None and 200 <= status <= 500:
                live.add(host)

        def dead(candidate: dict) -> bool:
            if candidate.get("kind") not in {"asset", "service", "endpoint"}:
                return False
            value = candidate.get("value")
            host = _surface_host_of(value) if isinstance(value, str) else None
            if not host or (covered is not None and host not in covered):
                return False
            return host not in live

        result = self._candidate_store.prune(dead)
        self._forget_candidate_indexes()
        self._invalidate_surface()
        self._archive_dirty = True
        return {**result, "live_hosts": len(live),
                "covered_hosts": len(covered) if covered is not None else None,
                "candidates": len(self._candidate_store),
                "assets": len(self.assets)}

    def active_jobs(self) -> list:
        """Jobs still queued, running or in a running fallback attempt."""
        return [job for job in self.jobs.values()
                if job.state in {"queued", "running"}
                or job.options.get("fallback_state") == "running"]

    async def stop_jobs(self) -> dict:
        """Cancel every active job so a destructive database action can run."""
        stopped = [job.id for job in self.active_jobs()]
        for job_id in stopped:
            await self.kill(job_id)
        remaining = [job.id for job in self.active_jobs()]
        self.event("jobs_stopped", stopped=len(stopped), remaining=len(remaining))
        return {"stopped": len(stopped), "remaining": len(remaining),
                "jobs": stopped}

    def clear_database(self) -> dict:
        """Delete every candidate and OSINT record in this workspace log."""
        active = self.active_jobs()
        if active:
            raise Rejected(f"delete all data is blocked while {len(active)} job(s) are "
                           "queued or running; stop the jobs first")
        removed = len(self._candidate_store)
        self._candidate_store.clear()
        self._last_auto_prune = None
        self._prune_hosts_pending.clear()
        self._prune_epoch += 1
        self._candidate_store.delete_meta("last_auto_prune")
        self.osint.clear()
        self._forget_candidate_indexes()
        self._invalidate_surface(drop=True)
        self._archive_dirty = True
        return {"removed": removed, "candidates": len(self._candidate_store),
                "assets": len(self.assets), "endpoints": len(self.endpoints)}
