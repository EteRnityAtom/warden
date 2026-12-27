"""Point-in-time in-memory snapshots; disk work never runs on the daemon loop."""

from __future__ import annotations

import asyncio
import copy
import time


def capture(controller):
    """Copy mutable state without yielding, before handing it to a worker.

    Tasks, subprocesses, credentials and locks are never copied or serialized.
    Snapshot capture is bounded by the configured live buffers; only the disk
    writer runs in a thread, never an iterator over the live controller.
    """
    snapshot = copy.copy(controller)
    snapshot.jobs = {}
    for identity, job in controller.jobs.items():
        frozen = copy.copy(job)
        frozen.options = copy.deepcopy(job.options)
        frozen.command = list(job.command)
        frozen.requests_sent = job.view()["requests_sent"]
        frozen.meter = None
        frozen.auth_headers = ()
        frozen.auth_file = frozen.process = frozen.task = None
        frozen.reaped_process = None
        frozen.secret_files = []
        frozen.tool_workspace = frozen.template_bundle = frozen.local_document = None
        snapshot.jobs[identity] = frozen
    # Candidates stream from the durable log; deep-copying the full result set
    # here would recreate the memory spike the log exists to remove.
    source = getattr(controller, "candidates", None)
    snapshot._candidate_source = (source.snapshot_view()
                                  if hasattr(source, "snapshot_view")
                                  else copy.deepcopy(source))
    # Events are append-only immutable dictionaries; freeze the bounded ring
    # with a shallow ordered dict instead of deep-copying every retained
    # event on each periodic archive save. Coverage/failure counters are flat.
    from .core import EventLog

    source_events = controller.events
    events = EventLog(max_output=source_events.max_output,
                      max_total=source_events.max_total)
    events._events.update(source_events._events)
    events._output_seqs.extend(source_events._output_seqs)
    events.evicted = source_events.evicted
    snapshot.events = events
    snapshot.tool_coverage = {key: dict(value)
                              for key, value in controller.tool_coverage.items()}
    snapshot.failures = dict(controller.failures)
    snapshot.circuit_opened = dict(getattr(controller, "circuit_opened", {}))
    surface_max = getattr(snapshot._candidate_source, "_max_id", None)
    for name in ("assets", "endpoints", "parameters", "services"):
        surface = getattr(controller, name)
        pin = getattr(surface, "snapshot", None)
        setattr(snapshot, name, pin(surface_max) if callable(pin) else set(surface))
    snapshot.runs = {key: copy.deepcopy({k: v for k, v in row.items() if k != "task"})
                     for key, row in controller.runs.items()}
    snapshot.monitors = {key: copy.deepcopy({k: v for k, v in row.items() if k != "task"})
                         for key, row in controller.monitors.items()}
    snapshot.schedules = {key: copy.deepcopy({k: v for k, v in row.items() if k != "task"})
                          for key, row in controller.schedules.items()}
    snapshot.coverage = copy.copy(controller.coverage)
    snapshot.coverage.records = copy.deepcopy(controller.coverage.records)
    snapshot.evidence = copy.copy(controller.evidence)
    snapshot.evidence.records = copy.deepcopy(controller.evidence.records)
    snapshot.tool_reports = copy.deepcopy(controller.tool_reports)
    snapshot.snapshot_at = time.time()
    snapshot.secrets = snapshot.profiles = snapshot.journal = snapshot.notifier = snapshot._scheduler = None
    return snapshot


async def write(controller, operation: str, *args, **kwargs):
    if operation not in {"save", "export"}:
        raise ValueError("unsupported snapshot operation")
    snapshot = capture(controller)
    task = asyncio.create_task(asyncio.to_thread(getattr(snapshot, operation), *args, **kwargs))
    try:
        result = await asyncio.shield(task)
    except asyncio.CancelledError:
        # An explicit save must finish its atomic write/cleanup before shutdown.
        await task
        raise
    return {**result, "snapshot_at": snapshot.snapshot_at}
