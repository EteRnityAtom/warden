"""Per-job supervision: stall detection, resource sampling, health reporting."""

from __future__ import annotations

import time


class Supervisor:
    """Watches one running process without ever blocking the event loop."""

    def __init__(self, stall_timeout: float):
        if stall_timeout < 0:
            raise ValueError("stall timeout must not be negative")
        self.stall_timeout = stall_timeout

    def interval(self) -> float:
        if self.stall_timeout == 0:
            return 0.5
        return min(0.5, max(0.1, self.stall_timeout / 4))

    def stalled(self, last_output: float | None, started: float | None) -> bool:
        if self.stall_timeout == 0:
            return False
        reference = max(last_output or 0, started or 0)
        if not reference:
            return False
        return time.time() - reference > self.stall_timeout

    @staticmethod
    def sample(process) -> tuple[int, float] | None:
        """Return (rss bytes, cpu seconds) or None when the process is gone."""
        from .processes import sample_tree

        sample = sample_tree(process)
        return sample[:2] if sample is not None else None

    def next_timeout(self) -> float:
        """Backing off a stall doubles the interval the job will tolerate."""
        if self.stall_timeout == 0:
            return 0.0
        return min(86_400.0, self.stall_timeout * 2)


def health_report(controller) -> dict:
    """Aggregate self-heal state for the ``health`` command and the TUI."""
    from .remediate import CIRCUIT_COOLDOWN, CIRCUIT_THRESHOLD, circuit_open

    opened = getattr(controller, "circuit_opened", {})
    cooldown = getattr(controller, "circuit_cooldown", CIRCUIT_COOLDOWN)
    circuits = []
    for (tool, host, cause), count in sorted(controller.failures.items()):
        is_open = circuit_open(controller.failures, tool, host,
                               opened=opened, cooldown=cooldown)
        circuits.append({"tool": tool, "host": host, "cause": cause,
                         "failures": count, "circuit_open": is_open,
                         "half_open": count >= CIRCUIT_THRESHOLD and not is_open})
    jobs = []
    for job in controller.jobs.values():
        if job.state in {"failed", "quarantined", "killed"}:
            jobs.append({"job": job.id, "tool": job.tool, "target": job.target,
                         "targets": list(job.stdin_targets) if job.stdin_targets else [job.target],
                         "failed_hosts": sorted(job.failed_hosts),
                         "state": job.state,
                         "cause": job.cause, "reason": job.reason,
                         "remediation": job.remediation, "attempts": job.attempts})
    return {
        "running": sum(job.state == "running" for job in controller.jobs.values()),
        "queued": sum(job.state == "queued" for job in controller.jobs.values()),
        "quarantined": sum(job.state == "quarantined" for job in controller.jobs.values()),
        "parallel": controller.parallel,
        "host_parallel": controller.host_parallel,
        "reserved_rate": controller.reserved_rate,
        "rate_cap": controller.rate_cap,
        "failed_jobs": jobs[-50:],
        "tool_health": circuits,
        "remediations": {cause: controller_remediation(cause)
                         for cause in {row["cause"] for row in jobs if row["cause"]}},
    }


def controller_remediation(cause: str) -> str:
    from .taxonomy import REMEDIATIONS

    return REMEDIATIONS.get(cause, REMEDIATIONS["runner"])


__all__ = ["Supervisor", "controller_remediation", "health_report"]
