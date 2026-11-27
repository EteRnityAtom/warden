"""Self-heal subsystem: failure taxonomy, remediation policy, job supervision."""

from .remediate import (
                        backoff,
                        circuit_open,
                        halve_rate,
                        request_may_change_state,
                        retryable,
)
from .supervisor import Supervisor, health_report
from .taxonomy import REMEDIATIONS, classify, diagnose

__all__ = ["REMEDIATIONS", "Supervisor", "backoff", "circuit_open", "classify",
           "diagnose", "halve_rate", "health_report", "request_may_change_state",
           "retryable"]
