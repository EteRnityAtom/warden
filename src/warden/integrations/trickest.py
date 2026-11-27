"""Trickest integration points.

Mode A is local data mining of the public Trickest repositories. Mode B is the
gated hosted engine: the operator supplies a per-workflow binding, Warden gates
seeds before submission and re-gates every downloaded candidate on ingest.
Trickest has no native allowlist, so a recursive workflow's internal probes can
never be gated by Warden; the binding must therefore assert a non-recursive
workflow and the client sign-off is recorded with the run.
"""

from __future__ import annotations

from ..trickest_hosted import (
                               Binding,
                               checked_seeds,
                               config_for,
                               load_binding,
                               reference_for,
)
from ..trickest_sources import SOURCES, sync_sources

__all__ = ["SOURCES", "Binding", "checked_seeds", "config_for", "load_binding",
           "reference_for", "sync_sources"]
