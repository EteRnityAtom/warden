"""Scope rules and the authorization gate.

The single implementation lives in :mod:`warden.core`; this module is the
configuration-facing import path from the build plan.
"""

from __future__ import annotations

from ..core import Rejected, Scope, host_of, is_bare_host

__all__ = ["Rejected", "Scope", "host_of", "is_bare_host"]
