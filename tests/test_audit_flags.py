"""The native-flag audit must plan every registered adapter.

``audit_tui_native_forms.py`` imports ``FLAGS`` and indexes it by adapter name,
so a newly registered adapter with no entry surfaced as
``KeyError: 'deep-crawler'`` after the rest of the roster had already reported.
Keeping the two rosters equal here names the drift at its source instead.
"""
import sys
from pathlib import Path

from warden.adapters.registry import ADAPTERS

PROJECT = Path(__file__).resolve().parents[1]


def audit_flags():
    scripts = str(PROJECT / 'scripts')
    sys.path.append(scripts)
    try:
        import audit_live_flags
    finally:
        sys.path.remove(scripts)
    return audit_live_flags.FLAGS


def test_every_registered_adapter_has_a_reviewed_flag_plan():
    flags = audit_flags()

    assert set(flags) == set(ADAPTERS), (
        f"missing plans: {sorted(set(ADAPTERS) - set(flags))}; "
        f"stale plans: {sorted(set(flags) - set(ADAPTERS))}")
    assert all(isinstance(text, str) for text in flags.values())
