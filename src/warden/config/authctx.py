"""Auth-context profiles: private, session-scoped HTTP header sets.

Profiles are re-runnable (the same name can be submitted again) and diffable
through ``profile-diff``. Header material is written to a 0600 file in
``/dev/shm`` for the duration of a job and unlinked afterwards; it is never
placed in argv or in the snapshot.
"""

from __future__ import annotations

from ..profiles import ProfileStore

__all__ = ["ProfileStore"]
