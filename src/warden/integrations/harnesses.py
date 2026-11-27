"""Kit harness integration.

The harness reader is read-only and always invokes ``bash <path>``: the
``/mnt/c`` mount is not reliably executable, so the shebang bit is never
trusted. Nothing here writes to the Windows-side kit.
"""

from __future__ import annotations

from ..harness import HarnessReader

__all__ = ["HarnessReader"]
