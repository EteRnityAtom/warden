"""Allow ``python -m warden`` to start the console.

The daemon is re-spawned as ``sys.executable -m warden`` (see
``workspaces.py``) so a protected build, where ``warden.cli`` is a compiled
extension module, can still launch itself: extension modules are importable
but cannot be executed as ``__main__``.
"""

from .cli import main

raise SystemExit(main())
