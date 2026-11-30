"""Snapshot reviewed HTTP-only Nuclei templates into a private tmpfs bundle."""

from __future__ import annotations

import tempfile
from pathlib import Path

import yaml

ALLOWED_KEYS = {"id", "info", "http", "requests", "variables", "constants",
                "stop-at-first-match", "self-contained", "signature"}
# A curated default selection is ~1.25k files (the full pinned checkout is
# ~14.5k). The file count is bounded to keep the tmpfs bundle small; the total
# and per-file sizes below remain the limits that actually protect memory.
MAX_BUNDLE_FILES = 2000


def _roots(selection: str) -> list[Path]:
    """Resolve each comma-separated selection to a real path.

    A recipe's default selection is several curated directories inside the
    provisioned checkout, passed as one comma-separated value because Nuclei's
    ``-t`` accepts it directly.
    """
    from ..core import Rejected

    items = [part.strip() for part in str(selection).split(",") if part.strip()]
    if not items:
        raise Rejected("template selection is empty")
    roots = []
    for item in items:
        requested = Path(item).expanduser()
        if requested.is_symlink():
            raise Rejected("template selection must not be a symlink")
        roots.append(requested.resolve(strict=True))
    return roots


def stage_http_templates(selection: str, *, skip_non_http: bool = False):
    """Stage a selection as an HTTP-only, read-only template bundle.

    ``skip_non_http`` is used for Warden's own curated default: the curated
    directories also hold a few flow/DNS templates, and a broad default must
    not fail because of them. They are left out of the bundle, so the meter
    still only ever runs HTTP templates. An explicit selection stays strict:
    a hand-picked file whose protocol the meter cannot run is refused.
    """
    from ..core import Rejected

    roots = _roots(selection)
    temporary = tempfile.TemporaryDirectory(prefix="warden-templates-", dir="/dev/shm")
    destination = Path(temporary.name)
    total, count, templates = 0, 0, 0
    keep_names = len(roots) > 1
    try:
        for source in roots:
            files = (source,) if source.is_file() else source.rglob("*")
            for path in files:
                if path.is_symlink():
                    raise Rejected("template bundles must not contain symlinks")
                if not path.is_file():
                    continue
                count += 1
                if count > MAX_BUNDLE_FILES:
                    raise Rejected(f"template bundle exceeds {MAX_BUNDLE_FILES} files; "
                                   "select a smaller template set")
                with path.open("rb") as stream:
                    data = stream.read(20_000_001)
                total += len(data)
                if len(data) > 20_000_000 or total > 64_000_000:
                    raise Rejected("template bundle exceeds its file or total size limit")
                if path.suffix.lower() in {".yaml", ".yml"}:
                    if len(data) > 2_000_000:
                        raise Rejected("individual YAML template exceeds 2 MB")
                    try:
                        records = list(yaml.safe_load_all(data))
                    except yaml.YAMLError as exc:
                        raise Rejected(f"invalid template YAML: {path.name}") from exc
                    http_only = all(
                        isinstance(record, dict) and not set(record) - ALLOWED_KEYS and
                        (record.get("http") or record.get("requests"))
                        for record in records)
                    if not http_only:
                        if skip_non_http:
                            continue
                        raise Rejected("the request meter permits HTTP-only Nuclei templates; "
                                       "other protocols and executable flows require separate adapters")
                    templates += 1
                if not source.is_dir():
                    relative = Path(path.name)
                elif keep_names:
                    relative = source.name / path.relative_to(source)
                else:
                    relative = path.relative_to(source)
                target = destination / relative
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                target.write_bytes(data)
                target.chmod(0o600)
        if not templates:
            raise Rejected("selection contains no HTTP YAML templates")
        return temporary, str(destination)
    except BaseException:
        temporary.cleanup()
        raise
