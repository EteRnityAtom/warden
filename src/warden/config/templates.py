"""Snapshot reviewed HTTP-only Nuclei templates into a private tmpfs bundle."""

from __future__ import annotations

import tempfile
from pathlib import Path

import yaml

ALLOWED_KEYS = {"id", "info", "http", "requests", "variables", "constants",
                "stop-at-first-match", "self-contained", "signature"}


def stage_http_templates(selection: str):
    from ..core import Rejected

    requested = Path(selection).expanduser()
    if requested.is_symlink():
        raise Rejected("template selection must not be a symlink")
    source = requested.resolve(strict=True)
    files = (source,) if source.is_file() else source.rglob("*")
    temporary = tempfile.TemporaryDirectory(prefix="warden-templates-", dir="/dev/shm")
    destination = Path(temporary.name)
    total, count, templates = 0, 0, 0
    try:
        for path in files:
            if path.is_symlink():
                raise Rejected("template bundles must not contain symlinks")
            if not path.is_file():
                continue
            count += 1
            if count > 1000:
                raise Rejected("template bundle exceeds 1000 files")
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
                for record in records:
                    if (not isinstance(record, dict) or set(record) - ALLOWED_KEYS or
                            not (record.get("http") or record.get("requests"))):
                        raise Rejected("the request meter permits HTTP-only Nuclei templates; "
                                       "other protocols and executable flows require separate adapters")
                templates += 1
            relative = path.relative_to(source) if source.is_dir() else Path(path.name)
            target = destination / relative
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            target.write_bytes(data)
            target.chmod(0o600)
        if not templates:
            raise Rejected("selection contains no HTTP YAML templates")
        return temporary, str(destination if source.is_dir() else destination / source.name)
    except BaseException:
        temporary.cleanup()
        raise
