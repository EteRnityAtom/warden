"""Bounded regular-file reads for operator-supplied text and JSON."""

import json
import os
import stat
from pathlib import Path


def read_text(path: str | Path, limit: int = 1_000_000) -> str:
    from ..core import Rejected

    descriptor = None
    try:
        descriptor = os.open(Path(path).expanduser(), os.O_RDONLY | os.O_NONBLOCK)
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise Rejected(f"input must be a regular file of at most {limit} bytes")
        with os.fdopen(descriptor, "rb") as stream:
            descriptor = None
            content = stream.read(limit + 1)
        if len(content) > limit:
            raise Rejected(f"input exceeds {limit} bytes")
        return content.decode("utf-8-sig")
    except (OSError, UnicodeError) as exc:
        raise Rejected("cannot read the UTF-8 input file") from exc
    finally:
        if descriptor is not None:
            os.close(descriptor)


def read_json(path: str | Path):
    from ..core import Rejected

    content = read_text(path)
    try:
        value = json.loads(content)
    except (ValueError, RecursionError) as exc:
        raise Rejected("input must contain valid JSON") from exc
    pending = [(value, 0)]
    while pending:
        item, depth = pending.pop()
        if depth > 64:
            raise Rejected("input must contain valid JSON with at most 64 nesting levels")
        if isinstance(item, dict):
            pending.extend((child, depth + 1) for child in item.values())
        elif isinstance(item, list):
            pending.extend((child, depth + 1) for child in item)
    return value


def read_document(path: str | Path):
    """Read a JSON/YAML data workflow without evaluating code or YAML aliases."""
    from ..core import Rejected

    content = read_text(path)
    try:
        value = json.loads(content)
    except (ValueError, RecursionError):
        import yaml

        class Loader(yaml.SafeLoader):
            def compose_node(self, parent, index):
                if self.check_event(yaml.AliasEvent):
                    raise Rejected('workflow aliases are unsupported; use explicit data')
                return super().compose_node(parent, index)

        try:
            value = yaml.load(content, Loader=Loader)
        except (yaml.YAMLError, RecursionError) as error:
            raise Rejected('workflow must be valid JSON or data-only YAML') from error
    pending, count = [(value, 0)], 0
    while pending:
        item, depth = pending.pop()
        count += 1
        if depth > 64 or count > 100_000:
            raise Rejected('workflow exceeds its depth/item bounds')
        if isinstance(item, dict):
            if any(not isinstance(key, str) for key in item):
                raise Rejected('workflow object keys must be text')
            pending.extend((child, depth + 1) for child in item.values())
        elif isinstance(item, list):
            pending.extend((child, depth + 1) for child in item)
    try:
        json.dumps(value, allow_nan=False)
    except (TypeError, ValueError, RecursionError) as error:
        raise Rejected('workflow values must be JSON-compatible data') from error
    return value
