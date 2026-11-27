"""Pinned payload data required by NoMore403 even when its binary is installed."""

import hashlib
import json
from importlib.resources import files


def payload_folder():
    from ..core import Rejected

    root = files('warden').joinpath('data/nomore403')
    manifest = json.loads(root.joinpath('manifest.json').read_text())
    for name, expected in manifest['sha256'].items():
        content = root.joinpath('payloads', name).read_bytes()
        if hashlib.sha256(content).hexdigest() != expected:
            raise Rejected('NoMore403 payload data changed; reinstall the reviewed package')
    return str(root.joinpath('payloads'))
