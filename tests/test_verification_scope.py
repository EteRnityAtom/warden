import asyncio
import importlib.util
from pathlib import Path

import pytest

from warden.core import Rejected, Scope


def verifier():
    path = Path(__file__).resolve().parents[1] / "scripts" / "verify_adapters.py"
    spec = importlib.util.spec_from_file_location("warden_verifier", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_verifier_never_expands_a_supplied_host_into_a_wildcard():
    module = verifier()
    assert module._scope_rule("https://lab.example.com/public") == "lab.example.com"
    with pytest.raises(Rejected, match="outside"):
        asyncio.run(module.run(record=False, targets={"subfinder": {"target": "other.example.com"}},
                               external_scope=Scope(["lab.example.com"])))


def test_verifier_requires_scope_before_starting_any_external_fixture():
    with pytest.raises(Rejected, match="scope"):
        asyncio.run(verifier().run(record=False, targets={"subfinder": {"target": "example.com"}}))
