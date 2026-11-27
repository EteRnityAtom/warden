"""Live adapter additions must remain attestable without restarting the daemon."""

import functools
import importlib.util
import sys
from dataclasses import dataclass
from pathlib import Path

from warden import core, verification
from warden.adapters import registry
from warden.custom_tools import CustomAdapter, validate


def _isolate_registry(monkeypatch):
    monkeypatch.setattr(registry, 'ADAPTERS', registry.ADAPTERS.copy())
    monkeypatch.setattr(registry, 'SPEC_BY_NAME', registry.SPEC_BY_NAME.copy())
    monkeypatch.setattr(registry, '_LOADED_SOURCE_HASHES', registry._LOADED_SOURCE_HASHES.copy())
    monkeypatch.setattr(registry, '_FINGERPRINT_CACHE', {})
    monkeypatch.setattr(core, 'TOOLS', core.TOOLS.copy())
    monkeypatch.setattr(core, 'HTTP_TOOLS', core.HTTP_TOOLS.copy())


def test_new_dynamic_spec_source_is_attested_after_cached_inventory_was_used(tmp_path, monkeypatch):
    fixture = tmp_path / 'dynamic_fixture.py'
    fixture.write_text('from warden.adapters.base import ParsedLine\n'
        'from warden.adapters.spec import ToolSpec\n'
        'def argv(t,o,c): return ["echo",t]\n'
        'def parse(line): return ParsedLine(line.strip())\n'
        'SPEC=ToolSpec("dynamic-proof-fixture","echo",argv,parse)\n')
    module_spec = importlib.util.spec_from_file_location('dynamic_proof_fixture', fixture)
    module = importlib.util.module_from_spec(module_spec)
    module_spec.loader.exec_module(module)
    registry._code_paths.cache_clear()
    try:
        with monkeypatch.context() as isolated:
            _isolate_registry(isolated)
            registry._code_paths()  # Reproduce the existing process's cached inventory.
            registry.register(module.SPEC)
            assert fixture.resolve() in registry._LOADED_SOURCE_HASHES
            assert registry._fingerprint(module.SPEC.name) is not None
    finally:
        registry._code_paths.cache_clear()


def test_new_custom_definition_is_attested_after_reload(tmp_path, monkeypatch):
    definition = validate({'name': 'reload-proof-fixture', 'executable': sys.executable,
        'args': ['-c', 'print("fixture")'], 'input': {'kind': 'text'},
        'output': {'format': 'lines', 'kind': 'asset'}})
    origin = tmp_path / 'reload-proof-fixture.yaml'
    origin.write_text('fixture definition bytes')
    adapter = CustomAdapter(definition, origin)
    registry._code_paths.cache_clear()
    try:
        with monkeypatch.context() as isolated:
            _isolate_registry(isolated)
            registry._code_paths()
            registry.reload_custom(([adapter], []))
            assert origin.resolve() in registry._LOADED_SOURCE_HASHES
            assert registry._fingerprint(adapter.name) is not None
    finally:
        registry._code_paths.cache_clear()


@dataclass
class UnhashableCallable:
    label: str = 'fixture'

    def __call__(self, line):
        return line


def test_callback_inventory_supports_unhashable_callables_and_partials(monkeypatch):
    monkeypatch.setattr(verification, '_CALLBACK_SOURCES', {})
    monkeypatch.setattr(verification, '_SOURCE_FILE_PATHS', {})
    expected = Path(__file__).resolve()
    assert verification._source_path(UnhashableCallable()) == expected
    assert verification._source_path(functools.partial(UnhashableCallable().__call__)) == expected


def test_callback_caches_are_bounded_across_hot_reloads(monkeypatch):
    monkeypatch.setattr(verification, '_CALLBACK_SOURCES', {})
    monkeypatch.setattr(verification, '_SOURCE_FILE_PATHS', {})
    expected = Path(__file__).resolve()
    for _ in range(4200):
        callback = lambda value: value
        assert verification._source_path(callback) == expected
    assert len(verification._CALLBACK_SOURCES) <= 4096
    assert len(verification._SOURCE_FILE_PATHS) <= 4096
