from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from warden.adapters.registry import record_smoke, smoke_results
from warden.secrets import SecretStore


def test_concurrent_smoke_writers_preserve_each_adapter_result(tmp_path):
    path = tmp_path / "smoke.json"
    rows = [{"tool": name, "state": "succeeded", "compatible": True,
             "produced_expected_output": True, "expected_kind": "endpoint"}
            for name in ("httpx", "ffuf")]
    with (patch("warden.adapters.registry._fingerprint", return_value={"binary_sha256": "test-only"}),
          ThreadPoolExecutor(max_workers=2) as pool):
        list(pool.map(lambda row: record_smoke(path, [row]), rows))
    assert set(smoke_results(path)) == {"httpx", "ffuf"}


def test_corrupt_or_oversized_smoke_metadata_does_not_break_inventory(tmp_path):
    path = tmp_path / "smoke.json"
    path.write_bytes(b"\xff")
    assert smoke_results(path) == {}
    path.write_text(" " * 1_000_001)
    assert smoke_results(path) == {}


def test_warden_and_other_data_roots_use_separate_keyring_namespaces(tmp_path, monkeypatch):
    stored = {}

    class Keyring:
        def get_password(self, service, name):
            return stored.get((service, name))

        def set_password(self, service, name, value):
            stored[service, name] = value

    with patch("warden.secrets._keyring", return_value=Keyring()):
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "one"))
        first = SecretStore()
        first.set("TRICKEST_TOKEN", "fixture-token")
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "two"))
        second = SecretStore()
        assert second.get("TRICKEST_TOKEN") is None
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "one"))
        assert SecretStore().get("TRICKEST_TOKEN") == "fixture-token"
        assert first.service != second.service


def test_home_warden_keeps_the_legacy_keyring_namespace(tmp_path, monkeypatch):
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("XDG_DATA_HOME", raising=False)
    monkeypatch.delenv("WARDEN_HOME", raising=False)
    with patch("warden.secrets._keyring", return_value=None):
        assert SecretStore().service == "warden"
        monkeypatch.setenv("WARDEN_HOME", str(home / ".local/share/warden"))
        assert SecretStore().service == "warden"
        monkeypatch.setenv("WARDEN_HOME", str(home / "other"))
        assert SecretStore().service != "warden"
