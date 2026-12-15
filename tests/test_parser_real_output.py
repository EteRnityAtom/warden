"""Parser regression tests for tlsx IPv6 hosts and the Arjun fallback."""

import builtins
import json
import os
import sys

from warden.adapters.recon import tlsx_line


def test_tlsx_keeps_certificate_fields_and_host():
    record = json.dumps({
        "host": "lab.example.com", "port": "18443", "tls_version": "tls13",
        "subject_cn": "lab.example.com", "subject_an": ["lab.example.com", "alt.example.com"],
        "issuer_cn": "lab.example.com",
    })
    parsed = tlsx_line(record)
    assert parsed.value == "lab.example.com"
    assert parsed.record["tls_version"] == "tls13"
    assert parsed.record["subject_an"] == ["lab.example.com", "alt.example.com"]


def test_tlsx_preserves_ipv6_hosts_and_strips_only_the_port():
    for host, expected in (
            ("::1", "::1"),
            ("[::1]", "::1"),
            ("[::1]:8443", "::1"),
            ("https://[2001:db8::1]:8443/path", "2001:db8::1")):
        parsed = tlsx_line(json.dumps({"host": host, "port": "8443"}))
        assert parsed is not None, host
        assert parsed.value == expected, host


def test_arjun_wrapper_fallback_does_not_leak_the_json_flag_or_temp_file(tmp_path, monkeypatch):
    from warden.adapters import arjun_compat

    temp = tmp_path / "arjun-temp.json"
    descriptor = os.open(temp, os.O_CREAT | os.O_RDWR, 0o600)
    calls = {}
    original_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name == "arjun":
            raise ImportError("no arjun package")
        return original_import(name, *args, **kwargs)

    def fake_execv(executable, argv):
        calls["executable"] = executable
        calls["argv"] = list(argv)
        raise RuntimeError("execv intercepted")

    monkeypatch.setattr(arjun_compat.tempfile, "mkstemp",
                        lambda **kwargs: (descriptor, str(temp)))
    monkeypatch.setattr(arjun_compat.shutil, "which", lambda name: "/fake/arjun")
    monkeypatch.setattr(arjun_compat.os, "execv", fake_execv)
    monkeypatch.setattr(builtins, "__import__", fake_import)
    monkeypatch.setattr(sys, "argv", ["arjun_compat.py", "-u", "https://lab.invalid/"])

    try:
        arjun_compat.main()
    except RuntimeError as error:
        assert str(error) == "execv intercepted"
    else:
        raise AssertionError("fallback did not reach execv")
    assert calls["executable"] == "/fake/arjun"
    assert calls["argv"] == ["/fake/arjun", "-u", "https://lab.invalid/"]
    assert not temp.exists()
