import json
import os
import subprocess
from unittest.mock import patch

from warden.install import _install_testssl_runtime, _probe


def test_testssl_capability_probes_never_connect_to_default_localhost_443(tmp_path):
    native = tmp_path / "openssl"
    output = tmp_path / "arguments.json"
    native.write_text("#!/usr/bin/python3\nimport json,sys,pathlib\n"
                      f"pathlib.Path({str(output)!r}).write_text(json.dumps(sys.argv[1:]))\n"
                      "print('-unix' if '-help' in sys.argv else '')\n")
    native.chmod(0o700)
    # tmp_path is executable in the WSL test environment; use the generated
    # wrapper directly, just as TestSSL invokes it via --openssl.
    with (patch("warden.install.managed_bin", return_value=tmp_path),
          patch("warden.install.shutil.which", return_value=str(native))):
        _install_testssl_runtime()
    wrapper = tmp_path / "warden-testssl-openssl"
    subprocess.run([str(wrapper), "s_client", "-tls1"], check=True)
    assert json.loads(output.read_text()) == ["s_client", "-tls1", "-unix", "/dev/null"]
    subprocess.run([str(wrapper), "s_client", "-groups", "X25519", "-connect", "127.0.0.1:0"], check=True)
    assert json.loads(output.read_text())[-2:] == ["-unix", "/dev/null"]
    explicit = ["s_client", "-tls1_2", "-connect", "127.0.0.1:8443"]
    subprocess.run([str(wrapper), *explicit], check=True)
    assert json.loads(output.read_text()) == explicit
    subprocess.run([str(wrapper), "version"], check=True)
    assert json.loads(output.read_text()) == ["version"]
    assert os.stat(wrapper).st_mode & 0o077 == 0


def test_obsolete_capability_wrapper_is_repaired_instead_of_accepted_by_help(tmp_path):
    wrapper = tmp_path / "warden-testssl-openssl"
    wrapper.write_text("#!/bin/sh\nexit 0\n")
    with patch("warden.install._binary_path", return_value=str(wrapper)):
        assert _probe("testssl-openssl", "warden-testssl-openssl")["state"] == "incompatible"


def test_actual_testssl_completion_line_becomes_a_scoped_service_candidate():
    from warden.core import Controller, Job, Scope
    controller = Controller(Scope(["127.0.0.1"]), True)
    job = Job("tls", "testssl", "https://127.0.0.1:8443", [])
    controller._candidate(job, " Done 2026-11-11 20:21:36 [ 37s] -->> 127.0.0.1:8443 (127.0.0.1) <<--")
    assert job.candidates == 1
    assert controller.candidates[0]["kind"] == "service"


def test_tls_service_parsers_preserve_bracketed_ipv6_without_double_brackets():
    from warden.adapters.attack import sslyze_line
    from warden.adapters.attack import testssl_line as parse_testssl
    from warden.core import Controller, Job, Scope
    for parse in (sslyze_line, parse_testssl):
        assert parse(" [::1]:8443 => ::1").value == "[::1]:8443"
    controller = Controller(Scope(["::1/128"]), True)
    job = Job("tls", "testssl", "https://[::1]:8443", [])
    controller._candidate(job, " Done -->> [::1]:8443 (::1) <<--")
    assert job.candidates == 1 and controller.candidates[0]["kind"] == "service"
