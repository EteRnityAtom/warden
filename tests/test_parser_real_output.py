"""Parser tests built from real tool output captured on a loopback fixture."""

import builtins
import json
import os
import sys

from warden.adapters.attack import graphw00f_line, wafw00f_line
from warden.adapters.enum import (arjun_line, arjun_records, linkfinder_ignored,
                                  linkfinder_line, secretfinder_line, subjs_line)
from warden.adapters.recon import tlsx_line
from warden.adapters.registry import get
from warden.core import Controller, Job, Scope
from warden.store.candidates import CandidateStore

TARGET = "http://127.0.0.1:18089/"
SCRIPT = "http://127.0.0.1:18089/app.js"


def test_whatweb_plain_line_keeps_the_plugin_list():
    line = (
        "http://127.0.0.1:18089/ [200 OK] Country[RESERVED][ZZ], HTML5, "
        "HTTPServer[BaseHTTP/0.6 Python/3.14.7, LabServer/1.0], IP[127.0.0.1], "
        "PHP[8.2.1], Python[3.14.7,], Script, Title[Format Lab], "
        "X-Powered-By[PHP/8.2.1]"
    )
    parsed = get("whatweb").parse_line(line)
    assert parsed.value == TARGET
    names = {(item["name"], item["version"]) for item in parsed.record["tech"]}
    assert ("PHP", "8.2.1") in names
    assert ("Python", "3.14.7") in names


def test_whatweb_json_record_reads_plugins_not_only_the_url():
    record = json.dumps({
        "target": TARGET, "http_status": 200,
        "plugins": {
            "HTTPServer": {"string": ["BaseHTTP/0.6 Python/3.14.7, LabServer/1.0"]},
            "PHP": {"version": ["8.2.1"]},
            "Python": {"version": ["3.14.7,"]},
            "Title": {"string": ["Format Lab"]},
        },
    })
    parsed = get("whatweb").parse_line(record)
    assert parsed.value == TARGET
    names = {(item["name"], item["version"]) for item in parsed.record["tech"]}
    assert ("PHP", "8.2.1") in names
    assert ("Python", "3.14.7") in names
    assert "Title" in parsed.record["plugins"]


def test_wafw00f_csv_row_saves_a_hit_and_skips_the_negative_row():
    header = "url,trigger_url,detected,firewall,manufacturer"
    hit = 'http://127.0.0.1:18089/,,True,Cloudflare (Cloudflare Inc.),Cloudflare'
    miss = "http://127.0.0.1:18089/,,False,None,None"
    assert wafw00f_line(header, TARGET) is None
    parsed = wafw00f_line(hit, TARGET)
    assert parsed.value == TARGET
    assert "Cloudflare" in parsed.record["waf"]
    assert wafw00f_line(miss, TARGET) is None


def test_graphw00f_hit_line_keeps_the_endpoint():
    line = "[!] Found GraphQL at http://127.0.0.1:18089/graphql"
    parsed = graphw00f_line(line, TARGET)
    assert parsed.value == "http://127.0.0.1:18089/graphql"


def test_secretfinder_tab_separator_and_arrow_variant():
    parsed = secretfinder_line(
        "amazon_aws_access_key_id\t->\tAKIAIOSFODNN7EXAMPLE", SCRIPT)
    assert parsed.value == SCRIPT
    assert parsed.record["name"] == "amazon_aws_access_key_id"
    assert parsed.record["sha256"]
    variant = secretfinder_line("[+] generic_api_key -> abc123", SCRIPT)
    assert variant.record["name"] == "generic_api_key"


def test_linkfinder_accepts_prefixed_lines_with_spaces_and_relative_paths():
    assert linkfinder_line(
        "Endpoint: https://lab.example.com/api/v1/users (GET)", SCRIPT).value == \
        "https://lab.example.com/api/v1/users"
    assert linkfinder_line("Found: /api/v2/items", SCRIPT).value == \
        "http://127.0.0.1:18089/api/v2/items"


def test_subjs_joins_relative_script_urls():
    assert subjs_line("/app.js", TARGET).value == SCRIPT
    assert subjs_line("//cdn.example.com/app.js", TARGET).value == \
        "http://cdn.example.com/app.js"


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


def test_linkfinder_usage_and_traceback_frames_are_ignored():
    lines = (
        "Usage: python /home/user/.local/share/warden/third-party/LinkFinder/"
        "linkfinder.py [Options] use -h for help",
        '  File "/home/user/.local/share/warden/third-party/LinkFinder/'
        'linkfinder.py", line 96, in <module>',
        "Traceback (most recent call last):",
    )
    for line in lines:
        assert linkfinder_line(line, TARGET) is None
        assert linkfinder_ignored(line) is True


def test_arjun_parameters_found_table_and_json_record():
    parsed = arjun_line("[+] Parameters found: debug, token", "https://lab.invalid/search")
    assert parsed.record["parameters"] == ["debug", "token"]
    assert "debug=" in parsed.value and "token=" in parsed.value
    records = arjun_records(
        json.dumps({"url": "https://lab.invalid/search?q=1", "params": ["debug"]}),
        "https://lab.invalid/search?q=1")
    assert len(records) == 1
    assert records[0].value == "https://lab.invalid/search?q=1&debug="


def test_dropped_rows_save_reason_cause_fix_and_unparsed_sample(tmp_path):
    controller = Controller(Scope(["127.0.0.1"]), True,
                            candidate_store=CandidateStore(tmp_path / "candidates.sqlite"))
    job = Job("j1", "secretfinder", SCRIPT, [])
    controller._candidate(job, "not a secret line")
    assert job.parse_failed == 1
    assert job.unparsed_samples == ["not a secret line"]
    view = job.view()
    assert view["drop_categories"] == {"parse_failed": 1}
    rows = controller.candidates.dropped_rows(job="j1", category="parse_failed")
    assert rows and rows[0]["reason"] == "no candidate field"
    assert "parser" in rows[0]["remediation"]
    assert rows[0]["cause"]
