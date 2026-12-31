"""Parser tests built from real tool output captured on a loopback fixture."""

import builtins
import json
import os
import sys

import pytest

from warden.adapters.attack import graphw00f_line, wafw00f_line
from warden.adapters.enum import (arjun_line, arjun_records, linkfinder_external,
                                  linkfinder_ignored, linkfinder_line, secretfinder_line,
                                  subjs_line, x8_ignored, x8_line)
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


def test_arjun_probe_records_http_error_status_and_continues_scanning(capsys):
    from types import SimpleNamespace

    from warden.adapters import arjun_compat

    class Response:
        status_code = 503

    def requester(request, payload=None):
        return Response()

    module = SimpleNamespace(requester=requester)

    def initialize(request, wordlist, single_url=False):
        response_1 = module.requester(request, {})
        healthy = response_1.status_code not in (400, 413, 418, 429, 503)
        if not healthy:
            print('Target returned HTTP %i, this may cause problems.' % request.status_code)
        return ['debug']

    module.initialize = initialize
    arjun_compat._patch_probe(module)
    assert module.initialize({'url': 'https://lab.invalid/'}, {'debug'}) == ['debug']
    assert 'Target returned HTTP 503, this may cause problems.' in capsys.readouterr().out


def test_arjun_probe_marks_a_transport_error_string_as_skipped():
    from types import SimpleNamespace

    from warden.adapters import arjun_compat

    def requester(request, payload=None):
        return 'HTTPSConnectionPool: Read timed out.'

    module = SimpleNamespace(requester=requester)

    def initialize(request, wordlist, single_url=False):
        response_1 = module.requester(request, {})
        if response_1.status_code not in (400, 413, 418, 429, 503):
            return ['debug']
        return []

    module.initialize = initialize
    arjun_compat._patch_probe(module)
    assert module.initialize({'url': 'https://lab.invalid/'}, {'debug'}) == 'skipped'


def test_arjun_probe_does_not_hide_an_unrelated_attribute_error():
    from types import SimpleNamespace

    from warden.adapters import arjun_compat

    def initialize(request, wordlist, single_url=False):
        raise AttributeError('unrelated probe bug')

    module = SimpleNamespace(initialize=initialize, requester=lambda request, payload=None: None)
    arjun_compat._patch_probe(module)
    with pytest.raises(AttributeError, match='unrelated probe bug'):
        module.initialize({'url': 'https://lab.invalid/'}, {'debug'})


def test_arjun_probe_retries_with_smaller_chunks_after_bad_request_abort():
    from types import SimpleNamespace

    from warden.adapters import arjun_compat

    mem = SimpleNamespace(var={'chunks': 250, 'kill': True, 'bad_req_count': 21})
    calls = []

    def initialize(request, wordlist, single_url=False):
        calls.append(mem.var['chunks'])
        if len(calls) == 1:
            mem.var['kill'] = True
            mem.var['bad_req_count'] = 21
            return 'skipped'
        return ['debug']

    module = SimpleNamespace(initialize=initialize, mem=mem,
                             requester=lambda request, payload=None: None)
    arjun_compat._patch_probe(module)
    assert module.initialize({'url': 'https://lab.invalid/'}, {'debug'}) == ['debug']
    assert calls == [250, 125]
    assert mem.var['chunks'] == 125
    assert mem.var['kill'] is False and mem.var['bad_req_count'] == 0


def test_arjun_probe_keeps_a_clean_no_parameter_scan_once():
    from types import SimpleNamespace

    from warden.adapters import arjun_compat

    mem = SimpleNamespace(var={'chunks': 100, 'kill': False, 'bad_req_count': 0})
    calls = []

    def initialize(request, wordlist, single_url=False):
        calls.append(mem.var['chunks'])
        return []

    module = SimpleNamespace(initialize=initialize, mem=mem,
                             requester=lambda request, payload=None: None)
    arjun_compat._patch_probe(module)
    assert module.initialize({'url': 'https://lab.invalid/'}, {'debug'}) == []
    assert calls == [100]
    assert mem.var['chunks'] == 100


def test_arjun_narrower_waits_for_old_workers_before_retry():
    import threading
    import time
    from concurrent.futures import ThreadPoolExecutor, as_completed
    from types import SimpleNamespace

    from warden.adapters import arjun_compat

    mem = SimpleNamespace(var={'threads': 2, 'kill': False})
    marker = []
    slow_started = threading.Event()

    def bruter(request, factors, params):
        if params == {'kill': '1'}:
            slow_started.wait(1)
            mem.var['kill'] = True
            return []
        if params == {'slow': '1'}:
            slow_started.set()
            time.sleep(0.1)
            marker.append('slow-finished')
            return []
        return []

    module = SimpleNamespace(
        narrower=lambda request, factors, groups: [], bruter=bruter,
        slicer=lambda result: result, ThreadPoolExecutor=ThreadPoolExecutor,
        as_completed=as_completed, mem=mem, info='')
    arjun_compat._patch_narrower(module)
    assert module.narrower({}, {}, [{'kill': '1'}, {'slow': '1'}]) == []
    assert marker == ['slow-finished']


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


def test_x8_ignores_config_progress_and_keeps_only_parameter_urls():
    finding = "http://127.0.0.1:18091/?id=k48n2p"
    parsed = x8_line(finding)
    assert parsed is not None and parsed.value == finding
    assert x8_ignored(finding) is False
    noise = (
        "urls:",
        "  - https://coderabbit.ai/",
        "methods:\n  - GET",
        "wordlist len: 6453",
        "[info] Amount of parameters per request - 256",
        "GET http://127.0.0.1:18091/?%s (200) [42] {0}",
        "\x00" * 48 + "GET http://127.0.0.1:18091/?%s (373) [373] {0}",
        "id: page 155 -> 1547 (-1,1 +1,1)",
        "Response: page : code 200 -> 404",
        "code 200 -> 404",
        "https://coderabbit.ai/",
        "http://127.0.0.1:44735/",
    )
    for line in noise:
        for part in line.splitlines():
            assert x8_line(part) is None, part
            assert x8_ignored(part) is True, part


def test_linkfinder_external_javascript_urls_are_ignored_references():
    assert linkfinder_external("Found: https://github.com/zloirock/core-js", SCRIPT)
    assert linkfinder_external("http://www.w3.org/2000/svg", SCRIPT)
    assert not linkfinder_external("Found: /api/v2/items", SCRIPT)
    assert not linkfinder_external("Found: http://127.0.0.1:18089/app.js", SCRIPT)


def test_arjun_parameters_found_table_and_json_record():
    parsed = arjun_line("[+] Parameters found: debug, token", "https://lab.invalid/search")
    assert parsed.record["parameters"] == ["debug", "token"]
    assert "debug=" in parsed.value and "token=" in parsed.value
    records = arjun_records(
        json.dumps({"url": "https://lab.invalid/search?q=1", "params": ["debug"]}),
        "https://lab.invalid/search?q=1")
    assert len(records) == 1
    assert records[0].value == "https://lab.invalid/search?q=1&debug="


def test_ignored_real_noise_lines_do_not_count_as_parse_failures(tmp_path):
    controller = Controller(Scope(["coderabbit.ai", "*.coderabbit.ai"]), True,
                            candidate_store=CandidateStore(tmp_path / "candidates.sqlite"))
    subzy = Job("subzy", "subzy", "coderabbit.ai", [])
    banners = (
        "[ * ] Loaded 1 targets",
        "[ * ] Loaded 76 fingerprints",
        "[ No ] HTTPS by default (--https)",
        "[ 1 ] Concurrent requests (--concurrency)",
        "[ Yes ] Check target only if SSL is valid (--verify_ssl)",
        "[ 10 ] HTTP request timeout (in seconds) (--timeout)",
        "[ Yes ] Show only potentially vulnerable subdomains (--hide_fails)",
    )
    for line in banners:
        controller._candidate(subzy, line)
    assert subzy.parse_failed == 0 and subzy.ignored == len(banners)

    x8 = Job("x8", "x8", "https://coderabbit.ai/", [])
    finding = "https://coderabbit.ai/?id=k48n2p"
    noise = (
        "urls:", "  - https://coderabbit.ai/", "methods:\n  - GET",
        "wordlist len: 6453", "[info] Amount of parameters per request - 256",
        "GET https://coderabbit.ai/?%s (200) [42] {0}",
        "id: page 155 -> 1547 (-1,1 +1,1)",
        "https://coderabbit.ai/", "http://127.0.0.1:44735/",
    )
    for line in noise:
        for part in line.splitlines():
            controller._candidate(x8, part)
    controller._candidate(x8, finding)
    assert x8.parse_failed == 0 and x8.candidates == 1
    assert x8.ignored == 10

    linkfinder = Job("linkfinder", "linkfinder", "https://coderabbit.ai/app.js", [])
    external = (
        "Found: http://www.w3.org/2000/svg",
        "Found: https://react.dev/errors/",
        "Found: http://www.w3.org/1998/Math/MathML",
        "Found: https://base-ui.com/production-error",
        "Found: https://github.com/syntax-tree/hast-util-to-jsx-runtime",
        "Found: https://github.com/zloirock/core-js/blob/v3.38.1/LICENSE",
        "Found: https://github.com/zloirock/core-js",
    )
    for line in external:
        controller._candidate(linkfinder, line)
    assert linkfinder.parse_failed == 0 and linkfinder.ignored == len(external)
    assert linkfinder.view()["drop_categories"] == {}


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
