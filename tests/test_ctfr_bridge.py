import json
import urllib.error

import pytest

from warden import ctfr_bridge as bridge
from warden.adapters.registry import ADAPTERS


class Response:
    def __init__(self, payload, status=200, headers=None):
        self.status = status
        self._payload = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        self.headers = headers or {}

    def getcode(self):
        return self.status

    def read(self):
        return self._payload

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def test_crtsh_names_are_parsed_and_wildcards_are_skipped():
    payload = [
        {"name_value": "api.example.com\n*.example.com"},
        {"name_value": "WWW.Example.COM."},
        {"common_name": "cdn.example.com"},
        {"name_value": "not a host"},
    ]

    def opener(request, timeout):
        assert "crt.sh" in request.full_url
        return Response(payload)

    assert bridge.crtsh_hosts("example.com", opener=opener) == [
        "api.example.com", "cdn.example.com", "www.example.com",
    ]


def test_certspotter_paginates_and_falls_back_when_crtsh_returns_502():
    calls = []

    def opener(request, timeout):
        calls.append(request.full_url)
        if "crt.sh" in request.full_url:
            raise urllib.error.HTTPError(request.full_url, 502, "Bad Gateway", {}, None)
        if "after=2" in request.full_url:
            return Response([{"dns_names": ["second.example.com"]}])
        assert "/v1/issuances" in request.full_url
        return Response(
            [{"dns_names": ["api.example.com", "*.example.com"]}],
            headers={"Link": '<https://api.certspotter.com/issuances?after=2&domain=example.com>; rel="next"'},
        )

    hosts, provider = bridge.collect("example.com", opener=opener, retry_delays=())
    assert provider == "certspotter"
    assert hosts == ["api.example.com", "second.example.com"]
    assert any("crt.sh" in url for url in calls)
    assert any("certspotter.com/v1/issuances" in url for url in calls)
    assert any("after=2" in url for url in calls)


def test_transient_provider_failure_is_retried_before_fallback():
    calls = []

    def opener(request, timeout):
        calls.append(request.full_url)
        if "crt.sh" in request.full_url:
            crt_calls = [url for url in calls if "crt.sh" in url]
            if len(crt_calls) == 1:
                raise urllib.error.HTTPError(request.full_url, 502, "Bad Gateway", {}, None)
            return Response([{"name_value": "retry.example.com"}])
        raise AssertionError("certspotter must not be called when crt.sh recovers")

    hosts, provider = bridge.collect("example.com", opener=opener,
                                     retry_delays=(0.01,), sleep=lambda delay: None)
    assert provider == "crt.sh"
    assert hosts == ["retry.example.com"]
    assert len([url for url in calls if "crt.sh" in url]) == 2


def test_both_providers_failing_raises_provider_error():
    def opener(request, timeout):
        if "crt.sh" in request.full_url:
            raise urllib.error.HTTPError(request.full_url, 502, "Bad Gateway", {}, None)
        raise urllib.error.URLError("network down")

    with pytest.raises(bridge.ProviderError) as caught:
        bridge.collect("example.com", opener=opener, retry_delays=())
    text = str(caught.value)
    assert "crt.sh" in text and "502" in text
    assert "certspotter" in text


def test_bridge_main_prints_host_lines_and_failure_signature(monkeypatch, capsys):
    monkeypatch.setattr(bridge, "collect", lambda domain: (["api.example.com", "www.example.com"], "certspotter"))
    assert bridge.main(["-d", "example.com"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines == ["[-] api.example.com", "[-] www.example.com"]

    def fail(domain):
        raise bridge.ProviderError("crt.sh: HTTP 502; certspotter: network down")

    monkeypatch.setattr(bridge, "collect", fail)
    assert bridge.main(["-d", "example.com"]) == 1
    captured = capsys.readouterr()
    assert "[X] Information not available!" in captured.out
    assert "[X] Information not available!" in captured.err
    assert "502" in captured.err


def test_crtsh_timeout_and_certspotter_429_fall_back_to_hackertarget():
    calls = []

    def opener(request, timeout):
        calls.append(request.full_url)
        if "crt.sh" in request.full_url:
            raise TimeoutError("timed out")
        if "certspotter.com" in request.full_url:
            raise urllib.error.HTTPError(request.full_url, 429, "Too Many Requests", {}, None)
        assert "api.hackertarget.com" in request.full_url
        return Response(b"api.example.com,192.0.2.1\nwww.example.com,192.0.2.2\n")

    hosts, provider = bridge.collect("example.com", opener=opener, attempts=1, retry_delays=())
    assert provider == "hackertarget"
    assert hosts == ["api.example.com", "www.example.com"]
    assert any("crt.sh" in url for url in calls)
    assert any("certspotter.com" in url for url in calls)
    assert any("hackertarget.com" in url for url in calls)


def test_large_retry_after_on_429_skips_retry_and_uses_next_provider():
    calls = []
    delays = []

    def opener(request, timeout):
        calls.append(request.full_url)
        if "certspotter.com" in request.full_url:
            raise urllib.error.HTTPError(request.full_url, 429, "Too Many Requests",
                                         {"Retry-After": "3600"}, None)
        raise AssertionError("rapiddns test provider must not call the opener")

    hosts, provider = bridge.collect(
        "example.com",
        providers=(("certspotter", bridge.certspotter_hosts),
                   ("rapiddns", lambda domain, opener, timeout: ["rapid.example.com"])),
        opener=opener, attempts=3, retry_delays=(2.0, 5.0), sleep=delays.append,
    )
    assert provider == "rapiddns"
    assert hosts == ["rapid.example.com"]
    assert delays == []
    assert len(calls) == 1


def test_certspotter_pagination_429_keeps_already_collected_hosts():
    calls = []

    def opener(request, timeout):
        calls.append(request.full_url)
        if "crt.sh" in request.full_url:
            raise urllib.error.HTTPError(request.full_url, 502, "Bad Gateway", {}, None)
        if "after=2" in request.full_url:
            raise urllib.error.HTTPError(request.full_url, 429, "Too Many Requests", {}, None)
        return Response(
            [{"dns_names": ["api.example.com", "*.example.com"]}],
            headers={"Link": '<https://api.certspotter.com/issuances?after=2&domain=example.com>; rel="next"'},
        )

    hosts, provider = bridge.collect("example.com", opener=opener, attempts=1, retry_delays=())
    assert provider == "certspotter"
    assert hosts == ["api.example.com"]
    assert any("after=2" in url for url in calls)


def test_rapiddns_reads_hostnames_from_table_cells_only():
    html = (
        b"<table><tr><td>api.example.com</td><td><a href='/x'>192.0.2.1</a></td><td>A</td></tr>"
        b"<tr><td>www.example.com</td><td>192.0.2.2</td></tr>"
        b"<tr><td>other.test</td><td>192.0.2.3</td></tr></table>"
    )

    def opener(request, timeout):
        assert "rapiddns.io/subdomain/example.com" in request.full_url
        return Response(html)

    assert bridge.rapiddns_hosts("example.com", opener=opener) == ["api.example.com", "www.example.com"]


def test_non_retryable_http_status_falls_through_without_retry():
    calls = []
    delays = []

    def opener(request, timeout):
        calls.append(request.full_url)
        raise urllib.error.HTTPError(request.full_url, 404, "Not Found", {}, None)

    hosts, provider = bridge.collect(
        "example.com",
        providers=(("crt.sh", bridge.crtsh_hosts),
                   ("rapiddns", lambda domain, opener, timeout: ["rapid.example.com"])),
        opener=opener, attempts=3, retry_delays=(5.0, 5.0), sleep=delays.append,
    )
    assert provider == "rapiddns"
    assert hosts == ["rapid.example.com"]
    assert delays == []
    assert len(calls) == 1


def test_ctfr_adapter_uses_the_bridge_and_keeps_the_reviewed_domain_arguments():
    command = ADAPTERS["ctfr"].build_cmd("example.com", {"rate": 1}, 5)
    assert "warden.ctfr_bridge" in command
    assert command[-2:] == ["-d", "example.com"]


def test_rotation_opener_accepts_the_gateway_ca_without_key_usage(tmp_path):
    import ssl
    from datetime import UTC, datetime, timedelta

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "gateway CA")])
    now = datetime.now(UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    ca = tmp_path / "gateway-ca.pem"
    ca.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    context = bridge._rotation_context(str(ca))
    strict = getattr(ssl, "VERIFY_X509_STRICT", 0)
    if strict:
        assert not context.verify_flags & strict


def test_bridge_main_uses_the_rotation_opener_when_gateway_ca_is_set(monkeypatch, capsys):
    monkeypatch.setenv("WARDEN_ROTATION_CA", "/unused/gateway-ca.pem")
    sentinel = object()
    seen = {}
    monkeypatch.setattr(bridge, "_rotation_opener", lambda: sentinel)

    def fake_collect(domain, opener=None):
        seen["opener"] = opener
        return ["api.example.com"], "crt.sh"

    monkeypatch.setattr(bridge, "collect", fake_collect)
    assert bridge.main(["-d", "example.com"]) == 0
    assert seen["opener"] is sentinel
    assert capsys.readouterr().out.strip() == "[-] api.example.com"
