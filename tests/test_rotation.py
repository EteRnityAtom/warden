import asyncio
import json
import os

import httpx
import pytest

from warden.core import Rejected, Scope
from warden.meter import RequestMeter, SharedGovernor
from warden.rotation import load_rotation


def binding_file(tmp_path, **updates):
    data = {"provider": "fireprox", "origin": "http://example.com", "cloud_approved": True,
            "client_signoff": "ENGAGEMENT-123", "redirects_disabled": True,
            "upstream_tls_verified": True, "headers_preserved": True,
            "endpoints": ["https://one.execute-api.us-east-1.amazonaws.com/fireprox/",
                          "https://two.execute-api.eu-west-1.amazonaws.com/fireprox/"]}
    data.update(updates)
    path = tmp_path / "rotation.json"
    path.write_text(json.dumps(data))
    return str(path)


@pytest.mark.parametrize("updates", [
    {"cloud_approved": False}, {"redirects_disabled": False}, {"headers_preserved": False},
    {"upstream_tls_verified": False}, {"provider": []}, {"origin": "https://outside.invalid"},
    {"endpoints": ["https://unreviewed.example/fireprox/"]},
    {"endpoints": ["http://one.execute-api.us-east-1.amazonaws.com/fireprox/"]},
    {"client_signoff": ""}, {"extra": "field"},
])
def test_unreviewed_rotation_contract_is_rejected(tmp_path, updates):
    with pytest.raises(Rejected):
        load_rotation(binding_file(tmp_path, **updates), Scope(["example.com"]), "http://example.com/public")


def test_fireprox_preserves_path_query_and_is_bound_to_one_origin(tmp_path):
    binding = load_rotation(binding_file(tmp_path), Scope(["example.com"]), "http://example.com/public")
    assert binding.request("http://example.com/public?q=one&q=two", 0) == (
        "https://one.execute-api.us-east-1.amazonaws.com/fireprox/public?q=one&q=two", [])
    assert "two.execute-api" in binding.request("http://example.com/", 1)[0]
    with pytest.raises(ValueError, match="reviewed origin"):
        binding.request("http://example.com:8080/public", 0)


def test_flareprox_target_is_set_by_warden_not_by_scanner_headers(tmp_path):
    binding = load_rotation(binding_file(tmp_path, provider="flareprox",
                                        endpoints=["https://reviewed.account.workers.dev"]),
                            Scope(["example.com"]), "http://example.com/public")
    assert binding.request("http://example.com/public?url=https%3A%2F%2Foutside.invalid", 0) == (
        "https://reviewed.account.workers.dev",
        [(b"x-target-url", b"http://example.com/public?url=https%3A%2F%2Foutside.invalid")])


def test_rotation_is_rejected_when_exact_args_would_ignore_it(tmp_path):
    from warden.core import Controller

    controller = Controller(Scope(['example.com']), True, native_mode=True)
    with pytest.raises(Rejected, match='exact_args'):
        controller._prepare('ffuf', 'http://example.com/admin',
                            {'exact_args': '-u {target}', 'rotation': binding_file(tmp_path)})


def test_rotation_with_exact_args_is_rejected_in_non_native_mode(tmp_path):
    from warden.core import Controller

    words = tmp_path / 'words.txt'
    words.write_text('admin\n')
    controller = Controller(Scope(['example.com']), True, native_mode=False)
    with pytest.raises(Rejected, match='exact_args'):
        controller._prepare('ffuf', 'http://example.com/admin',
                            {'exact_args': '-u {target}', 'rotation': binding_file(tmp_path),
                             'wordlist': str(words)})


def test_rotation_binding_rejects_fifo_without_blocking(tmp_path):
    fifo = tmp_path / "rotation.fifo"
    os.mkfifo(fifo)
    with pytest.raises(Rejected, match="regular"):
        load_rotation(str(fifo), Scope(["example.com"]), "http://example.com/")


def test_meter_rotates_only_scoped_requests_and_never_falls_back_direct(tmp_path):
    async def run():
        seen = []
        binding = load_rotation(binding_file(tmp_path), Scope(["example.com"]), "http://example.com/public")

        async def gateway(request):
            seen.append(request)
            return httpx.Response(200, stream=httpx.ByteStream(b"gateway fixture"))

        governor = SharedGovernor(50, 50)
        meter = RequestMeter(governor, Scope(["example.com"]), 50, lambda *_args, **_kwargs: None,
                             rotation=binding)
        proxy = await meter.start()
        await meter.client.aclose()
        meter.client = httpx.AsyncClient(transport=httpx.MockTransport(gateway))
        try:
            async with httpx.AsyncClient(proxy=proxy, trust_env=False) as client:
                for path in ("/first", "/next"):
                    response = await client.get("http://example.com" + path)
                    assert response.text == "gateway fixture"
                response = await client.get("http://outside.invalid/blocked")
                assert response.status_code == 403
                response = await client.get("http://example.com:8080/wrong-origin")
                assert response.status_code == 400
            assert [request.url.host for request in seen] == [
                "one.execute-api.us-east-1.amazonaws.com", "two.execute-api.eu-west-1.amazonaws.com"]
            assert [request.url.path for request in seen] == ["/fireprox/first", "/fireprox/next"]
            assert meter.requests == governor.admitted == 2
        finally:
            await meter.close()
    asyncio.run(run())
