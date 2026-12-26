"""Offline Burp/Caido/HAR import and key-optional external connectors."""

from __future__ import annotations

import http.server
import json
import threading

import pytest

from warden import cli
from warden.external_sources import SourceError, bgp_lookup, query_source, rdap_lookup, \
    saas_tenant, shodan_subdomains
from warden.traffic_import import detect_format, import_traffic_archive, load_traffic, \
    parse_har, replay_traffic


def test_traffic_import_parses_burp_caido_and_har(tmp_path):
    burp = tmp_path / "capture.xml"
    burp.write_text(
        "<items><item><url>https://app.lab.test/api/me</url><method>GET</method>"
        "<status>200</status></item>"
        "<item><url>https://app.lab.test/api/me</url><method>GET</method>"
        "<status>200</status></item>"
        "<item><url>javascript:alert(1)</url><method>GET</method></item></items>")
    rows = load_traffic(burp)
    assert len(rows) == 1
    assert rows[0]["url"] == "https://app.lab.test/api/me" and rows[0]["status_code"] == 200
    caido = tmp_path / "caido.json"
    caido.write_text(json.dumps({"requests": [
        {"host": "app.lab.test", "method": "POST", "path": "/graphql",
         "query": "v=1", "port": 443, "is_tls": True,
                     "response": {"status_code": 403}},
        {"request": {"url": "https://app.lab.test/api", "method": "POST"},
         "response": {"statusCode": 403}},
        {"url": "https://app.lab.test/lazy", "method": "GET", "statusCode": 200},
        {"host": "app.lab.test", "method": "GET", "path": "/alt",
         "port": "8080", "is_tls": True, "response": {"statusCode": 200}},
        {"host": "app.lab.test", "method": "GET", "path": "/admin",
         "port": "8443", "is_tls": True, "response": {"statusCode": 200}},
    ]}))
    rows = load_traffic(caido)
    assert [(row["method"], row["url"], row["status_code"]) for row in rows] == [
        ("POST", "https://app.lab.test/graphql?v=1", 403),
        ("POST", "https://app.lab.test/api", 403),
        ("GET", "https://app.lab.test/lazy", 200),
        ("GET", "https://app.lab.test:8080/alt", 200),
        ("GET", "https://app.lab.test:8443/admin", 200)]
    har = tmp_path / "capture.har"
    har.write_text(json.dumps({"log": {"entries": [
        {"request": {"url": "https://app.lab.test/next", "method": "GET"},
         "response": {"status": 302}}]}}))
    assert detect_format(har.read_text(), str(har)) == "har"
    rows = load_traffic(har, limit=1)
    assert rows == [{"type": "ENDPOINT", "method": "GET",
                     "url": "https://app.lab.test/next", "source": "har", "status_code": 302}]
    assert parse_har({"log": {"entries": [{"request": {"url": "ftp://x"},
                                           "response": {}}]}}) == []
    args = cli.parser().parse_args(["import-traffic", str(har), "--limit", "5"])
    assert args.format == "auto" and args.limit == 5


def test_traffic_archive_append_and_scope_gated_replay(tmp_path):
    hits = []
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), http.server.BaseHTTPRequestHandler)
    port = server.server_address[1]

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            data = b"ok"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            hits.append("POST " + self.path)
            self.send_response(500)
            self.end_headers()

        def log_message(self, *_args):
            pass

    server.RequestHandlerClass = Handler
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        rows = [
            {"type": "ENDPOINT", "method": "GET", "url": f"http://127.0.0.1:{port}/ok",
             "source": "har", "status_code": 200},
            {"type": "ENDPOINT", "method": "POST", "url": f"http://127.0.0.1:{port}/post",
             "source": "har", "status_code": 500},
            {"type": "ENDPOINT", "method": "GET", "url": f"http://localhost:{port}/out",
             "source": "har", "status_code": 200},
        ]
        archive = tmp_path / "import.sqlite"
        first = import_traffic_archive(rows, archive)
        assert first["created"] is True and first["added"] == 3
        again = import_traffic_archive(rows, archive)
        assert again["created"] is False and again["added"] == 0 and again["skipped"] == 3
        extra = import_traffic_archive(rows + [{
            "type": "ENDPOINT", "method": "GET", "url": "https://extra.lab.test/x",
            "source": "burp", "status_code": 204}], archive)
        assert extra["added"] == 4
        import sqlite3

        connection = sqlite3.connect(archive)
        assert connection.execute("SELECT COUNT(*) FROM jobs").fetchone()[0] == 2
        assert connection.execute(
            "SELECT COUNT(*) FROM candidates WHERE kind='endpoint'").fetchone()[0] == 7
        assert sorted(row[0] for row in connection.execute(
            "SELECT candidates FROM jobs")) == [3, 4]
        connection.close()
        replayed = replay_traffic(rows, ["127.0.0.1"], rate=100, limit=10)
        assert hits == ["/ok"]
        assert replayed[0]["status"] == 200 and replayed[0]["bytes"] == 2
        assert replayed[1]["skipped"] == "only GET is replayed"
        assert replayed[2]["skipped"] == "outside allowed scope"
        with pytest.raises(ValueError, match="allow-domain"):
            replay_traffic(rows, [], rate=100, limit=10)
    finally:
        server.shutdown()
        server.server_close()
    args = cli.parser().parse_args(["import-traffic", "capture.har", "--archive", "out.sqlite",
                                    "--replay", "--allow-domain", "lab.test", "--rate", "2"])
    assert args.archive == "out.sqlite" and args.replay is True
    assert args.allow_domain == ["lab.test"] and args.rate == 2


def test_external_connectors_use_keys_and_local_mock_bases(monkeypatch, tmp_path):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), http.server.BaseHTTPRequestHandler)
    port = server.server_address[1]

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path.startswith("/dns/domain/lab.example"):
                body = json.dumps({"subdomains": ["api", "vpn.lab.example"],
                                   "data": [{"subdomain": "cdn"}]})
            elif self.path.startswith("/domain/lab.example"):
                body = json.dumps({"ldhName": "LAB.EXAMPLE",
                                   "nameservers": [{"ldhName": "NS1.LAB.EXAMPLE"}]})
            elif self.path.startswith("/asn/AS64500/prefixes"):
                body = json.dumps({"data": {"prefixes": [{"prefix": "203.0.113.0/24"}]}})
            elif self.path.startswith("/getuserrealm.srf"):
                body = "<RealmInfo><NameSpaceType>Federated</NameSpaceType>" \
                       "<FederationBrandName>Lab</FederationBrandName></RealmInfo>"
            elif self.path.startswith("/api/v2/hosts/search"):
                body = json.dumps({"result": {"hits": [
                    {"ip": "203.0.113.9", "name": "one.lab.example"}]}})
            elif self.path.startswith("/resolve?"):
                from urllib.parse import parse_qs

                query = parse_qs(self.path.split("?", 1)[1])
                name = query.get("name", [""])[0]
                record_type = query.get("type", [""])[0]
                if record_type == "MX":
                    answers = [{"type": 15, "data": "10 aspmx.l.google.com."}]
                elif name.startswith("google._domainkey"):
                    answers = []
                else:
                    answers = [{"type": 16, "data": '"v=spf1 include:_spf.google.com ~all"'}]
                body = json.dumps({"Status": 0, "Answer": answers})
            else:
                self.send_response(404)
                self.end_headers()
                return
            data = body.encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *_args):
            pass

    server.RequestHandlerClass = Handler
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"
    monkeypatch.setenv("WARDEN_SHODAN_API_BASE", base)
    monkeypatch.setenv("WARDEN_RDAP_API_BASE", base)
    monkeypatch.setenv("WARDEN_BGP_API_BASE", base)
    monkeypatch.setenv("WARDEN_MS_REALM_API_BASE", base)
    monkeypatch.setenv("WARDEN_DOH_API_BASE", base)
    monkeypatch.setenv("WARDEN_CENSYS_API_BASE", base)
    monkeypatch.setenv("CENSYS_API_ID", "test-id")
    monkeypatch.setenv("CENSYS_API_SECRET", "test-secret")
    monkeypatch.delenv("SHODAN_API_KEY", raising=False)
    try:
        with pytest.raises(SourceError, match="SHODAN_API_KEY"):
            shodan_subdomains("lab.example")
        monkeypatch.setenv("SHODAN_API_KEY", "test-key-not-shown")
        assert [row["value"] for row in query_source("shodan", "lab.example")] == [
            "api.lab.example", "vpn.lab.example", "cdn.lab.example"]
        assert [row["value"] for row in rdap_lookup("lab.example")] == [
            "lab.example", "ns1.lab.example"]
        assert [row["value"] for row in bgp_lookup("AS64500")] == ["203.0.113.0/24"]
        assert [row["value"] for row in query_source("censys", "lab.example")] == [
            "203.0.113.9", "one.lab.example"]
        tenant = saas_tenant("lab.example")
        assert tenant[0]["provider"] == "microsoft"
        assert tenant[0]["NameSpaceType"] == "Federated"
        assert tenant[0]["FederationBrandName"] == "Lab"
        google = next(row for row in tenant if row["provider"] == "google-workspace")
        assert google["confidence"] == "strong"
        assert "mx:aspmx.l.google.com" in google["evidence"]
        with pytest.raises(SourceError) as caught:
            query_source("fofa", "domain=lab.example")
        monkeypatch.setenv("FOFA_EMAIL", "user@lab.example")
        monkeypatch.setenv("FOFA_KEY", "fofa-secret")
        # A 404 provider response is a bounded failure without key material.
        with pytest.raises(SourceError) as provider_error:
            query_source("fofa", "domain=lab.example")
        assert "fofa-secret" not in str(provider_error.value) and "user@lab.example" not in str(
            provider_error.value)
        assert "test-key-not-shown" not in str(caught.value)
    finally:
        server.shutdown()
        server.server_close()
    args = cli.parser().parse_args(["external", "rdap", "lab.example", "--limit", "5"])
    assert args.source == "rdap" and args.limit == 5
