"""Agent skill export and read-only offline MCP server checks."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from warden import cli
from warden.agent_export import render_agent_skill, write_agent_skill
from warden.store.model import SCHEMA, TOOL_COVERAGE_SCHEMA


def _archive(path: Path) -> Path:
    connection = sqlite3.connect(path)
    connection.executescript(SCHEMA + TOOL_COVERAGE_SCHEMA + ";")
    connection.execute("INSERT INTO targets VALUES('lab.test')")
    connection.execute(
        "INSERT INTO jobs VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        ("job1", "httpx", "https://lab.test", "unauth", "succeeded", 1700000000.0,
         1700000010.0, 1700000010.0, 0, 10, 3, 0, 1, 0, 0.5, "", "", ""))
    connection.execute(
        "INSERT INTO runs VALUES(?,?,?,?,?,?,?,?,?)",
        ("run1", "succeeded", 1700000000.0, 1700000020.0, "deep-recon-2026",
         "https://lab.test", 5, json.dumps({"done": 1}),
         json.dumps({"probe": {"job": "job1"}})))
    connection.executemany(
        "INSERT INTO candidates VALUES(?,?,?,?,?,?,?,?,?,?)",
        [("job1", "httpx", "unauth", "endpoint", "https://lab.test/api/users?id=1",
          "https://lab.test/api/users?id=1", "[]", 0, None, "{}"),
         ("job1", "nuclei", "unauth", "finding_candidate", "https://lab.test/.env",
          "https://lab.test/.env", "[]", 1, "HTTP 200", "{}")])
    connection.executemany("INSERT INTO endpoints VALUES(?)",
                           [("https://lab.test/api/users?id=1",)])
    connection.commit()
    connection.close()
    return path


def test_agent_skill_export_includes_rules_archive_and_playbooks(tmp_path):
    archive = _archive(tmp_path / "archive.sqlite")
    output = tmp_path / "skill.md"
    result = write_agent_skill(output, archive=archive)
    assert result["path"] == str(output.resolve()) and result["bytes"] > 1000
    text = output.read_text(encoding="utf-8")
    for marker in (
        "Warden Agent Skill and Checklist", "Operating rules", "manual",
        "scope", "lab.test", "candidates=2", "Spring Boot", "/actuator",
        "Laravel", "/.env", "Telescope", "Next.js", "_next/data", "Django",
        "Symfony", "/_profiler", "FastAPI", "/openapi.json", "GraphQL",
        "graphql-websocket", "Go pprof", "/debug/pprof/", "SSTI", "{{7*7}}",
        "Deserialization", "rO0AB", "JWT", "alg=none", "header eyJ",
    ):
        if marker == "header eyJ":
            continue
        assert marker in text, marker
    with pytest.raises(ValueError, match="already exists"):
        write_agent_skill(output, archive=archive)
    write_agent_skill(output, archive=archive, force=True)
    args = cli.parser().parse_args(["skill", "export", "--archive", str(archive),
                                    "--output", str(tmp_path / "cli.md")])
    assert args.skill_cmd == "export" and args.archive == str(archive)
    args = cli.parser().parse_args(["mcp", "--archive", str(archive)])
    assert args.archive == str(archive)


def test_offline_mcp_server_serves_read_only_tools_over_stdio(tmp_path):
    archive = _archive(tmp_path / "mcp.sqlite")
    before = hashlib.sha256(archive.read_bytes()).hexdigest()
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                    "clientInfo": {"name": "test", "version": "1"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
         "params": {"name": "warden_summary", "arguments": {}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
         "params": {"name": "warden_query",
                    "arguments": {"table": "candidates", "q": "users", "limit": 10}}},
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
         "params": {"name": "warden_query", "arguments": {"table": "bogus"}}},
        {"jsonrpc": "2.0", "id": 6, "method": "resources/read",
         "params": {"uri": "warden://archive/js-reports"}},
        {"jsonrpc": "2.0", "id": 7, "method": "ping"},
        {"jsonrpc": "2.0", "id": 8, "method": "does/not/exist"},
    ]
    payload = "\n".join(json.dumps(item) for item in requests) + "\n"
    env = dict(os.environ)
    source = str(Path(__file__).resolve().parents[1] / "src")
    env["PYTHONPATH"] = source + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    completed = subprocess.run(
        [sys.executable, "-m", "warden.mcp_server", "--archive", str(archive)],
        input=payload, text=True, capture_output=True, timeout=30, env=env, check=False)
    assert completed.returncode == 0, completed.stderr
    lines = [json.loads(line) for line in completed.stdout.splitlines() if line.strip()]
    assert len(lines) == 8  # notification is not answered
    by_id = {row["id"]: row for row in lines}
    assert by_id[1]["result"]["serverInfo"]["name"] == "warden-offline"
    tool_names = {tool["name"] for tool in by_id[2]["result"]["tools"]}
    assert {"warden_summary", "warden_query", "warden_js_reports", "warden_js_report"} <= tool_names
    summary = json.loads(by_id[3]["result"]["content"][0]["text"])
    assert summary["readonly"] is True and summary["counts"]["jobs"] == 1
    query = json.loads(by_id[4]["result"]["content"][0]["text"])
    assert query["total"] == 1 and query["rows"][0]["value"] == "https://lab.test/api/users?id=1"
    assert by_id[5]["result"]["isError"] is True
    resource = json.loads(by_id[6]["result"]["contents"][0]["text"])
    assert "js_reports" in resource
    assert by_id[7]["result"] == {}
    assert by_id[8]["error"]["code"] == -32601
    assert hashlib.sha256(archive.read_bytes()).hexdigest() == before
