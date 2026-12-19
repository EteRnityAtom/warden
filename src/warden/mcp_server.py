"""Minimal read-only MCP stdio server for an offline Warden archive.

It exposes the same read-only data as the offline viewer without importing the
daemon or opening its socket.  Supported JSON-RPC methods: initialize, ping,
tools/list, tools/call, resources/list and resources/read.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import results_view

PROTOCOL_VERSION = "2025-06-18"
SERVER_INFO = {"name": "warden-offline", "version": "1.0.0"}

TOOLS = [
    {
        "name": "warden_summary",
        "description": "Return archive metadata, scope, table counts and JS report summaries.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "warden_query",
        "description": "Query a read-only archive table with search and filters.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "table": {"type": "string", "enum": list(results_view.TABLE_SPECS)},
                "q": {"type": "string"},
                "kind": {"type": "string"},
                "tool": {"type": "string"},
                "state": {"type": "string"},
                "offset": {"type": "integer", "minimum": 0},
                "limit": {"type": "integer", "minimum": 1, "maximum": 500},
            },
            "required": ["table"],
            "additionalProperties": False,
        },
    },
    {
        "name": "warden_js_reports",
        "description": "List JS analysis reports associated with this archive.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "warden_js_report",
        "description": "Read one JS report JSON and its artifact file list.",
        "inputSchema": {
            "type": "object",
            "properties": {"id": {"type": "string"}},
            "required": ["id"],
            "additionalProperties": False,
        },
    },
]


def _call_tool(name: str, arguments: dict, archive: Path, data_root) -> dict:
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        raise ValueError("arguments must be an object")
    if name == "warden_summary":
        return results_view.archive_summary(archive, data_root)
    if name == "warden_query":
        table = arguments.get("table")
        if table not in results_view.TABLE_SPECS:
            raise ValueError("unknown offline table")
        return results_view.query_table(
            archive, table,
            q=str(arguments.get("q") or ""),
            kind=arguments.get("kind") or None,
            tool=arguments.get("tool") or None,
            state=arguments.get("state") or None,
            offset=int(arguments.get("offset") or 0),
            limit=int(arguments.get("limit") or 100),
        )
    if name == "warden_js_reports":
        return {"js_reports": results_view.archive_summary(archive, data_root)["js_reports"]}
    if name == "warden_js_report":
        report_id = arguments.get("id")
        if not isinstance(report_id, str) or not report_id:
            raise ValueError("id is required")
        return results_view.OfflineViewer(archive, data_root=data_root).js_report(report_id)
    raise ValueError(f"unknown tool: {name}")


def handle_request(request, archive: Path, data_root=None):
    """Handle one decoded JSON-RPC request; return a response dict or None."""
    if not isinstance(request, dict) or request.get("jsonrpc") != "2.0":
        return {"jsonrpc": "2.0", "id": request.get("id") if isinstance(request, dict) else None,
                "error": {"code": -32600, "message": "invalid JSON-RPC 2.0 request"}}
    method = request.get("method")
    request_id = request.get("id")
    is_notification = "id" not in request
    if not isinstance(method, str):
        if is_notification:
            return None
        return {"jsonrpc": "2.0", "id": request_id,
                "error": {"code": -32600, "message": "method must be a string"}}
    if method.startswith("notifications/"):
        return None
    if method == "initialize":
        result = {
            "protocolVersion": request.get("params", {}).get("protocolVersion", PROTOCOL_VERSION)
            if isinstance(request.get("params"), dict) else PROTOCOL_VERSION,
            "capabilities": {"tools": {}, "resources": {}},
            "serverInfo": SERVER_INFO,
        }
        return {"jsonrpc": "2.0", "id": request_id, "result": result}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": request_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": request_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        params = request.get("params") if isinstance(request.get("params"), dict) else {}
        name = params.get("name")
        try:
            payload = _call_tool(name, params.get("arguments") or {}, archive, data_root)
            result = {"content": [{"type": "text",
                                   "text": json.dumps(payload, ensure_ascii=False)}],
                      "isError": False}
        except (ValueError, OSError, KeyError, TypeError) as exc:
            result = {"content": [{"type": "text", "text": str(exc)}], "isError": True}
        return {"jsonrpc": "2.0", "id": request_id, "result": result}
    if method == "resources/list":
        resources = [
            {"uri": "warden://archive/summary", "name": "Archive summary",
             "mimeType": "application/json",
             "description": "Counts, scope and JS report summary for this archive."},
            {"uri": "warden://archive/js-reports", "name": "JS report summaries",
             "mimeType": "application/json",
             "description": "JavaScript analysis reports associated with this archive."},
        ]
        return {"jsonrpc": "2.0", "id": request_id, "result": {"resources": resources}}
    if method == "resources/read":
        params = request.get("params") if isinstance(request.get("params"), dict) else {}
        uri = params.get("uri")
        if uri == "warden://archive/summary":
            payload = results_view.archive_summary(archive, data_root)
        elif uri == "warden://archive/js-reports":
            payload = {"js_reports": results_view.archive_summary(archive, data_root)["js_reports"]}
        else:
            return {"jsonrpc": "2.0", "id": request_id,
                    "error": {"code": -32602, "message": "unknown resource uri"}}
        return {"jsonrpc": "2.0", "id": request_id, "result": {"contents": [{
            "uri": uri, "mimeType": "application/json",
            "text": json.dumps(payload, ensure_ascii=False)}]}}
    if is_notification:
        return None
    return {"jsonrpc": "2.0", "id": request_id,
            "error": {"code": -32601, "message": f"method not found: {method}"}}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Warden read-only offline MCP server")
    parser.add_argument("--archive", required=True)
    parser.add_argument("--data-root")
    args = parser.parse_args(argv)
    try:
        archive = results_view.resolve_archive(args.archive)
    except ValueError as exc:
        print(f"warden-mcp: {exc}", file=sys.stderr)
        return 1
    data_root = args.data_root if args.data_root else None
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except ValueError:
            response = {"jsonrpc": "2.0", "id": None,
                        "error": {"code": -32700, "message": "parse error"}}
        else:
            response = handle_request(request, archive, data_root)
        if response is not None:
            sys.stdout.write(json.dumps(response, ensure_ascii=False, separators=(",", ":")) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
