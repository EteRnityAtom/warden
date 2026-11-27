"""Burp MCP handoff.

A candidate is pushed to Burp Repeater for manual verification and nothing
more. The framework never marks the candidate verified and never calls it a
finding: the operator must still prove it in Burp and then run
``candidate-verify`` with a proof reference.

MCP tools are discovered before calling Repeater. The real Burp MCP server
uses an SSE session; the MCP SDK handles the session endpoint and async events.
"""

from __future__ import annotations

import asyncio
import json
import os
from dataclasses import dataclass
from datetime import timedelta
from urllib.parse import urlsplit

import httpx

MAX_REPLY = 1_000_000
DEFAULT_TOOL = "create_repeater_tab"


@dataclass(frozen=True)
class Endpoint:
    url: str
    token: str | None = None
    tool: str = DEFAULT_TOOL
    timeout: float = 10.0


def endpoint_from_env(environ: dict | None = None) -> Endpoint | None:
    environ = os.environ if environ is None else environ
    url = environ.get("WARDEN_BURP_MCP_URL")
    if not url:
        return None
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return None
    try:
        timeout = float(environ.get("WARDEN_BURP_MCP_TIMEOUT", "10"))
    except ValueError:
        timeout = 10.0
    tool = environ.get("WARDEN_BURP_MCP_TOOL") or DEFAULT_TOOL
    return Endpoint(url=url, token=environ.get("WARDEN_BURP_MCP_TOKEN") or None,
                    tool=tool, timeout=min(120.0, max(1.0, timeout)))


def repeater_payload(url: str, request: str) -> dict:
    parts = urlsplit(url)
    secure = parts.scheme == "https"
    return {"content": request,
            "targetHostname": parts.hostname or "",
            "targetPort": parts.port or (443 if secure else 80),
            "usesHttps": secure}


def _is_sse(endpoint: Endpoint) -> bool:
    return urlsplit(endpoint.url).path.rstrip("/").endswith("/sse")


async def _sse_exchange(endpoint: Endpoint, operation: str,
                        payload: dict | None = None) -> dict:
    from mcp import ClientSession
    from mcp.client.sse import sse_client

    from ..core import Rejected

    headers = {"Authorization": f"Bearer {endpoint.token}"} if endpoint.token else None
    try:
        async with asyncio.timeout(endpoint.timeout):
            async with (sse_client(endpoint.url, headers=headers,
                                   timeout=endpoint.timeout) as streams,
                        ClientSession(*streams, read_timeout_seconds=timedelta(
                            seconds=endpoint.timeout)) as session):
                    await session.initialize()
                    tools = (await session.list_tools()).tools
                    names = [tool.name for tool in tools]
                    if operation == "inspect":
                        return {"endpoint": endpoint.url, "tools": names,
                                "configured_tool": endpoint.tool,
                                "configured_tool_available": endpoint.tool in names}
                    if endpoint.tool not in names:
                        raise Rejected(f"Burp MCP tool {endpoint.tool} is unavailable")
                    reply = await session.call_tool(endpoint.tool, arguments=payload or {})
                    if reply.isError:
                        raise Rejected("Burp MCP Repeater tool reported an error")
                    return {"tool": endpoint.tool, "reply": reply.model_dump(by_alias=True)}
    except Rejected:
        raise
    except Exception as exc:
        raise Rejected(f"Burp MCP SSE exchange failed: {type(exc).__name__}: {exc}") from exc


async def _post(endpoint: Endpoint, payload: dict) -> dict:
    from ..core import Rejected

    headers = {"Accept": "application/json"}
    if endpoint.token:
        headers["Authorization"] = f"Bearer {endpoint.token}"
    try:
        async with asyncio.timeout(endpoint.timeout):
            async with (httpx.AsyncClient(trust_env=False, follow_redirects=False) as client,
                        client.stream("POST", endpoint.url, json=payload, headers=headers) as response):
                if response.status_code != 200:
                    raise Rejected(f"Burp MCP returned HTTP {response.status_code}")
                raw = bytearray()
                async for chunk in response.aiter_bytes():
                    raw.extend(chunk)
                    if len(raw) > MAX_REPLY:
                        raise Rejected("Burp MCP reply exceeded its size limit")
    except (TimeoutError, OSError, httpx.HTTPError) as exc:
        raise Rejected(f"Burp MCP exchange failed: {type(exc).__name__}: {exc}") from exc
    if not raw:
        raise Rejected("Burp MCP returned an empty reply")
    try:
        reply = json.loads(raw)
    except (ValueError, UnicodeError) as exc:
        raise Rejected("Burp MCP returned invalid JSON") from exc
    if not isinstance(reply, dict):
        raise Rejected("Burp MCP returned an unexpected payload")
    if reply.get("error"):
        raise Rejected(f"Burp MCP error: {str(reply['error'])[:300]}")
    result = reply.get("result")
    if isinstance(result, dict) and result.get("isError") is True:
        raise Rejected("Burp MCP Repeater tool reported an error")
    return reply


async def inspect(endpoint: Endpoint) -> dict:
    """Discover the MCP tool names this Burp server exposes."""
    if _is_sse(endpoint):
        return await _sse_exchange(endpoint, "inspect")
    reply = await _post(endpoint, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    result = reply.get("result") if isinstance(reply, dict) else None
    tools = [row.get("name") for row in (result or {}).get("tools", [])
             if isinstance(row, dict) and row.get("name")]
    return {"endpoint": endpoint.url, "tools": tools,
            "configured_tool": endpoint.tool,
            "configured_tool_available": endpoint.tool in tools}


async def push(endpoint: Endpoint, url: str, request: str) -> dict:
    if _is_sse(endpoint):
        return await _sse_exchange(endpoint, "push", repeater_payload(url, request))
    reply = await _post(endpoint, {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                                   "params": {"name": endpoint.tool,
                                              "arguments": repeater_payload(url, request)}})
    return {"tool": endpoint.tool, "reply": reply.get("result")}


async def push_candidate(controller, index: int, approved: bool,
                         endpoint: Endpoint | None = None) -> dict:
    """Gate, then hand one endpoint candidate to Burp Repeater."""
    from ..core import Rejected

    if not controller.native_mode and approved is not True:
        raise Rejected("pushing to Burp Repeater requires explicit approval")
    if not controller.authorized:
        raise Rejected("authorization gate is closed")
    endpoint = endpoint or endpoint_from_env()
    if endpoint is None:
        raise Rejected("Burp MCP is not configured; set WARDEN_BURP_MCP_URL")
    handoff = controller.candidate_handoff(index)
    result = await push(endpoint, handoff["url"], handoff["request"])
    controller.event("candidate_handoff", index=index, tool=endpoint.tool, verified=False)
    return {"sent": True, "candidate": index, "url": handoff["url"],
            "tool": endpoint.tool, "verified": False, "result": result,
            "note": "Manual Repeater review is still required; Warden never promotes a candidate"}


__all__ = ["DEFAULT_TOOL", "Endpoint", "endpoint_from_env", "inspect", "push",
           "push_candidate", "repeater_payload"]
