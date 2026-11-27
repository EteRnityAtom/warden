#!/usr/bin/env python3
"""Exercise Warden's Repeater handoff over a real local MCP SSE transport."""

import asyncio
import json
import socket
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import uvicorn
from mcp.server.fastmcp import FastMCP

from warden.core import Controller, Job, Scope
from warden.environment import configure_path
from warden.integrations import burp


async def main():
    configure_path()
    seen = []
    server_app = FastMCP("warden-burp-sse-lab")

    @server_app.tool(name="create_repeater_tab")
    def repeater(content: str, targetHostname: str, targetPort: int,
                 usesHttps: bool) -> str:
        seen.append((content, targetHostname, targetPort, usesHttps))
        return "created"

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    config = uvicorn.Config(server_app.sse_app(), host="127.0.0.1", port=port,
                            log_level="error", lifespan="on")
    server = uvicorn.Server(config)
    task = asyncio.create_task(server.serve())
    try:
        for _ in range(100):
            if server.started:
                break
            await asyncio.sleep(0.05)
        if not server.started:
            raise RuntimeError("local MCP SSE server did not start")
        endpoint = burp.Endpoint(f"http://127.0.0.1:{port}/sse", timeout=10)
        discovered = await burp.inspect(endpoint)
        controller = Controller(Scope(["example.com"]), True)
        controller._candidate(Job("fixture", "subfinder", "example.com", []),
                              "https://example.com/api")
        result = await burp.push_candidate(controller, 0, True, endpoint)
        print(json.dumps({"discovered": discovered["configured_tool_available"],
                          "sent": result["sent"], "received": len(seen),
                          "verified": controller.candidates[0]["verified"]}))
        return 0 if discovered["configured_tool_available"] and result["sent"] and len(seen) == 1 else 1
    finally:
        server.should_exit = True
        await task


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
