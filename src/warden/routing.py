"""Explicit per-job routes. An unavailable route never falls back to direct."""

from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

# These adapters use dynamically linked TCP clients. Raw packet scanners and
# static Go executables cannot be routed by LD_PRELOAD/proxychains.
PRELOAD_TOOLS = frozenset({
    "nmap", "whatweb", "dirsearch", "wfuzz", "arjun", "linkfinder", "secretfinder",
    "sqlmap", "ghauri", "commix", "graphw00f", "wafw00f", "testssl", "sslyze", "sslscan",
})


def route_for(tool: str, proxy: str | None, native: bool, spec=None) -> str:
    from .core import Rejected, validated_proxy

    if proxy is None:
        return "direct"
    validated_proxy(proxy)
    if tool == "subjs":
        return "mediated-fetch"
    if getattr(spec, "proxy_env", False):
        return "environment"
    if native:
        return "native"
    if tool not in PRELOAD_TOOLS and not getattr(spec, "proxychains", False):
        raise Rejected(f"{tool} has no verified proxy route; direct fallback is disabled")
    if urlsplit(proxy).scheme not in {"http", "socks5"}:
        raise Rejected("proxychains routes require an HTTP or SOCKS5 proxy")
    if wrapper_path() is None:
        raise Rejected("proxychains4 is required for this route; install it before launch")
    return "proxychains"


def wrapper_path() -> str | None:
    return shutil.which("proxychains4") or shutil.which("proxychains")


def write_proxy_config(proxy: str) -> Path:
    from .core import Rejected, validated_proxy

    validated_proxy(proxy)
    parts = urlsplit(proxy)
    if parts.scheme not in {"http", "socks5"}:
        raise Rejected("proxychains routes require an HTTP or SOCKS5 proxy")
    descriptor, name = tempfile.mkstemp(prefix="warden-route-", suffix=".conf", dir="/dev/shm")
    path = Path(name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write("strict_chain\nproxy_dns\nquiet_mode\n"
                         "tcp_read_time_out 15000\ntcp_connect_time_out 8000\n"
                         f"[ProxyList]\n{parts.scheme} {parts.hostname} {parts.port}\n")
        path.chmod(0o600)
        return path
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def wrap(command: list[str], config: Path) -> list[str]:
    from .core import Rejected

    binary = wrapper_path()
    if binary is None:
        raise Rejected("proxychains route disappeared before launch; direct fallback is disabled")
    return [binary, "-q", "-f", str(config), *command]
