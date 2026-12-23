"""Adapter for Warden's bounded, scope-pinned WebSocket message probe."""

from __future__ import annotations

import sys

from .options import OptionMeta
from .spec import ToolSpec, json_line


def _output_dir() -> str:
    from warden.environment import data_root

    return str(data_root() / "ws-fuzz")


def ws_fuzz_argv(target: str, options: dict, rate_cap: int) -> list[str]:
    value = str(target or "").strip()
    if "://" not in value:
        value = "ws://" + value
    else:
        scheme, rest = value.split("://", 1)
        if scheme.lower() in {"http", "https"}:
            value = ("wss://" if scheme.lower() == "https" else "ws://") + rest
    command = [
        sys.executable, "-u", "-m", "warden.ws_fuzzer",
        "--target", value,
        "--output-dir", _output_dir(),
        "--max-messages", str(options.get("max_messages", 10)),
        "--wait-seconds", str(options.get("wait_seconds", 1)),
        "--timeout", str(options.get("request_timeout", 10)),
    ]
    for domain in str(options.get("allow_domains") or "").split(","):
        domain = domain.strip()
        if domain:
            command.extend(["--allow-domain", domain])
    if options.get("no_subdomains"):
        command.append("--no-subdomains")
    messages = str(options.get("messages") or "").splitlines()
    if messages:
        if options.get("messages_approved"):
            command.append("--messages-approved")
        for message in messages:
            if message:
                command.extend(["--message", message])
    return command


OPTION_META = {
    "allow_domains": OptionMeta(
        "str", "Authorized scope domains",
        help="Set automatically by Warden from the active scope filter."),
    "no_subdomains": OptionMeta(
        "bool", "Restrict connections to exact hosts only",
        help="Set automatically by Warden when scope does not authorize subdomains."),
    "messages": OptionMeta(
        "str", "Newline-separated custom WebSocket messages",
        help="Leave unset for reviewed GraphQL handshake probes; custom messages require messages_approved."),
    "messages_approved": OptionMeta(
        "bool", "I approve these custom WebSocket messages",
        help="Required before any custom message is sent."),
    "max_messages": OptionMeta(
        "int", "Maximum messages sent", minimum=1, maximum=None),
    "wait_seconds": OptionMeta(
        "int", "Response wait per message (seconds)", minimum=0, maximum=None),
    "request_timeout": OptionMeta(
        "int", "Connect and handshake timeout (seconds)", minimum=1, maximum=None),
}

SPECS = (
    ToolSpec(
        "ws-fuzz",
        "python3",
        ws_fuzz_argv,
        json_line,
        options=frozenset(OPTION_META),
        option_meta=OPTION_META,
        http=False,
        proxy_env=False,
        notes=(
            "Bounded WebSocket probe: scope-pinned handshake, reviewed GraphQL "
            "connection_init/subscribe/ping messages, digest-only response records; "
            "custom messages require messages_approved; not counted by the HTTP meter"
        ),
    ),
)

__all__ = ["SPECS", "ws_fuzz_argv"]
