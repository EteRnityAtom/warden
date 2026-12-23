"""Built-in, scope-gated .git exposure adapters (git-dumper and githack)."""

from __future__ import annotations

import sys

from .options import OptionMeta
from .spec import ToolSpec, http_url, json_line


def _output_dir() -> str:
    from warden.environment import data_root

    return str(data_root() / "git-exposure")


def _argv(target: str, options: dict, rate_cap: int, mode: str) -> list[str]:
    command = [
        sys.executable, "-u", "-m", "warden.git_exposure_bridge",
        "--target", http_url(target, "git-exposure"),
        "--output-dir", _output_dir(),
        "--mode", mode,
        "--request-timeout", str(options.get("request_timeout", 15)),
    ]
    for domain in str(options.get("allow_domains") or "").split(","):
        domain = domain.strip()
        if domain:
            command.extend(["--allow-domain", domain])
    if options.get("no_subdomains"):
        command.append("--no-subdomains")
    return command


OPTION_META = {
    "allow_domains": OptionMeta(
        "str", "Authorized scope domains",
        help="Set automatically by Warden from the active scope filter."),
    "no_subdomains": OptionMeta(
        "bool", "Restrict requests to exact hosts only",
        help="Set automatically by Warden when scope does not authorize subdomains."),
    "request_timeout": OptionMeta(
        "int", "Per-request timeout (seconds)", minimum=1, maximum=None),
}
OPTIONS = frozenset(OPTION_META)

SPECS = (
    ToolSpec(
        "git-dumper", "python3",
        lambda target, options, cap: _argv(target, options, cap, "dumper"),
        json_line,
        options=OPTIONS,
        option_meta=OPTION_META,
        http=True,
        proxy_env=True,
        notes=(
            "Built-in scope-gated .git exposure probe (HEAD, config, index, reflog) "
            "through the shared meter; emits metadata and digests only"
        ),
    ),
    ToolSpec(
        "githack", "python3",
        lambda target, options, cap: _argv(target, options, cap, "hack"),
        json_line,
        options=OPTIONS,
        option_meta=OPTION_META,
        http=True,
        proxy_env=True,
        notes=(
            "Built-in .git source-recovery marker probe (HEAD, index, packed refs, "
            "commit message) through the shared meter; emits metadata and digests only"
        ),
    ),
)

__all__ = ["SPECS"]
