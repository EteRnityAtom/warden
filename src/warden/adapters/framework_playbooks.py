"""Adapter for Warden's scope-gated framework playbook checker."""

from __future__ import annotations

import sys

from .options import OptionMeta
from .spec import ToolSpec, http_url, json_line


def _output_dir() -> str:
    from warden.environment import data_root

    return str(data_root() / "framework-playbooks")


def framework_playbooks_argv(target: str, options: dict, rate_cap: int) -> list[str]:
    command = [
        sys.executable, "-u", "-m", "warden.framework_playbooks_bridge",
        "--target", http_url(target, "framework-playbooks"),
        "--output-dir", _output_dir(),
        "--request-timeout", str(options.get("request_timeout", 15)),
        "--max-paths", str(options.get("max_paths", 0)),
    ]
    for domain in str(options.get("allow_domains") or "").split(","):
        domain = domain.strip()
        if domain:
            command.extend(["--allow-domain", domain])
    if options.get("no_subdomains"):
        command.append("--no-subdomains")
    framework = options.get("framework")
    if framework:
        command.extend(["--framework", str(framework)])
    return command


SPECS = (
    ToolSpec(
        "framework-playbooks",
        "python3",
        framework_playbooks_argv,
        json_line,
        options=frozenset({"allow_domains", "no_subdomains", "framework", "max_paths",
                           "request_timeout"}),
        option_meta={
            "allow_domains": OptionMeta(
                "str", "Authorized scope domains",
                help="Set automatically by Warden from the active scope filter."),
            "no_subdomains": OptionMeta(
                "bool", "Restrict requests to exact hosts only",
                help="Set automatically by Warden when scope does not authorize subdomains."),
            "framework": OptionMeta(
                "choice", "Force a framework playbook",
                choices=("spring", "laravel", "nextjs", "django", "symfony", "fastapi",
                         "graphql", "go-pprof", "jwt", "ssti", "deserialization"),
                help="Leave unset for automatic selection from detected technologies and page signatures."),
            "max_paths": OptionMeta(
                "int", "Maximum discovery paths probed (0 = no limit)", minimum=0, maximum=None,
                help="Bounds GET-only framework path probes per target; 0 probes every planned path."),
            "request_timeout": OptionMeta(
                "int", "Per-request timeout (seconds)", minimum=1, maximum=None),
        },
        http=True,
        proxy_env=True,
        notes=(
            "Framework playbook checker: detects Spring, Laravel, Next.js, Django, Symfony, "
            "FastAPI, GraphQL, Go pprof, JWT, SSTI and deserialization playbooks, probes only "
            "reviewed low-impact GET paths through the shared meter, and stores detected "
            "checks and matched exposure signatures with digests (never secret bodies)"
        ),
    ),
)

__all__ = ["SPECS", "framework_playbooks_argv"]
