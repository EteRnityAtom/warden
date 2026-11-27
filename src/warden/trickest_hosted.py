"""Validated binding and temporary config for an explicitly approved cloud run."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from .core import Rejected, Scope, host_of, is_bare_host, positive_int

NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
REF_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_. -]{0,127}\Z")
ALLOWED = {"workflow", "space", "project", "url", "target_input", "output_nodes",
           "non_recursive", "accepts_list", "machines", "fleet", "local_fallback"}


@dataclass(frozen=True)
class Binding:
    reference: tuple[str, ...]
    target_input: str
    output_nodes: tuple[str, ...]
    accepts_list: bool
    machines: int
    fleet: str
    local_fallback: dict | None = None


def _name(value: object, field: str) -> str:
    if not isinstance(value, str) or not REF_NAME.fullmatch(value):
        raise Rejected(f"{field} must be a short workflow name")
    return value


def reference_for(workflow: object = None, space: object = None,
                  project: object = None, url: object = None) -> tuple[str, ...]:
    if url is not None:
        if any(value is not None for value in (workflow, space, project)):
            raise Rejected("use either a Trickest URL or workflow and space names")
        if not isinstance(url, str):
            raise Rejected("Trickest URL is invalid")
        parsed = urlsplit(url)
        if (parsed.scheme != "https" or not parsed.hostname or
                not (parsed.hostname == "trickest.io" or
                     parsed.hostname.endswith(".trickest.io")) or
                parsed.username or parsed.password or parsed.fragment):
            raise Rejected("Trickest URL must be a clean HTTPS trickest.io workflow URL")
        return ("--url", url)
    reference = ("--workflow", _name(workflow, "workflow"),
                 "--space", _name(space, "space"))
    if project is not None:
        reference += ("--project", _name(project, "project"))
    return reference


def load_binding(path: str, *, enforce_review=True) -> Binding:
    source = Path(path).expanduser().resolve()
    if not source.is_file() or source.stat().st_size > 32_768:
        raise Rejected("Trickest binding must be an existing YAML file up to 32 KiB")
    try:
        with source.open("r", encoding="utf-8") as stream:
            content = stream.read(32_769)
        if len(content) > 32_768:
            raise Rejected("Trickest binding grew beyond 32 KiB while reading")
        data = yaml.safe_load(content)
    except (OSError, UnicodeError, yaml.YAMLError) as exc:
        raise Rejected(f"cannot read Trickest binding: {exc}") from exc
    if isinstance(data, dict) and set(data) == {"trickest"}:
        data = data["trickest"]
    if not isinstance(data, dict) or set(data) - ALLOWED:
        raise Rejected("Trickest binding contains unknown fields or is not an object")
    if enforce_review and data.get("non_recursive") is not True:
        raise Rejected("hosted execution requires an operator-reviewed nonrecursive workflow")
    accepts_list = data.get("accepts_list", False)
    if type(accepts_list) is not bool:
        raise Rejected("accepts_list must be true or false")
    reference = reference_for(data.get("workflow"), data.get("space"),
                              data.get("project"), data.get("url"))
    target_input = data.get("target_input")
    if not isinstance(target_input, str) or not NAME.fullmatch(target_input):
        raise Rejected("target_input must be the exact input node or parameter name")
    nodes = data.get("output_nodes")
    if (not isinstance(nodes, list) or not 1 <= len(nodes) <= 20 or
            any(not isinstance(node, str) or not NAME.fullmatch(node) for node in nodes) or
            len(set(nodes)) != len(nodes)):
        raise Rejected("output_nodes must contain 1 to 20 distinct node names")
    machines = positive_int(data.get("machines", 1), "machines", 32)
    fleet = data.get("fleet", "Managed fleet")
    if not isinstance(fleet, str) or not 1 <= len(fleet) <= 100 or "\n" in fleet:
        raise Rejected("fleet must be a short name")
    fallback = data.get("local_fallback")
    if fallback is not None:
        if (not isinstance(fallback, dict) or set(fallback) - {"recipe", "options", "max_hosts"}
                or fallback.get("recipe") != "subdomain-web"):
            raise Rejected("local_fallback requires the reviewed read-only subdomain-web recipe")
        options = fallback.get("options", {})
        if (not isinstance(options, dict) or set(options) - {"subfinder", "httpx", "katana"}
                or any(not isinstance(stage, dict) for stage in options.values())):
            raise Rejected("local fallback stage options are invalid or enable sensitive endpoints")
        fallback = {"recipe": "subdomain-web", "options": options,
                    "max_hosts": positive_int(fallback.get("max_hosts", 20), "fallback max hosts", 100)}
    return Binding(reference, target_input, tuple(nodes), accepts_list, machines, fleet, fallback)


def checked_seeds(scope: Scope, seeds: list[str]) -> list[str]:
    if not isinstance(seeds, list) or not 1 <= len(seeds) <= 100:
        raise Rejected("Trickest requires 1 to 100 explicit seed hosts")
    result = []
    for seed in seeds:
        host = host_of(seed)
        if not is_bare_host(seed, host) or not scope.allows(host):
            raise Rejected(f"Trickest seed is not a bare in-scope host: {seed}")
        if host not in result:
            result.append(host)
    return result


def config_for(binding: Binding, seeds: list[str]) -> str:
    if not isinstance(seeds, list) or not seeds:
        raise Rejected("Trickest config requires at least one checked seed")
    if len(seeds) > 1 and not binding.accepts_list:
        raise Rejected("this workflow binding does not declare a list-capable target input")
    data = {"input": {binding.target_input: seeds[0] if len(seeds) == 1 else seeds},
            "output": list(binding.output_nodes),
            "machines": binding.machines, "fleet": binding.fleet}
    return yaml.safe_dump(data, sort_keys=False)
