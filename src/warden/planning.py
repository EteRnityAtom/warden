"""Versioned, non-executing tool contracts and daemon-authoritative previews."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import shutil
import subprocess
from dataclasses import asdict
from functools import lru_cache
from pathlib import Path

API_VERSION = 2
# asnmap's -auth=false only disables the interactive configurator. Its API
# still requires a key: without one the lookup is rejected and asnmap opens a
# terminal prompt no headless run can answer, so it is not launchable.
REQUIRED_KEYS = {"trickest": ("TRICKEST_TOKEN",), "asnmap": ("PDCP_API_KEY",),
                 "github-subdomains": ("GITHUB_TOKEN",)}
# Native mode skips the key check because a native run uses no hosted API. These
# tools still refuse every launch without their key, so the gap has to stay
# visible in both modes.
KEYED_IN_NATIVE = {"trickest", "asnmap", "github-subdomains"}
DEPENDENCIES = {"puredns": ("massdns",), "shuffledns": ("massdns",),
                "testssl": ("warden-testssl-openssl",)}
INTEGRATIONS = {"bbot": ("bbot", "launch-bbot"),
                "trickest": ("trickest-cli", "run-trickest")}
# A bare command name is not enough: Python's HTTP client also installs an
# ``httpx`` executable that accepts different flags. These tokens are present
# in ProjectDiscovery's help and absent from the Python client's help.
BINARY_SIGNATURES = {"httpx": ("-u", "-silent", "-duc")}


def readiness_tools():
    from .adapters.registry import names
    from .catalog import all_tools
    from .source_jobs import TOOLS as source_tools

    # Report every catalog entry honestly: implemented adapters and source
    # scanners plus the unsupported/helper rows with an explicit reason.  An
    # integration key is an alias when its catalog row uses the binary name
    # (trickest -> trickest-cli); do not list both names as two tools.
    catalog = set(all_tools())
    tools = set(names()) | set(source_tools) | catalog
    for name, (binary, _command) in INTEGRATIONS.items():
        if name not in catalog and binary not in catalog:
            tools.add(name)
    return tuple(sorted(tools))


def build_tool_lookup():
    """Return a resolver for one full readiness pass on POSIX.

    ``shutil.which`` walks every PATH directory for each tool name. On WSL,
    Windows PATH mounts under /mnt make those stats slow, so a full roster spends
    tens of seconds there. This resolver lists each PATH directory once, then
    checks only matching names.
    """
    if os.name != "posix":
        return None
    directories = []
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        directory = entry or os.curdir
        try:
            with os.scandir(directory) as entries:
                names = {item.name for item in entries}
        except OSError:
            continue
        directories.append((directory, names))
    from .environment import managed_bin

    resolved: dict[str, str | None] = {}

    def lookup(name: str) -> str | None:
        if name in resolved:
            return resolved[name]
        if not name:
            result = None
        elif os.sep in name or (os.altsep and os.altsep in name):
            result = shutil.which(name)
        else:
            result = None
            for directory, names in directories:
                if name not in names:
                    continue
                candidate = os.path.join(directory, name)
                if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                    result = candidate
                    break
            if result is None:
                candidate = managed_bin() / name
                if candidate.is_file() and os.access(candidate, os.X_OK):
                    result = str(candidate)
        resolved[name] = result
        return result

    return lookup


@lru_cache(maxsize=1)
def schema_id():
    from .adapters.registry import names
    from .tool_options import tool_schema

    schemas = {name: {key: asdict(value) for key, value in tool_schema(name).items()}
               for name in names()}
    return hashlib.sha256(json.dumps(schemas, sort_keys=True).encode()).hexdigest()


def protocol():
    return {"version": API_VERSION, "tool_schema": schema_id()}


@lru_cache(maxsize=64)
def _binary_signature_error(executable: str, mtime_ns: int, size: int,
                            required: tuple[str, ...]) -> str:
    """Return a readiness reason when a binary is not the expected tool.

    The cache key includes the path, size and mtime so an upgraded binary is
    re-probed. ``--help`` works for both ProjectDiscovery and the Python httpx
    CLI; the required tokens distinguish them. No target is contacted.
    """
    try:
        # A flagless binary reads stdin, so a closed stdin keeps this probe from
        # waiting for input until the timeout and reading as incompatible.
        result = subprocess.run([executable, "--help"], stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=5, check=False)
    except (OSError, subprocess.TimeoutExpired, UnicodeError) as exc:
        return f"{Path(executable).name} compatibility probe failed: {type(exc).__name__}"
    help_text = result.stdout + result.stderr
    missing = [flag for flag in required
               if not re.search(rf"(?<![A-Za-z0-9-]){re.escape(flag)}(?![A-Za-z0-9-])", help_text)]
    if missing:
        return (f"{Path(executable).name} is not the expected ProjectDiscovery httpx; "
                f"help is missing {', '.join(missing)}")
    return ""


def _raw_socket_available() -> bool:
    """True when this process may open raw sockets (root or CAP_NET_RAW)."""
    if not hasattr(os, "geteuid") or os.geteuid() == 0:
        return True
    try:
        status = Path("/proc/self/status").read_text(encoding="ascii", errors="replace")
    except OSError:
        return False
    for line in status.splitlines():
        if line.startswith("CapEff:"):
            try:
                return bool(int(line.split()[1], 16) & (1 << 13))
            except (IndexError, ValueError):
                return False
    return False


_PINNED_VERSION_CACHE: dict[tuple[str, int, int], bool] = {}


def _compat_version_reason(tool: str, executable: str | None) -> str:
    """Refuse reviewed-CLI version drift in the readiness card too."""
    if not executable or tool not in {"waymore", "tlsx"}:
        return ""
    path = Path(executable)
    try:
        info = path.stat()
        if not path.is_file():
            return ""
    except OSError:
        # Tests and stale PATH entries can use placeholder paths; the missing
        # executable reason is reported separately when no real file exists.
        return ""
    if tool == "waymore":
        from .waymore_bridge import waymore_version_ready

        if waymore_version_ready(str(path)):
            return ""
        return "waymore 8.9 is required; older system builds reject the reviewed provider flags"
    key = (os.path.realpath(str(path)), info.st_mtime_ns, info.st_size)
    cached = _PINNED_VERSION_CACHE.get(key)
    if cached is None:
        try:
            done = subprocess.run([str(path), "-version"], stdin=subprocess.DEVNULL,
                                  capture_output=True, text=True, timeout=8, check=False)
            cached = done.returncode == 0 and "1.5.0" in (done.stdout + done.stderr)
        except (OSError, subprocess.SubprocessError):
            cached = False
        _PINNED_VERSION_CACHE[key] = cached
    if cached:
        return ""
    return "tlsx 1.5.0 release binary is required; older builds need a newer Go toolchain"


def _binary_signature_check(tool: str, executable: str | None) -> str:
    required = BINARY_SIGNATURES.get(tool)
    if not required or not executable:
        return ""
    path = Path(executable)
    try:
        info = path.stat()
    except OSError:
        return ""
    if not path.is_file():
        return ""
    return _binary_signature_error(str(path), info.st_mtime_ns, info.st_size, required)


def readiness(controller, tool: str, options: dict | None = None, *, tool_lookup=None):
    from .adapters.registry import get
    from .environment import installed_binary
    from .source_jobs import TOOLS as source_tools

    def tool_path(name: str) -> str | None:
        # Keep shutil.which patchable by callers/tests, with a managed-bin
        # fallback for tools installed by setup but not yet on this PATH.
        if tool_lookup is not None:
            found = tool_lookup(name)
        else:
            found = shutil.which(name) or installed_binary(name)
        if found is None and name == "deep_crawler":
            # The bridge itself also accepts a reviewed local build at
            # ~/deep-crawler-go or WARDEN_DEEP_CRAWLER; readiness must not
            # report "not installed" for a binary the bridge would still find.
            from .deep_crawler_bridge import find_binary

            found = find_binary()
        return found
    from .tool_options import tool_schema
    from .traffic import contract

    options = options or {}
    canonical = 'trickest' if tool == 'trickest-cli' else tool
    adapter = get(tool)
    spec = getattr(adapter, "spec", None)
    integration = INTEGRATIONS.get(canonical)
    binary = integration[0] if integration else getattr(spec, "binary", tool)
    if canonical == "npm-audit":
        binary = "npm"
    elif canonical == "yarn-audit":
        binary = "yarn"
    executable = tool_path(binary)
    version_error = _compat_version_reason(canonical, executable)
    effective = {**(adapter.defaults() if hasattr(adapter, 'defaults') else {}), **options}
    metered = controller._metered(tool, effective)
    blocked = getattr(spec, "blocked_reason", "")
    if controller.native_mode and not metered:
        # A native run without the shared meter sends its own traffic, so a
        # guarded adapter can still launch directly. With the meter on, the
        # proxy route check applies at launch, and the reason has to stay
        # visible instead of a ready card that a run then rejects.
        blocked = ''
    if canonical == "github-subdomains":
        # The installed github-subdomains exits 255 with "token not found" when
        # no token is available, so a ready card would promise a failed launch.
        from .core import github_token

        missing_keys = [] if github_token(controller.secrets) else ["GITHUB_TOKEN"]
    elif canonical == "asnmap":
        # A launch is refused without a reachable key in native mode too, so
        # readiness has to agree, or a preview calls a stage ready that the
        # launcher then rejects. Any source asnmap itself accepts counts.
        from .core import pdcp_key_source

        missing_keys = [] if pdcp_key_source(controller.secrets) else ["PDCP_API_KEY"]
    elif controller.native_mode and canonical not in KEYED_IN_NATIVE:
        missing_keys = []
    else:
        missing_keys = [key for key in REQUIRED_KEYS.get(canonical, ())
                        if not controller.secrets.get(key)]
    missing_dependencies = [name for name in DEPENDENCIES.get(tool, ()) if tool_path(name) is None]
    signature_error = _binary_signature_check(canonical, executable)
    schema = tool_schema(tool) if adapter is not None else {}
    # A required input Warden can supply itself is not a gap: report the file it
    # will use, and keep only genuinely operator-supplied inputs as blockers.
    from .inputs import default_input
    from .prefix_flags import default_prefix_flags

    supplied = {key: default_input(tool, key) for key, meta in schema.items() if meta.required}
    default_inputs = {key: value for key, value in supplied.items() if value}
    required = []
    runtime_inputs = {}
    if adapter is not None and not options.get('exact_args'):
        for key, meta in schema.items():
            if not meta.required:
                continue
            if effective.get(key) in (None, '') or (meta.kind == 'bool' and effective.get(key) is not True):
                if supplied.get(key):
                    runtime_inputs[key] = supplied[key]
                else:
                    required.append(key)
    if canonical == "trickest" and "binding" not in required:
        # run-trickest always needs a reviewed --binding file and Warden has no
        # default to fill in, so a ready card would promise a launch that fails.
        required.append("binding")
    reasons = ([blocked] if blocked else [])
    if not controller.authorized:
        reasons.append('authorization gate is closed')
    if controller.closing:
        reasons.append('workspace is closing')
    if not executable:
        reasons.append(f"{binary} is not installed on the daemon PATH; run setup")
    if signature_error:
        reasons.append(signature_error)
    if version_error:
        reasons.append(version_error)
    if not version_error and spec is not None and spec.preflight is not None:
        # Launch runs spec.preflight too. Report its refusal on the card so a
        # Ready card cannot turn into a failed prepare (for example amass 4.2).
        preflight_error = spec.preflight()
        if preflight_error:
            reasons.append(preflight_error)
    if canonical == "masscan" and not _raw_socket_available():
        reasons.append("masscan needs raw socket privileges; run the daemon as root or grant CAP_NET_RAW")
    if canonical == "xss-chrome":
        # The scanner is the browser: Playwright and a Chromium build both have
        # to exist, or every launch exits with 127.
        from .xss_chrome import browser_status

        browser_gap = browser_status()
        if browser_gap:
            reasons.append(browser_gap)
    if canonical == "subzy":
        # Launch validates the local fingerprint file. Readiness must report a
        # missing or invalid file instead of showing a ready card that fails at
        # prepare or submit.
        from .core import Rejected
        from .config.subzy import selected_fingerprints

        try:
            selected_fingerprints(effective.get("fingerprints"))
        except (Rejected, OSError, ValueError) as exc:
            reasons.append(str(exc))
    if missing_keys:
        reasons.append("missing keys: " + ", ".join(missing_keys))
    if missing_dependencies:
        reasons.append("missing dependencies: " + ", ".join(missing_dependencies))
    if required:
        reasons.append("runtime input required: " + ", ".join(required))
    if getattr(spec, 'requires_meter', False) and not controller._metered(tool, effective):
        # The pinned build is patched to require the shared HTTP proxy, which
        # only exists on a metered route. Say so here instead of launching a job
        # that can only fail with "Warden HTTP proxy is required".
        reasons.append("requires the shared HTTP meter; start the daemon with --meter-http")
    from .catalog import pending_metadata

    catalog_info = pending_metadata(canonical)
    if adapter is None and tool not in source_tools and integration is None:
        if catalog_info is not None:
            reasons.append(f"not launchable ({catalog_info['role']}): {catalog_info['reason']}")
        else:
            reasons.append("no launch adapter is implemented")
    if adapter:
        traffic = contract(tool)
    elif catalog_info is not None:
        traffic = {'mode': catalog_info['role'], 'http_requests_measured': False,
                   'note': f"{catalog_info['purpose']} {catalog_info['reason']}."}
    else:
        traffic = {'mode': 'source' if tool in source_tools else 'integration'}
    if adapter and not blocked:
        if metered:
            traffic = {**traffic, 'mode': 'shared-http-meter', 'http_requests_measured': True,
                       'note': 'HTTP requests pass through the selected shared request meter.'}
        elif controller.native_mode or traffic.get('http_requests_measured'):
            traffic = {**traffic, 'mode': 'native', 'http_requests_measured': False,
                       'note': 'Native tool execution; shared HTTP request measurement is disabled.'}
    # "verified" is a smoke verdict for this exact build, not a guess.
    from .adapters.registry import execution_state
    from .environment import data_root

    execution = execution_state(canonical, data_root() / "smoke.json",
                               native_mode=controller.native_mode)
    from .install import OPTIONAL_TOOLS

    return {"tool": tool, "binary": binary, "path": executable, "installed": bool(executable),
            "ready": not reasons, "optional": canonical in OPTIONAL_TOOLS,
            "blocked_reason": blocked, "reasons": reasons,
            "support_role": (catalog_info['role'] if catalog_info is not None else
                             'executable' if adapter is not None or tool in source_tools
                             or integration is not None else 'unsupported'),
            "purpose": catalog_info['purpose'] if catalog_info is not None else '',
            "safety": catalog_info['safety'] if catalog_info is not None else 'reviewed-adapter',
            "dependencies": list(catalog_info['dependencies']) if catalog_info is not None else [],
            "intentionally_unsupported": (catalog_info is not None and adapter is None
                                         and tool not in source_tools and integration is None),
            "missing_keys": missing_keys, "missing_dependencies": missing_dependencies,
            "required_options": required, "runtime_inputs": runtime_inputs,
            "execution": execution,
            'launch_command': (integration[1] if integration else 'run-source' if tool in source_tools
                               else 'run' if adapter is not None else None),
            'requires_reviewed_binding': canonical == 'trickest',
            'default_prefix_flags': default_prefix_flags(canonical),
            'pinned_prefix_flags': '',
            'default_inputs': default_inputs,
            "traffic": traffic}


async def prepare(controller, tool: str, target: str, options: dict):
    from .core import Rejected

    rotating = isinstance(options, dict) and options.get("rotate_ip") is True
    try:
        # Same validators as submit. No tool process, installation, or scan runs.
        async with asyncio.timeout(60):
            effective, command, addresses = await controller._prepare_target(tool, target, options)
            await controller._check_wordlist(tool, effective)
        state = readiness(controller, tool, effective)
    except (Rejected, OSError, ValueError, TimeoutError) as exc:
        return {"valid": False, "tool": tool, "target": target,
                "errors": [str(exc) or "preparation timed out"], "protocol": protocol()}
    safe_command = [controller.secrets.redact(str(token)) for token in command]
    safe_options = json.loads(controller.secrets.redact(json.dumps(effective)))
    executable = state["path"]
    binary_identity = None
    if executable:
        try:
            info = Path(executable).stat()
        except OSError:
            return {"valid": False, "tool": tool, "target": target,
                    "errors": ["tool executable changed during preparation"], "protocol": protocol()}
        binary_identity = (str(Path(executable).resolve()), info.st_size, info.st_mtime_ns)
    material_options, material_argv = effective, command
    if rotating:
        # The exit proxies are chosen at launch. Hash stable placeholders so a
        # prepare receipt remains valid when run picks the next live pair.
        chosen = effective.get("proxy")
        secure = effective.get("secure_proxy")
        replacements = {}
        if isinstance(chosen, str):
            replacements[chosen] = "iprotator://selected-at-launch"
        if isinstance(secure, str):
            replacements[secure] = "iprotator://secure-at-launch"
        if replacements:
            material_options = dict(effective)
            if isinstance(chosen, str):
                material_options["proxy"] = "iprotator://selected-at-launch"
            if isinstance(secure, str):
                material_options["secure_proxy"] = "iprotator://secure-at-launch"
            material_argv = [replacements.get(token, token) for token in command]
    material = {"tool": tool, "target": target, "options": material_options, "argv": material_argv,
                "addresses": sorted(addresses), "scope": [str(rule) for rule in controller.scope.rules],
                'scope_enforced': controller.scope.enforce, 'native_mode': controller.native_mode,
                "protocol": protocol(), "binary": binary_identity}
    receipt = hashlib.sha256(json.dumps(material, sort_keys=True).encode()).hexdigest()
    return {"valid": state["ready"], "tool": tool, "target": target,
            "options": safe_options, "argv": safe_command, "plan": receipt,
            "readiness": state, "errors": state["reasons"], "protocol": protocol(),
            "runtime_additions": (["optional meter route/CA, authentication and provider files are added at launch"]
                                  if controller._metered(tool, effective) else ["native tool execution; no forced HTTP proxy"])}
