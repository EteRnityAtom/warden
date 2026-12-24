"""Run npm/yarn audit on an isolated source snapshot and emit JSON lines.

The bridge keeps command parsing in Python so Warden's source-job runner sees
one bounded record per advisory and never stores raw audit output.  It runs
npx/yarn against the copied snapshot directory and accepts both npm's object
JSON and Yarn's advisory line format.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

MAX_OUTPUT = 8_000_000
TOKEN_ENV = {
    "NPM_TOKEN", "NODE_AUTH_TOKEN", "YARN_NPM_AUTH_TOKEN", "YARN_NPM_AUTH_IDENT",
    "YARN_NPM_REGISTRY_SERVER_TOKEN", "NPM_CONFIG__AUTH", "NPM_CONFIG_EMAIL",
}


def _clean(value, limit: int = 256) -> str:
    text = "".join(ch if 32 <= ord(ch) < 127 else " " for ch in str(value or ""))
    text = re.sub(r"https?://\S+", "advisory", text, flags=re.IGNORECASE)
    return " ".join(text.split())[:limit]


def _child_env() -> dict[str, str]:
    env = {key: value for key, value in os.environ.items()
           if key not in TOKEN_ENV
           and not key.upper().startswith(("NPM_CONFIG_//", "NPM_CONFIG_@"))}
    env["npm_config_ignore_scripts"] = "true"
    env["NPM_CONFIG_USERCONFIG"] = os.devnull
    env["YARN_ENABLE_SCRIPTS"] = "false"
    env["npm_config_registry"] = "https://registry.npmjs.org"
    env["YARN_REGISTRY"] = "https://registry.npmjs.org"
    env["YARN_NPM_REGISTRY_SERVER"] = "https://registry.npmjs.org"
    return env


def _emit(records: list[tuple], lockfile: str) -> int:
    count = 0
    seen = set()
    for payload, package, rule in records:
        rule = _clean(rule)
        package = _clean(package)
        if not rule or rule in seen:
            continue
        seen.add(rule)
        row = {"File": lockfile, "StartLine": 1, "RuleID": rule, "Package": package,
               "Severity": _clean(payload or "unknown", 32) or "unknown"}
        print(json.dumps(row, separators=(",", ":"), ensure_ascii=False))
        count += 1
    return count


def parse_npm(data) -> list[tuple]:
    records = []
    if not isinstance(data, dict):
        return records
    vulnerabilities = data.get("vulnerabilities")
    if isinstance(vulnerabilities, dict):
        for name, item in vulnerabilities.items():
            if not isinstance(item, dict):
                continue
            severity = item.get("severity", "unknown")
            via = item.get("via")
            entries = via if isinstance(via, list) else []
            matched = False
            for entry in entries:
                if isinstance(entry, dict):
                    advisory = entry.get("source") or entry.get("title") or entry.get("name")
                    rule = f"{name}:{advisory}" if advisory else f"{name}:{severity}"
                    records.append((severity, name, rule))
                    matched = True
                elif isinstance(entry, str):
                    records.append((severity, name, f"{name}:{entry}"))
                    matched = True
            if not matched:
                records.append((severity, name, f"{name}:{severity}"))
    return records


def _yarn_audit_command(root: Path, env: dict[str, str]) -> list[str]:
    """Yarn Classic uses `yarn audit`; Yarn 2+ (Berry) uses `yarn npm audit`."""
    version = subprocess.run(["yarn", "--version"], cwd=root, stdin=subprocess.DEVNULL,
                             capture_output=True, text=True, timeout=15, check=False,
                             env=env)
    match = re.match(r"\s*(\d+)", version.stdout)
    if version.returncode == 0 and match and int(match.group(1)) >= 2:
        return ["yarn", "npm", "audit", "--json", "--all", "--recursive", "--no-deprecations"]
    return ["yarn", "audit", "--json"]


def parse_yarn(text: str) -> list[tuple]:
    records = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if not isinstance(item, dict):
            continue
        # Yarn 4 (Berry) `yarn npm audit --json` emits one tree node per
        # advisory: {"value": "<package>", "children": {"ID": ..., ...}}.
        children = item.get("children")
        if (isinstance(item.get("value"), str) and isinstance(children, dict)
                and ("ID" in children or "Issue" in children)):
            package = item["value"]
            rule_id = children.get("ID") or children.get("Issue")
            severity = children.get("Severity", "unknown")
        elif item.get("type") == "auditAdvisory":
            data = item.get("data") if isinstance(item.get("data"), dict) else {}
            advisory = data.get("advisory") if isinstance(data.get("advisory"), dict) else data
            if not isinstance(advisory, dict):
                continue
            package = advisory.get("module_name") or advisory.get("name") or ""
            rule_id = advisory.get("id") or advisory.get("github_advisory_id") or advisory.get("title")
            severity = advisory.get("severity", "unknown")
        else:
            continue
        rule = f"{package}:{rule_id}" if package else str(rule_id or "")
        records.append((severity, package, rule))
    return records


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Warden npm/yarn audit bridge")
    parser.add_argument("--tool", required=True, choices=("npm-audit", "yarn-audit"))
    parser.add_argument("--root", required=True)
    args = parser.parse_args(argv)
    if os.environ.get("WARDEN_SOURCE_ALLOW_NETWORK") != "1":
        print("audit-bridge: npm/yarn audit contacts the package registry; "
              "set WARDEN_SOURCE_ALLOW_NETWORK=1 to opt in", file=sys.stderr)
        return 2
    root = Path(args.root).resolve()
    if not root.is_dir():
        print("audit-bridge: snapshot root is missing", file=sys.stderr)
        return 2
    env = _child_env()
    if args.tool == "npm-audit":
        lockfile = "package-lock.json"
        if not (root / lockfile).is_file():
            print("audit-bridge: package-lock.json is required", file=sys.stderr)
            return 2
        command = ["npm", "audit", "--json", "--package-lock-only",
                   "--registry=https://registry.npmjs.org"]
    else:
        lockfile = "yarn.lock"
        if not (root / lockfile).is_file():
            print("audit-bridge: yarn.lock is required", file=sys.stderr)
            return 2
        command = ["yarn", "audit", "--json"]
    try:
        if args.tool == "yarn-audit":
            command = _yarn_audit_command(root, env)
        completed = subprocess.run(command, cwd=root, stdin=subprocess.DEVNULL,
                                   capture_output=True, text=True,
                                   check=False, env=env)
    except FileNotFoundError:
        print(f"audit-bridge: {command[0]} is not installed", file=sys.stderr)
        return 127
    except (OSError, subprocess.TimeoutExpired) as exc:
        print(f"audit-bridge: audit failed: {type(exc).__name__}", file=sys.stderr)
        return 1
    stdout = completed.stdout[:MAX_OUTPUT]
    if args.tool == "npm-audit":
        try:
            records = parse_npm(json.loads(stdout))
        except ValueError:
            print("audit-bridge: npm returned invalid JSON", file=sys.stderr)
            return 1
    else:
        records = parse_yarn(stdout)
    if completed.returncode not in {0, 1} and not records:
        print(f"audit-bridge: {command[0]} exited with code {completed.returncode}",
              file=sys.stderr)
        return 1
    _emit(records, lockfile)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
