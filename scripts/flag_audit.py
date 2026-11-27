#!/usr/bin/env python3
"""Offline flag audit: does every flag an adapter *intends* to pass actually
exist in that binary's own help output?

This never contacts a target. It builds the argv each spec would run for a lab
target, then looks for every ``-flag`` token in the binary's ``-h``/``--help``
text. A flag that the tool does not offer is reported as MISSING, so it can be
fixed from evidence instead of from assumption.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from build_flag_catalog import flag_groups
from probe_native_options import sample

from warden.adapters.native_options import NATIVE_OPTIONS
from warden.adapters.registry import ADAPTERS
from warden.core import HTTP_TOOLS
from warden.environment import configure_path
from warden.tool_options import tool_schema

# Some tools print the flags we need only for a subcommand or in extended help.
EXTRA_HELP = {
    "gobuster": [["dir", "-h"]],
    "sqlmap": [["-hh"]],
    "interactsh-client": [["--help"]],
    "masscan": [["--help"], ['--nmap']],
    "kiterunner": [["scan", "-h"]],
    "dirsearch": [["--help"]],
    "testssl": [["--help"]],
    "amass": [["enum", "-h"]],
    "puredns": [["bruteforce", "--help"]],
    "subzy": [["run", "--help"]],
    "cloud_enum": [[]],
}

TARGET = {"http": "http://127.0.0.1:8080/", "js": "http://127.0.0.1:8080/app.js",
          "host": "127.0.0.1"}
OPTIONS = {"wordlist": "/tmp/words.txt", "resolvers": "/tmp/resolvers.txt",
           "templates": "/tmp/templates", "ports": "8080", "rate": 1, "threads": 1,
           "templates_approved": True}


# Flags the help text cannot settle, but execution already did:
#   nmap    -sT   documented only as the combined "-sS/sT/sA/sW/sM"
#   masscan -p    its help is prose; "-p <ports>" was accepted when it ran
#   sslscan --no-colour  printed in help but formatted outside the option column
#   commix --ignore-stdin  hidden by SUPPRESS_HELP in src/utils/menu.py;
#           native controlled-lab checks confirm it is accepted and required.
# Masscan --wait is also omitted by its short help. The real authorized
# native-wait retest completed with both expected service records.
EXECUTED_OK = {"nmap": {"-sT"}, "masscan": {"-p", "--wait"}, "sslscan": {"--no-colour"},
               "commix": {"--ignore-stdin"}}


def help_text(binary: str, name: str) -> str:
    invocations = [["-h"], ["--help"], *EXTRA_HELP.get(name, [])]
    blobs = []
    for extra in invocations:
        try:
            result = subprocess.run([binary, *extra], capture_output=True, text=True,
                                    timeout=20, check=False)
        except (OSError, subprocess.TimeoutExpired):
            continue
        blobs.append(result.stdout + result.stderr)
    return re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]', '', "\n".join(blobs))


def main() -> int:
    configure_path()
    with tempfile.TemporaryDirectory(prefix="warden-flag-audit-", dir="/dev/shm") as directory:
        root = Path(directory)
        options = {**OPTIONS, "wordlist": str(root / "words.txt"),
                   "resolvers": str(root / "resolvers.txt"), "templates": str(root / "templates")}
        Path(options["wordlist"]).write_text("public\n", encoding="utf-8")
        Path(options["resolvers"]).write_text("127.0.0.1\n", encoding="utf-8")
        Path(options["templates"]).mkdir()
        (root / "words.kite").write_bytes(b"")
        return audit(options)


def audit(default_options: dict) -> int:
    problems = 0
    for name, adapter in sorted(ADAPTERS.items()):
        spec = getattr(adapter, 'spec', None)
        binary_name = spec.binary if spec else name
        binary = shutil.which(binary_name)
        if not binary:
            print(f"{name:18s} SKIP  binary {binary_name} not present")
            problems += 1
            continue
        target = TARGET["host" if name == "subzy" else "js" if name in {"linkfinder", "secretfinder"} else
                        "http" if name in HTTP_TOOLS else "host"]
        if name in {'subfinder', 'dnsx', 'assetfinder', 'amass', 'gau', 'waybackurls', 'urlfinder', 'waymore', 'asnmap', 'cloud_enum'}:
            target = 'lab.invalid'
        schema = tool_schema(name)
        options = {key: value for key, value in default_options.items() if key in schema}
        for key, rule in NATIVE_OPTIONS.get(name, {}).items():
            options.setdefault(key, sample(rule, Path(default_options['wordlist']).parent))
        if name in {'feroxbuster', 'gobuster'}:
            options.pop('filter_codes', None)
        if name == 'nmap' and 'ports' in options:
            options.pop('top_ports', None)
        if name == 'arjun' and options.get('stable_mode'):
            options.pop('delay_seconds', None)
            options['threads'] = 1
        if name == "kiterunner":
            options["wordlist"] = str(Path(default_options["wordlist"]).with_suffix(".kite"))
        if name == "nuclei":
            options["templates_approved"] = True
        try:
            argv = adapter.build_cmd(target, options, 1)
        except Exception as exc:  # noqa: BLE001 - argv validation failures are findings too
            print(f"{name:18s} ARGV  {type(exc).__name__}: {exc}")
            problems += 1
            continue
        text = help_text(binary, name)
        advertised = set().union(*(group for group, _description in flag_groups(text)))
        missing = []
        for index, token in enumerate(argv[1:], 1):
            if name == 'shuffledns' and argv[index - 1] == '-mcmd':
                child = shutil.which('massdns')
                if token != '--root' or child is None or '--root' not in help_text(child, 'massdns'):
                    missing.append('Massdns child option: ' + token)
                continue
            if not token.startswith("-") or token == "-":
                continue
            flag = token.split("=", 1)[0]
            # Tolerate combined listings such as nmap's "-sS/sT" and masscan's
            # "-p80": only alphanumerics block a boundary, not punctuation.
            pattern = r"(?<![A-Za-z0-9])" + re.escape(flag) + r"(?![A-Za-z0-9])"
            if flag not in advertised and not re.search(pattern, text) and flag not in EXECUTED_OK.get(name, set()):
                missing.append(flag)
        if missing:
            problems += 1
            print(f"{name:18s} MISSING {', '.join(missing)}")
            for flag in missing:
                hint = [line.strip() for line in text.splitlines() if flag.strip("-") in line][:1]
                if hint:
                    print(f"    help mentions: {hint[0][:140]}")
        else:
            print(f"{name:18s} ok")
    print(f"problem_adapters={problems}")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
