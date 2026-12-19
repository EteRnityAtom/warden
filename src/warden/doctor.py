"""Offline compatibility checks; never contacts a target or installs software."""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

from .catalog import inventory
from .environment import installed_binary, kit_root as default_kit_root

FLAGS = {
    "subfinder": {"-d", "-all", "-rl", "-silent", "-duc"},
    "assetfinder": {"-subs-only"},
    "gau": {"--json", "--threads", "--timeout"},
    "waybackurls": {"-no-subs"},
    "dnsx": {"-silent", "-duc", "-rl", "-t", "-j"},
    "naabu": {"-host", "-p", "-rate", "-c", "-s", "-duc", "-j", "-silent", "-no-stdin"},
    "amass": {"-h"},
    "httpx": {"-u", "-rl", "-t", "-json", "-silent", "-duc", "-proxy"},
    # -title/-td are what Warden's probe needs from the patched build: -title is
    # the switch its fingerprint runs under, -td keeps tech detection identical
    # to httpx's default probe.
    "httpx-waf": {"-u", "-rl", "-t", "-json", "-td", "-title", "-silent", "-duc"},
    "ffuf": {"-u", "-w", "-X", "-rate", "-t", "-json", "-s", "-x"},
    "nuclei": {"-u", "-jsonl", "-omit-raw", "-ni", "-dr", "-duc", "-rl", "-c", "-p", "-H"},
    "katana": {"-u", "-jsonl", "-omit-raw", "-omit-body", "-fs", "-cs", "-cos", "-d", "-dr", "-duc", "-rl", "-c", "-proxy", "-H"},
    "whatweb": {"--color", "--no-errors", "--aggression", "--max-threads", "--follow-redirect"},
}
HARNESSES = ["js_recon_harness.sh", "orchestration_harness.sh",
             "vuln_coverage_harness.sh", "auto_recon_pipeline.sh"]
INSTALLERS = ["install_checklist_tools.sh", "install_cloud_tools.sh", "install_gap_tools.sh",
              "install_gap_tools2.sh", "install_go_tools.sh", "install_python_tools.sh",
              "install_redteam_wsl.sh"]
SCRIPT_PROVIDES = {
    "install_go_tools.sh": {"ffuf", "httpx", "subfinder", "dnsx", "nuclei", "katana", "naabu"},
    "install_checklist_tools.sh": {"puredns", "waybackurls", "gau", "gobuster", "massdns",
                                   "feroxbuster", "trufflehog", "paramspider", "secretfinder", "cloud_enum"},
    "install_cloud_tools.sh": {"aws", "az", "gcloud", "pacu", "scout", "prowler"},
    "install_gap_tools.sh": {"dalfox", "testssl", "arjun", "commix"},
    "install_gap_tools2.sh": {"interactsh-client", "gf", "anew", "gospider", "hakrawler",
                              "qsreplace", "crlfuzz", "ysoserial", "linkfinder", "tplmap", "kiterunner"},
    "install_python_tools.sh": {"jwt_tool", "graphql-cop"},
    "install_redteam_wsl.sh": set(),
}


def check_tool(name: str, flags: set[str]) -> dict:
    # Same lookup as the catalog row, so a setup install in the managed bin
    # agrees here instead of reading as missing from a shell without it on PATH.
    binary = installed_binary(name)
    if not binary:
        return {"present": False, "flags": "unavailable", "execution": "unverified"}
    try:
        # Flagless binaries read stdin, so a closed stdin keeps the probe from
        # waiting on input until the timeout and reading as a launch error.
        result = subprocess.run([binary, "-h"], stdin=subprocess.DEVNULL,
                                capture_output=True, text=True,
                                timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"present": True, "flags": "error", "detail": str(exc), "execution": "unverified"}
    help_text = result.stdout + result.stderr
    offered = set(re.findall(r"(?<![A-Za-z0-9-])--?[A-Za-z][A-Za-z0-9-]*", help_text))
    missing = sorted(flags - offered)
    launch = ("ok" if result.returncode == 0 else
              "help-nonzero" if not missing else "broken")
    return {"present": True, "launch": launch,
            "exit_code": result.returncode,
            "flags": "ok" if not missing else "missing", "missing_flags": missing,
            "detail": (result.stderr or result.stdout).strip()[:500] if result.returncode else "",
            "execution": "unverified"}


def check_script(path: Path) -> dict:
    if not path.is_file():
        return {"present": False, "syntax": "unavailable"}
    try:
        result = subprocess.run(["bash", "-n", str(path)], capture_output=True,
                                text=True, timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"present": True, "syntax": "error", "detail": str(exc)}
    return {"present": True, "syntax": "ok" if result.returncode == 0 else "broken",
            "detail": result.stderr.strip()[:500]}


def adapter_inventory() -> list[dict]:
    """Presence and launch status for every implemented adapter binary.

    Launching and printing help is not compatibility: ``execution`` stays
    ``unverified`` until the adapter's smoke check runs against a lab target.
    """
    from .adapters.registry import SPEC_BY_NAME
    from .catalog import OPERATOR_INPUTS

    rows = []
    for name, spec in sorted(SPEC_BY_NAME.items()):
        binary = installed_binary(spec.binary)
        launch = "unavailable"
        if binary:
            try:
                # Some implemented binaries (kxss) define no flags and read their
                # input from stdin, so an inherited stdin leaves `-h` waiting for
                # input until the timeout and reads as a launch failure. A closed
                # stdin returns at once and the row reports what help it printed.
                result = subprocess.run([binary, "-h"], stdin=subprocess.DEVNULL,
                                        capture_output=True, text=True,
                                        timeout=10, check=False)
                launch = "lists-help" if (result.stdout or result.stderr) else "no-help"
            except (OSError, subprocess.TimeoutExpired):
                launch = "error"
        rows.append({"name": name, "binary": spec.binary, "present": bool(binary),
                     'launchable': not bool(spec.blocked_reason), 'blocked_reason': spec.blocked_reason,
                     'required_inputs': list(OPERATOR_INPUTS.get(name, ())),
                     "launch": launch, "http": spec.http,
                     "execution": "unverified", "notes": spec.notes})
    return rows


def doctor(kit_root: Path | None = None) -> dict:
    from .adapters.registry import plugin_report
    from .bootstrap import MVP_REQUIRED, _probe

    kit_root = kit_root or default_kit_root()
    verify = sorted(kit_root.glob("verify_*.sh")) if kit_root.is_dir() else []
    rows = inventory()
    missing = {row["name"] for row in rows if not row["present"]}
    covered = set().union(*SCRIPT_PROVIDES.values())
    return {
        "inventory": rows,
        "adapters": adapter_inventory(),
        "plugins": plugin_report(),
        "tools": {name: check_tool(name, flags) for name, flags in FLAGS.items()},
        "bbot": {**_probe(next(spec for spec in MVP_REQUIRED if spec.name == "bbot")),
                 "execution": "unverified"},
        "trickest": {"present": installed_binary("trickest-cli") is not None,
                     "execution": "unverified", "cloud_scope_contract": "operator binding required"},
        "kit_root": str(kit_root),
        "harnesses": {name: check_script(kit_root / name) for name in HARNESSES},
        "installers": {name: check_script(kit_root / name) for name in INSTALLERS},
        "verify_scripts": {path.name: check_script(path) for path in verify},
        "installation_plan": {
            "portable_mvp_setup": "warden setup",
            "portable_extended_setup": "warden setup --profile extended",
            "kit_scripts": {script: sorted(missing & names)
                            for script, names in SCRIPT_PROVIDES.items()},
            "missing_without_kit_script": sorted(missing - covered),
            "requires_noninteractive_launcher_check": sorted(
                missing & {"commix", "testssl", "jwt_tool", "graphql-cop", "gobuster"}),
            "note": "Warden setup installs Phase 1 MVP commands on Kali WSL; the extended profile adds other implemented commands. Kit scripts are listed for reference only; they assume a fixed root-owned tool tree, make broad system changes, and are not used for portable setup.",
        },
    }
