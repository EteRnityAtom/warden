#!/usr/bin/env bash
# Run with: bash install.sh on Linux. This file works from /mnt/c too.
set -euo pipefail

if [[ "$(uname -s)" != Linux ]]; then
  echo 'Warden requires Linux.' >&2
  exit 1
fi

os_release_fields() {
  [[ -r "$1" ]] && grep -Eq '^[[:space:]]*[A-Za-z_][A-Za-z0-9_]*=' "$1"
}

os_release=/etc/os-release
if ! os_release_fields "$os_release"; then
  os_release=/usr/lib/os-release
fi
if ! os_release_fields "$os_release"; then
  echo 'Cannot identify the Linux distribution.' >&2
  exit 1
fi
# WSL is optional. The installer reads os-release to name the host and
# currently uses apt-get for system prerequisites.
# shellcheck disable=SC1090
. "$os_release"
if ! command -v apt-get >/dev/null 2>&1; then
  echo "Warden's installer currently needs apt-get (Debian, Ubuntu, Kali)." >&2
  echo "Install Warden manually on ${PRETTY_NAME:-this Linux distribution}." >&2
  exit 1
fi

installer_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
if [[ "$(id -u)" -eq 0 ]]; then
  package_command=()
elif command -v sudo >/dev/null 2>&1; then
  package_command=(sudo -n)
else
  echo 'Installing system prerequisites requires root or passwordless sudo.' >&2
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  "${package_command[@]}" apt-get update
  "${package_command[@]}" apt-get install -y --no-install-recommends python3 python3-venv python3-pip
fi

if ! python3 -c 'import sys; raise SystemExit(sys.version_info < (3, 11))'; then
  echo 'Warden requires Python 3.11 or newer.' >&2
  exit 1
fi

data_base="${XDG_DATA_HOME:-${HOME}/.local/share}"
if [[ "$data_base" != /* ]]; then
  echo "XDG_DATA_HOME must be an absolute path: $data_base" >&2
  exit 1
fi
warden_venv="$data_base/warden/venv"
mkdir -p -- "$(dirname -- "$warden_venv")"
chmod 700 -- "$(dirname -- "$warden_venv")"
if [[ -x "$warden_venv/bin/python" ]] && ! "$warden_venv/bin/python" -m pip --version >/dev/null 2>&1; then
  # A Kali Python upgrade can leave the old interpreter symlink present while
  # its venv packages are no longer importable. Retain it for diagnosis.
  stale_venv="$warden_venv.stale.$(date +%Y%m%d%H%M%S)"
  mv -- "$warden_venv" "$stale_venv"
  echo "Moved stale Warden venv to: $stale_venv" >&2
fi
if [[ ! -x "$warden_venv/bin/python" ]]; then
  if ! python3 -m venv "$warden_venv"; then
    "${package_command[@]}" apt-get update
    "${package_command[@]}" apt-get install -y --no-install-recommends python3-venv python3-pip
    python3 -m venv "$warden_venv"
  fi
fi

# A source checkout also gets the test gate's tools. Installing runtime
# dependencies alone left `python3 scripts/pytest_gate.py` with no pytest in a
# development checkout, so the suite could not run against the installed code.
install_target="$installer_dir"
if [[ -e "$installer_dir/.git" ]]; then
  install_target="$installer_dir[dev]"
fi
"$warden_venv/bin/python" -m pip install --disable-pip-version-check "$install_target"

# `warden setup` exits 0 whenever Warden itself can still run, so its status
# says nothing about the tool roster. Read the report instead: printing
# "installed" over a broken apt/sudo path is how a failed install looked fine.
# Permanent gaps are different: some tools have no upstream source and some are
# knowingly incompatible with this image, so no privileged install can ever be
# complete. Those are reported loudly and still exit 0; only tools that were
# attempted and came out broken fail the installer.
setup_report="$(mktemp "${TMPDIR:-/tmp}/warden-setup.XXXXXXXX")"
trap 'rm -f -- "$setup_report"' EXIT
if ! "$warden_venv/bin/warden" setup >"$setup_report"; then
  cat -- "$setup_report" >&2
  echo 'warden setup did not complete; the tool roster is unverified.' >&2
  exit 1
fi
if ! "$warden_venv/bin/python" -c '
import json
import sys

# No source to install from, or reviewed as incompatible with this image:
# a privileged rerun cannot change these, so they never fail the install.
PERMANENT = {"unavailable", "incompatible", "missing", "skipped"}
OK = {"ready", "installed"}


def describe(entries):
    for name, row in sorted(entries):
        state = (row or {}).get("state")
        detail = str((row or {}).get("detail") or "").strip()
        print(f"  {name}: {state}" + (f" - {detail}" if detail else ""), file=sys.stderr)


try:
    with open(sys.argv[1], encoding="utf-8") as handle:
        report = json.load(handle)
except (OSError, ValueError):
    report = None
rows = report.get("tools") if isinstance(report, dict) else None
if not isinstance(rows, dict) or not rows:
    print("warden setup wrote no readable tool report.", file=sys.stderr)
    raise SystemExit(1)
ready = [(name, row) for name, row in rows.items() if (row or {}).get("state") in OK]
gaps = [(name, row) for name, row in rows.items() if (row or {}).get("state") in PERMANENT]
broken = [(name, row) for name, row in rows.items()
          if (row or {}).get("state") not in OK | PERMANENT]
print(f"warden setup: {len(ready)}/{len(rows)} tools ready", file=sys.stderr)
if gaps:
    print("", file=sys.stderr)
    print("PERMANENT GAPS - no upstream source, or incompatible with this image:", file=sys.stderr)
    print("These are not install failures; Warden runs and their jobs fail on their own.", file=sys.stderr)
    describe(gaps)
if broken:
    print("", file=sys.stderr)
    print("INSTALL FAILED - these tools were attempted and are not runnable:", file=sys.stderr)
    describe(broken)
    for note in report.get("notes") or []:
        print(f"  note: {note}", file=sys.stderr)
    raise SystemExit(1)
raise SystemExit(0)
' "$setup_report"; then
  echo '' >&2
  echo 'Fix the failed installs above - most need root or passwordless sudo for system' >&2
  echo 'packages - then rerun: bash install.sh' >&2
  echo "The CLI itself is installed at: $warden_venv/bin/warden" >&2
  exit 1
fi
echo "Warden is installed at: $warden_venv/bin/warden"
echo "Use this checkout with: bash warden.sh <command>"
