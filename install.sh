#!/usr/bin/env bash
# Run with: bash install.sh inside Kali WSL. This file works from /mnt/c too.
set -euo pipefail

if ! grep -qi microsoft /proc/sys/kernel/osrelease && [[ -z "${WSL_INTEROP:-}" ]]; then
  echo 'Warden requires Kali WSL.' >&2
  exit 1
fi

if [[ ! -r /etc/os-release ]]; then
  echo 'Cannot identify the WSL distribution.' >&2
  exit 1
fi
# shellcheck disable=SC1091
. /etc/os-release
if [[ "${ID:-}" != kali ]]; then
  echo 'Warden currently requires the Kali WSL distribution.' >&2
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
  echo 'XDG_DATA_HOME must be an absolute WSL path.' >&2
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

"$warden_venv/bin/python" -m pip install --disable-pip-version-check "$installer_dir"
"$warden_venv/bin/warden" setup
echo "Warden is installed at: $warden_venv/bin/warden"
echo "Use this checkout with: bash warden.sh <command>"
