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
# WSL is optional. The installer reads os-release to prefer the distribution's
# package manager and falls back to one that is installed.
# shellcheck disable=SC1090
. "$os_release"
candidates=()
case " ${ID:-} ${ID_LIKE:-} " in
  *" debian "*|*" ubuntu "*|*" kali "*) candidates=(apt) ;;
  *" fedora "*|*" rhel "*|*" centos "*|*" rocky "*|*" almalinux "*|*" ol "*) candidates=(dnf yum) ;;
  *" arch "*|*" manjaro "*|*" endeavouros "*) candidates=(pacman) ;;
  *" opensuse "*|*" opensuse-leap "*|*" opensuse-tumbleweed "*|*" sles "*|*" suse "*) candidates=(zypper) ;;
  *" alpine "*) candidates=(apk) ;;
esac
candidates+=(apt dnf yum pacman zypper apk)
manager=""
for candidate in "${candidates[@]}"; do
  case "$candidate" in
    apt) binary=apt-get; query=apt-cache ;;
    dnf) binary=dnf; query=dnf ;;
    yum) binary=yum; query=yum ;;
    pacman) binary=pacman; query=pacman ;;
    zypper) binary=zypper; query=zypper ;;
    apk) binary=apk; query=apk ;;
  esac
  if command -v "$binary" >/dev/null 2>&1 && command -v "$query" >/dev/null 2>&1; then
    manager=$candidate
    break
  fi
done
if [[ -z "$manager" ]]; then
  echo 'No supported package manager found (need apt-get, dnf/yum, pacman, zypper, or apk).' >&2
  echo "Install Warden manually on ${PRETTY_NAME:-this Linux distribution}." >&2
  exit 1
fi
case "$manager" in
  apt)
    update_cmd=(apt-get update)
    install_cmd=(apt-get install -y --no-install-recommends)
    python_packages=(python3 python3-venv python3-pip)
    venv_packages=(python3-venv python3-pip)
    ;;
  dnf|yum)
    update_cmd=("$manager" -q makecache)
    install_cmd=("$manager" install -y)
    python_packages=(python3 python3-pip)
    venv_packages=(python3 python3-pip)
    ;;
  pacman)
    update_cmd=(pacman -Sy --noconfirm)
    install_cmd=(pacman -S --noconfirm --needed)
    python_packages=(python python-pip)
    venv_packages=(python python-pip)
    ;;
  zypper)
    update_cmd=(zypper --non-interactive refresh)
    install_cmd=(zypper --non-interactive install --no-recommends)
    python_packages=(python3 python3-pip)
    venv_packages=(python3 python3-pip)
    ;;
  apk)
    update_cmd=(apk update)
    install_cmd=(apk add --no-cache)
    python_packages=(python3 py3-pip)
    venv_packages=(python3 py3-pip)
    ;;
esac

installer_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
if [[ "$(id -u)" -eq 0 ]]; then
  package_command=()
elif command -v sudo >/dev/null 2>&1; then
  package_command=(sudo -n)
else
  echo 'Installing system prerequisites requires root or passwordless sudo.' >&2
  exit 1
fi

run_package_install() {
  local packages=("$@")
  if [[ ${#update_cmd[@]} -gt 0 ]]; then
    "${package_command[@]}" "${update_cmd[@]}"
  fi
  "${package_command[@]}" "${install_cmd[@]}" "${packages[@]}"
}

python_cmd=""
python_ok() {
  "$1" -c 'import sys; raise SystemExit(sys.version_info < (3, 11))' >/dev/null 2>&1
}
find_python() {
  local candidate
  for candidate in python3 python3.14 python3.13 python3.12 python3.11 python; do
    if command -v "$candidate" >/dev/null 2>&1 && python_ok "$candidate"; then
      python_cmd="$candidate"
      return 0
    fi
  done
  python_cmd=""
  return 1
}

create_venv() {
  local target="$1" mode="${2:-isolated}"
  case "$mode" in
    isolated)
      "$python_cmd" -m venv --clear "$target" >/dev/null 2>&1 || return 1
      ;;
    system)
      "$python_cmd" -m pip --version >/dev/null 2>&1 || return 1
      "$python_cmd" -m venv --clear --without-pip --system-site-packages \
        "$target" >/dev/null 2>&1 || return 1
      ;;
    *)
      return 1
      ;;
  esac
  "$target/bin/python" -m pip --version >/dev/null 2>&1
}

if ! find_python; then
  if ! command -v python3 >/dev/null 2>&1; then
    run_package_install "${python_packages[@]}" || true
  fi
  if ! find_python && [[ "$manager" == "dnf" || "$manager" == "yum" ]]; then
    # RHEL-family releases can ship python3 older than 3.11 while offering
    # versioned Python packages. Install one that meets Warden's minimum.
    for candidate in python3.11 python3.12 python3.13 python3.14; do
      if run_package_install "$candidate" "$candidate-pip"; then
        if find_python; then
          break
        fi
      fi
    done
  fi
fi

if [[ -z "$python_cmd" ]]; then
  echo 'Warden requires Python 3.11 or newer.' >&2
  exit 1
fi

if [[ -n "${WARDEN_HOME:-}" ]]; then
  if [[ "$WARDEN_HOME" != /* ]]; then
    echo "WARDEN_HOME must be an absolute path: $WARDEN_HOME" >&2
    exit 1
  fi
  warden_home="$WARDEN_HOME"
elif [[ -n "${XDG_DATA_HOME:-}" ]]; then
  if [[ "$XDG_DATA_HOME" != /* ]]; then
    echo "XDG_DATA_HOME must be an absolute path: $XDG_DATA_HOME" >&2
    exit 1
  fi
  warden_home="$XDG_DATA_HOME/warden"
else
  warden_home="$HOME/warden"
  # Keep every earlier target, database and tool when the default root moves
  # from ~/.local/share/warden to ~/warden. Never overwrite newer files.
  legacy_home="$HOME/.local/share/warden"
  if [[ -d "$legacy_home" ]]; then
    if [[ ! -e "$warden_home" && ! -L "$warden_home" ]]; then
      mv -- "$legacy_home" "$warden_home"
      echo "Moved existing Warden data to: $warden_home" >&2
    else
      shopt -s dotglob nullglob
      for item in "$legacy_home"/*; do
        base="${item##*/}"
        if [[ ! -e "$warden_home/$base" && ! -L "$warden_home/$base" ]]; then
          mv -- "$item" "$warden_home/$base" || true
        elif [[ -d "$item" && ! -L "$item" && -d "$warden_home/$base" && ! -L "$warden_home/$base" ]]; then
          cp -a -n -- "$item"/. "$warden_home/$base"/ 2>/dev/null || true
        fi
      done
      shopt -u nullglob dotglob
      if [[ -d "$legacy_home" ]]; then
        legacy_backup="${legacy_home}.migrated-$(date +%s)"
        mv -- "$legacy_home" "$legacy_backup" || true
        echo "Merged earlier Warden data into: $warden_home (kept $legacy_backup)" >&2
      fi
    fi
  fi
fi
warden_venv="$warden_home/venv"
mkdir -p -- "$warden_home" "$warden_home/targets"
chmod 700 -- "$warden_home" "$warden_home/targets"
if [[ -x "$warden_venv/bin/python" ]] && ! "$warden_venv/bin/python" -m pip --version >/dev/null 2>&1; then
  # A system Python upgrade can leave the old interpreter symlink present while
  # its venv packages are no longer importable. Retain it for diagnosis.
  stale_venv="$warden_venv.stale.$(date +%Y%m%d%H%M%S)"
  mv -- "$warden_venv" "$stale_venv"
  echo "Moved stale Warden venv to: $stale_venv" >&2
fi
if [[ ! -x "$warden_venv/bin/python" ]]; then
  if ! create_venv "$warden_venv" isolated; then
    run_package_install "${venv_packages[@]}"
    if ! create_venv "$warden_venv" isolated; then
      if ! create_venv "$warden_venv" system; then
        echo 'Could not create the Warden Python virtual environment with pip.' >&2
        exit 1
      fi
      echo 'Created the Warden venv with the system pip because this Python lacks ensurepip.' >&2
    fi
  fi
fi

# A source checkout also gets the test gate's tools. Installing runtime
# dependencies alone left `python3 scripts/pytest_gate.py` with no pytest in a
# development checkout, so the suite could not run against the installed code.
# Keep the reviewed source inside the user's Warden folder. The installed
# package and the venv are isolated, so later source edits need a reinstall.
source_dir="$warden_home/source"
if [[ "$installer_dir" != "$source_dir" ]]; then
  mkdir -p -- "$source_dir"
  rm -rf -- "$source_dir/src"
  cp -a -- "$installer_dir/src" "$source_dir/"
  for extra in pyproject.toml README.md LICENSE install.sh warden.sh; do
    if [[ -f "$installer_dir/$extra" ]]; then
      cp -a -- "$installer_dir/$extra" "$source_dir/"
    fi
  done
fi
install_target="$source_dir"
if [[ -e "$installer_dir/.git" && -f "$installer_dir/pyproject.toml" ]]; then
  install_target="$source_dir[dev]"
fi
"$warden_venv/bin/python" -m pip install --disable-pip-version-check "$install_target"

# Install a launcher on the system PATH so 'warden' works from any directory.
launcher_dir="${WARDEN_LAUNCHER_DIR:-/usr/local/bin}"
launcher="$launcher_dir/warden"
launcher_temp="$(mktemp "${TMPDIR:-/tmp}/warden-launcher.XXXXXXXX")"
cat > "$launcher_temp" <<EOF
#!/usr/bin/env bash
set -euo pipefail
warden_home="\${WARDEN_HOME:-$warden_home}"
exec "\$warden_home/venv/bin/python" -m warden.cli "\$@"
EOF
chmod 755 -- "$launcher_temp"
launcher_ok=0
if [[ "$(id -u)" -eq 0 || -w "$launcher_dir" ]]; then
  mkdir -p -- "$launcher_dir" && install -m 755 -- "$launcher_temp" "$launcher" && launcher_ok=1
elif command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1; then
  sudo -n mkdir -p -- "$launcher_dir" && sudo -n install -m 755 -- "$launcher_temp" "$launcher" && launcher_ok=1
fi
if [[ "$launcher_ok" -ne 1 ]]; then
  fallback_dir="${HOME}/.local/bin"
  mkdir -p -- "$fallback_dir"
  cp -- "$launcher_temp" "$fallback_dir/warden"
  chmod 755 -- "$fallback_dir/warden"
  echo "System launcher was not installed (need root to write $launcher_dir)." >&2
  echo "A user launcher is at: $fallback_dir/warden" >&2
  echo "Install the system launcher with: sudo install -m 755 $fallback_dir/warden $launcher" >&2
else
  echo "Launcher installed at: $launcher" >&2
fi
rm -f -- "$launcher_temp"

# `warden setup` exits 0 whenever Warden itself can still run, so its status
# says nothing about the tool roster. Read the report instead: printing
# "installed" over a broken package-manager/sudo path is how a failed install looked fine.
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
echo "Warden is installed at: $launcher"
echo "Source and data live under: $warden_home"
echo "Use this checkout with: bash warden.sh <command>"
