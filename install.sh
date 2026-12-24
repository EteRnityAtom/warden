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

if [[ $# -gt 1 ]]; then
  echo 'Usage: bash install.sh [INSTALL_FOLDER]' >&2
  exit 2
fi
if [[ $# -eq 1 ]]; then
  case "$1" in
    -*) echo 'Usage: bash install.sh [INSTALL_FOLDER]' >&2; exit 2 ;;
    '~') requested_home="$HOME" ;;
    '~/'*) requested_home="$HOME/${1#\~/}" ;;
    *) requested_home="$1" ;;
  esac
  if [[ "$requested_home" != /* ]]; then
    requested_home="$(pwd -P)/$requested_home"
  fi
  mkdir -p -- "$requested_home"
  warden_home="$(cd -- "$requested_home" && pwd -P)"
elif [[ -n "${WARDEN_HOME:-}" ]]; then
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
export WARDEN_HOME="$warden_home"
# Keep tool and package-manager caches inside the Warden folder too.
umask 077
mkdir -p -m 700 -- "$warden_home"
chmod 700 -- "$warden_home" 2>/dev/null || true
export XDG_CACHE_HOME="$warden_home/cache"
export PIP_CACHE_DIR="$warden_home/cache/pip"
export UV_CACHE_DIR="$warden_home/cache/uv"
export CARGO_HOME="$warden_home/cargo"
export CARGO_TARGET_DIR="$warden_home/cargo/target"
export GOPATH="$warden_home/go"
export GOMODCACHE="$warden_home/go/pkg/mod"
export GOCACHE="$warden_home/go/cache-build"
export GOENV="$warden_home/config/go/env"
export GOTMPDIR="$warden_home/tmp"
export GOTELEMETRY=off
export PIPX_HOME="$warden_home/pipx"
export PIPX_BIN_DIR="$warden_home/bin"
export TMPDIR="$warden_home/tmp"
for layout in bin cache/pip cache/uv cargo config/go custom-tools go/bin go/pkg/mod logs \
  pipx plugins presets reports resources results/archive run targets templates tmp \
  wordlists workspaces; do
  mkdir -p -m 700 -- "$warden_home/$layout"
done
warden_venv="$warden_home/venv"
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

# Install the canonical launcher inside the Warden folder. It finds its own
# folder, so the complete installation stays relocatable. An external launcher
# is optional and is written only when WARDEN_LAUNCHER_DIR is set explicitly.
launcher="$warden_home/bin/warden"
launcher_temp="$(mktemp "$warden_home/tmp/warden-launcher.XXXXXXXX")"
cat > "$launcher_temp" <<EOF
#!/usr/bin/env bash
set -euo pipefail
script_dir="\$(cd -- "\$(dirname -- "\${BASH_SOURCE[0]}")" && pwd -P)"
if [[ -x "\$script_dir/../venv/bin/python" ]]; then
  default_home="\$(cd -- "\$script_dir/.." && pwd -P)"
else
  default_home="$warden_home"
fi
warden_home="\${WARDEN_HOME:-\$default_home}"
export WARDEN_HOME="\$warden_home"
export PATH="\$warden_home/bin:\$PATH"
export XDG_CACHE_HOME="\$warden_home/cache"
export PIP_CACHE_DIR="\$warden_home/cache/pip"
export UV_CACHE_DIR="\$warden_home/cache/uv"
export CARGO_HOME="\$warden_home/cargo"
export CARGO_TARGET_DIR="\$warden_home/cargo/target"
export GOPATH="\$warden_home/go"
export GOMODCACHE="\$warden_home/go/pkg/mod"
export GOCACHE="\$warden_home/go/cache-build"
export GOENV="\$warden_home/config/go/env"
export GOTMPDIR="\$warden_home/tmp"
export GOTELEMETRY=off
export PIPX_HOME="\$warden_home/pipx"
export PIPX_BIN_DIR="\$warden_home/bin"
export TMPDIR="\$warden_home/tmp"
exec "\$warden_home/venv/bin/python" -m warden.cli "\$@"
EOF
install -m 755 -- "$launcher_temp" "$launcher"
rm -f -- "$launcher_temp"
echo "Launcher installed at: $launcher" >&2
if [[ -n "${WARDEN_LAUNCHER_DIR:-}" ]]; then
  external_dir="$WARDEN_LAUNCHER_DIR"
  if [[ "$(id -u)" -eq 0 || -w "$external_dir" || ( ! -e "$external_dir" && -w "$(dirname -- "$external_dir")" ) ]]; then
    mkdir -p -- "$external_dir"
    install -m 755 -- "$launcher" "$external_dir/warden"
    echo "External launcher installed at: $external_dir/warden" >&2
  elif command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1; then
    sudo -n mkdir -p -- "$external_dir"
    sudo -n install -m 755 -- "$launcher" "$external_dir/warden"
    echo "External launcher installed at: $external_dir/warden" >&2
  else
    echo "Could not write external launcher folder: $external_dir" >&2
  fi
fi

# `warden setup` exits 0 whenever Warden itself can still run, so its status
# says nothing about the tool roster. Read the report instead: printing
# "installed" over a broken package-manager/sudo path is how a failed install looked fine.
# Permanent gaps are different: some tools have no upstream source and some are
# knowingly incompatible with this image, so no privileged install can ever be
# complete. Those are reported loudly and still exit 0; only tools that were
# attempted and came out broken fail the installer.
setup_report="$(mktemp "$warden_home/tmp/warden-setup.XXXXXXXX")"
trap 'rm -f -- "$setup_report"' EXIT
if ! "$warden_venv/bin/warden" setup >"$setup_report"; then
  cat -- "$setup_report" >&2
  echo 'warden setup did not complete; the tool roster is unverified.' >&2
  exit 1
fi
if ! "$warden_venv/bin/python" -c '
import json
import sys

# No source to install from, reviewed as incompatible with this image,
# disabled by design, or an optional manual build: a privileged rerun cannot
# change these, so they never fail the install.
PERMANENT = {"unavailable", "incompatible", "missing", "skipped", "by_design"}
OPTIONAL = {"optional"}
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
optional = [(name, row) for name, row in rows.items() if (row or {}).get("state") in OPTIONAL]
broken = [(name, row) for name, row in rows.items()
          if (row or {}).get("state") not in OK | PERMANENT | OPTIONAL]
print(f"warden setup: {len(ready)}/{len(rows)} tools ready", file=sys.stderr)
if gaps:
    print("", file=sys.stderr)
    print("PERMANENT GAPS - no upstream source, or incompatible with this image:", file=sys.stderr)
    print("These are not install failures; Warden runs and their jobs fail on their own.", file=sys.stderr)
    describe(gaps)
if optional:
    print("", file=sys.stderr)
    print("OPTIONAL GAPS - manual tools not required for the rest of Warden:", file=sys.stderr)
    describe(optional)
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
echo "Source, tools, data and database live under: $warden_home"
echo "Run: $launcher --help"
echo "Use this checkout with: bash warden.sh <command>"
