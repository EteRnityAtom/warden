#!/usr/bin/env bash
# Run Warden from this checkout with its own tools, data directory and socket.
set -euo pipefail
project_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
if [[ -z "${WARDEN_HOME:-}" && -z "${XDG_DATA_HOME:-}" && "${project_root##*/}" == source && -x "$project_root/../venv/bin/python" ]]; then
  export WARDEN_HOME="$(cd -- "$project_root/.." && pwd -P)"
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
  # Match install.sh: move earlier data once so a checkout launch cannot hide it.
  legacy_home="$HOME/.local/share/warden"
  if [[ -d "$legacy_home" ]]; then
    if [[ ! -e "$warden_home" && ! -L "$warden_home" ]]; then
      mv -- "$legacy_home" "$warden_home"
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
        mv -- "$legacy_home" "${legacy_home}.migrated-$(date +%s)" || true
      fi
    fi
  fi
fi
export WARDEN_HOME="$warden_home"
export PYTHONPATH="$project_root/src${PYTHONPATH:+:$PYTHONPATH}"
export PATH="$warden_home/bin:$PATH"
warden_python="${WARDEN_PYTHON:-$warden_home/venv/bin/python}"
if [[ ! -x "$warden_python" ]]; then
  echo "Warden is not installed at $warden_home/venv. Run: bash install.sh" >&2
  exit 1
fi
umask 077
install -d -m 700 -- "$warden_home" "$warden_home/run" "$warden_home/targets"
if [[ "${1:-}" == "--python" ]]; then
  shift
  exec "$warden_python" "$@"
fi
# No --socket here: the CLI default lives under the same resolved data root
# prepared above, so the launcher and the tests resolve one path.
exec "$warden_python" -m warden.cli "$@"
