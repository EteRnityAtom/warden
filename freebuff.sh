#!/usr/bin/env bash
# Keep this checkout, its daemon and its state separate from other Warden copies.
set -euo pipefail
project_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
export XDG_DATA_HOME="${WARDEN_FREEBUFF_XDG:-${HOME}/.local/share/warden-freebuff/runtime}"
if [[ "$XDG_DATA_HOME" != /* ]]; then
  echo 'WARDEN_FREEBUFF_XDG must be an absolute WSL path.' >&2
  exit 1
fi
export PYTHONPATH="$project_root/src${PYTHONPATH:+:$PYTHONPATH}"
if [[ -d "$HOME/.local/share/warden/bin" ]]; then
  export PATH="$HOME/.local/share/warden/bin:$PATH"
fi
export PATH="$XDG_DATA_HOME/warden/bin:$PATH"
warden_python="${WARDEN_PYTHON:-$XDG_DATA_HOME/warden/venv/bin/python}"
if [[ -z "${WARDEN_PYTHON:-}" && ! -x "$warden_python" && -x "$HOME/.local/share/warden-freebuff/venv/bin/python" ]]; then
  warden_python="$HOME/.local/share/warden-freebuff/venv/bin/python"
fi
if [[ ! -x "$warden_python" ]]; then
  echo 'Freebuff Warden is not installed. Run: bash install-freebuff.sh' >&2
  exit 1
fi
umask 077
install -d -m 700 -- "$XDG_DATA_HOME/warden" "$XDG_DATA_HOME/warden/run"
if [[ "${1:-}" == "--python" ]]; then
  shift
  exec "$warden_python" "$@"
fi
exec "$warden_python" -m warden.cli --socket "$XDG_DATA_HOME/warden/run/warden.sock" "$@"
