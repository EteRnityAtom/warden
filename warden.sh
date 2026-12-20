#!/usr/bin/env bash
# Run Warden from this checkout with its own tools, data directory and socket.
set -euo pipefail
project_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
data_home="${XDG_DATA_HOME:-${HOME}/.local/share}"
if [[ "$data_home" != /* ]]; then
  echo "XDG_DATA_HOME must be an absolute path: $data_home" >&2
  exit 1
fi
warden_home="$data_home/warden"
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
# No --socket here: the CLI default is <XDG_DATA_HOME>/warden/run/warden.sock,
# the path prepared above, so the launcher and the tests resolve one path.
exec "$warden_python" -m warden.cli "$@"
