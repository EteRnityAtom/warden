#!/usr/bin/env bash
set -euo pipefail
project_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
export XDG_DATA_HOME="${WARDEN_FREEBUFF_XDG:-${HOME}/.local/share/warden-freebuff/runtime}"
if [[ "$XDG_DATA_HOME" != /* ]]; then
  echo 'WARDEN_FREEBUFF_XDG must be an absolute WSL path.' >&2
  exit 1
fi
bash "$project_root/install.sh"
echo 'Use this checkout with: bash freebuff.sh <command>'
