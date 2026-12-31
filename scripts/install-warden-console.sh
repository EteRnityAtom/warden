#!/usr/bin/env bash
# Install and start Warden's persistent loopback web console as a user service.
# Run as the account that owns ~/warden. No sudo and no admin rights are used.
set -euo pipefail

project_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
unit_dir="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
unit_path="$unit_dir/warden-console.service"
warden_home="${WARDEN_HOME:-$HOME/warden}"
venv_python="$warden_home/venv/bin/python"
auth_file="$warden_home/run/web.url"

if [[ "$(id -u)" -eq 0 ]]; then
  echo "Run this installer as the Warden user, not root." >&2
  exit 1
fi
if [[ ! -x "$venv_python" ]]; then
  echo "Warden is not installed at $venv_python. Run: bash install.sh" >&2
  exit 1
fi
if ! "$venv_python" -c 'import warden.web, warden.console_security' >/dev/null 2>&1; then
  echo "Installed Warden package is too old for the secure console; reinstall this checkout first." >&2
  exit 1
fi

mkdir -p -- "$unit_dir"
chmod 700 -- "$unit_dir"
# The unit uses %h specifiers, so the checked-in file can be installed verbatim.
install -m 600 -- "$project_root/scripts/warden-console.service" "$unit_path"

# Lingering lets the user unit start at WSL boot without an open shell. This is
# a per-user operation; if this host refuses it, the installer reports it and
# the service can still be started with: systemctl --user start warden-console
linger_ok=0
if command -v loginctl >/dev/null 2>&1; then
  if loginctl enable-linger "$USER" 2>/dev/null; then
    linger_ok=1
  elif [[ "$(loginctl show-user "$USER" -p Linger --value 2>/dev/null || true)" == "yes" ]]; then
    linger_ok=1
  fi
fi

systemctl --user daemon-reload
systemctl --user enable --now warden-console.service

# Wait for the loopback listener and private auth file. Never print the token.
ready=0
for _ in $(seq 1 100); do
  if [[ -s "$auth_file" ]] && curl -fsS -o /dev/null --max-time 1 http://127.0.0.1:8765/api/status 2>/dev/null; then
    ready=1
    break
  fi
  # /api/status returns 401 without a token, which also proves the listener is up.
  code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 1 http://127.0.0.1:8765/api/status 2>/dev/null || true)"
  if [[ "$code" == "401" && -s "$auth_file" ]]; then
    ready=1
    break
  fi
  sleep 0.2
done

if [[ "$ready" -ne 1 ]]; then
  echo "Console did not become ready. Inspect: systemctl --user status warden-console" >&2
  exit 1
fi

echo "Warden console service is active on http://127.0.0.1:8765/"
echo "Authentication URL file: $auth_file (mode 0600, owner-only)"
if [[ "$linger_ok" -eq 1 ]]; then
  echo "Lingering is enabled for $USER; the user unit starts at WSL boot."
else
  echo "Lingering was not enabled by this installer. Run: loginctl enable-linger $USER" >&2
fi
echo "To start WSL at Windows logon, install the per-user startup entry:"
echo "  powershell -NoProfile -ExecutionPolicy Bypass -File \"$project_root/scripts/warden-console-startup.ps1\" -Install"
