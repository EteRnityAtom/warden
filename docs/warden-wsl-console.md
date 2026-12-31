# Persistent Warden console access on Windows/WSL

## Observed host state

- `/etc/wsl.conf` has `[boot] systemd=true`.
- `.wslconfig` has `[wsl2] networkingMode=mirrored`.
- WSL has IPv4 and IPv6 loopback (`127.0.0.1`, `::1`); the user systemd
  manager is running (`systemctl --user is-system-running` returned `running`).
- Non-admin PowerShell listed two inbound allow rules named `firefox.exe` and
  no visible QoS policy. `Get-NetQosPolicy` did not show a Firefox DSCP 46
  policy to a non-admin account. It cannot be confirmed or removed without an
  elevated administrator check.
- Direct loopback headless Firefox tests worked in this session: the base
  URL returned the expected `401` page, and the authenticated URL loaded the
  Warden console UI. A Windows Firefox Marionette check confirmed the browser
  JavaScript authenticated and rendered live data: workspace selected
  `vflyorions.in`, sidebar `LIVE`, `Scope enforced`, `230` candidates, and no
  `reconnecting` state. The original Firefox-only failure was not reproduced.
  The old 8766/8790 relay workaround and Freebuff Desktop are not used by the
  persistent service.
- Clean stop via systemd removed the private auth file and closed the port.
  The installed Windows Startup `.cmd` entry restarted WSL and the service
  (`active`, `401` without token, auth file mode `0600`). A full WSL restart
  test (`wsl.exe --terminate kali-linux`) then booted the distro and restored
  both the console and the target daemon with a new PID and shared metering.
- The persistent user service was installed, enabled, and verified active.
  Lingering required one-time WSL root permission (`Linger=yes` is now set);
  ordinary WSL user commands cannot enable lingering on this host.
- The historical token-bearing `targets/vflyorions.in/web.log` was cleaned and
  changed from mode 0644 to 0600. Its old token URL was removed.

## Persistent solution (no administrator rights, no Freebuff dependency)

The console runs as a per-user systemd service inside WSL and binds only to
IPv4 loopback `127.0.0.1:8765`:

- Unit template: `scripts/warden-console.service`
- Installer: `scripts/install-warden-console.sh`
- Windows logon helper: `scripts/warden-console-startup.ps1`

The service writes the token-bearing launch URL to
`~/warden/run/web.url` with mode `0600` (the existing private socket/run
directory). Everything printed to stdout or the journal is the token-free base
URL and the file path. Tokens rotate on service restart and when the console
switches workspaces. The authentication file is removed on clean shutdown.

Install from the WSL account (for example `user`):

```bash
bash scripts/install-warden-console.sh
```

The installer:

1. Copies the user unit to `~/.config/systemd/user/warden-console.service`.
2. Checks lingering for the user so the unit starts when WSL boots. On this
   host the user account cannot run `loginctl enable-linger`; an administrator
   ran it once in WSL (`wsl.exe -d kali-linux -u root -- loginctl
   enable-linger user`) and `loginctl show-user user -p Linger` reports `yes`.
3. Enables and starts `warden-console.service`.
4. Checks that `http://127.0.0.1:8765/api/status` answers and the private auth
   file exists. It never prints the token.

To make WSL start at Windows logon, run the helper once as the Windows user
(no admin rights):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\warden-console-startup.ps1 -Install
```

This copies the helper to `%LOCALAPPDATA%\Warden` and writes a per-user
Startup entry at `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\Warden
Console.cmd`. At Windows logon it runs `powershell.exe -File
%LOCALAPPDATA%\Warden\warden-console-startup.ps1 -Start`, which starts the
WSL user service and waits for the loopback listener. A `.cmd` file is used
because this host rejects COM `.lnk` creation in the Startup folder even though
the user can write a plain file there. It survives Windows logons and WSL
restarts. The old Windows forwarder/bridge ports 8790 and 8766 are not needed.

Open `http://127.0.0.1:8765/` in Firefox only after reading the private auth
URL from `~/warden/run/web.url`, or have the service open the full URL in the
default browser with `--open` (not enabled in the unit so no browser is started
at boot). A browser without a token receives `401`, not the console. Any extra
Host name (for example a local tunnel) must be explicitly allowed with
`--allow-host` or `WARDEN_WEB_ALLOWED_HOSTS` in the private
`~/warden/config/console.env` file.

Useful commands:

```bash
systemctl --user status warden-console.service
systemctl --user restart warden-console.service
journalctl --user -u warden-console.service -n 50 --no-pager
stat -c '%a %n' ~/warden/run/web.url
curl -i http://127.0.0.1:8765/api/status   # expected: 401 without token
```

Do not print or copy the contents of `web.url` into issue trackers or shared
logs. A console token is a credential.

## Windows administrator QoS check, backup, rollback and proposal

This section is a proposal only. No registry key or QoS policy was deleted,
changed or rebooted during this work. The following commands require an
elevated PowerShell window and explicit approval.

1. Identify the exact policy and its matching conditions:

```powershell
Get-NetQosPolicy -PolicyStore ActiveStore | Format-List Name,AppPathNameMatchCondition,AppPath,DSCPAction,PriorityValue8021Action
Get-NetQosPolicy -PolicyStore PersistentStore | Format-List Name,AppPathNameMatchCondition,AppPath,DSCPAction,PriorityValue8021Action
netsh qos show policy
```

2. Back up the policy registry key and the exported policy text:

```powershell
$stamp = Get-Date -Format yyyyMMdd-HHmmss
$backup = Join-Path $env:USERPROFILE "warden-qos-backup-$stamp"
New-Item -ItemType Directory -Path $backup | Out-Null
reg export "HKLM\SOFTWARE\Policies\Microsoft\Windows\QoS" "$backup\qos.reg" /y
Get-NetQosPolicy -PolicyStore ActiveStore | Out-File "$backup\active-qos.txt"
Get-NetQosPolicy -PolicyStore PersistentStore | Out-File "$backup\persistent-qos.txt"
```

3. Proposed change, only after confirming the policy matches `firefox.exe` and
   DSCP 46:

```powershell
# Replace <policy-name> with the exact name found above.
Remove-NetQosPolicy -Name "<policy-name>" -PolicyStore PersistentStore -Confirm:$false
```

4. Rollback either by importing the registry backup or recreating the exact
   policy with the original name and match conditions:

```powershell
reg import "$backup\qos.reg"
# Or recreate from the recorded values, for example:
# New-NetQosPolicy -Name "<policy-name>" -AppPathNameMatchCondition "firefox.exe" -DSCPAction 46 -PolicyStore PersistentStore
gpupdate /force
```

Expected effect: Firefox stops marking outbound packets with DSCP 46. If the
mirrored-networking loopback/NAT path was changing or rejecting those marked
packets, Firefox can then connect directly to `127.0.0.1:8765`; other clients
are unaffected because they do not set that marking. The policy removal is
reversible with the backup. Do not apply this without administrator approval.
