# Per-user Windows logon helper for the persistent WSL Warden console.
#
# No administrator rights are needed. The script can either start the console
# now (-Start) or install a per-user Startup entry (-Install), which runs this
# same script at each Windows logon. It never reads or prints the console token.
param(
    [string]$Distro = "kali-linux",
    [string]$WslUser = "user",
    [switch]$Start,
    [switch]$Install
)

$ErrorActionPreference = "Stop"
$installDir = Join-Path $env:LOCALAPPDATA "Warden"
$scriptCopy = Join-Path $installDir "warden-console-startup.ps1"
$startupDir = [Environment]::GetFolderPath("Startup")
$startupCmd = Join-Path $startupDir "Warden Console.cmd"

function Start-WardenConsole {
    $wsl = Join-Path $env:SystemRoot "System32\wsl.exe"
    if (-not (Test-Path -LiteralPath $wsl)) {
        throw "wsl.exe was not found at $wsl"
    }
    # Starting the distribution boots systemd; the enabled user unit then runs.
    & $wsl -d $Distro -u $WslUser -- systemctl --user start warden-console.service
    if ($LASTEXITCODE -ne 0) {
        throw "Could not start warden-console.service in $Distro (exit $LASTEXITCODE)"
    }
    # Wait for the loopback console to answer. A 401 without a token is ready.
    # Target restore can take up to about two minutes after a WSL boot, so
    # wait longer than the console's own target-restore window.
    for ($attempt = 0; $attempt -lt 720; $attempt++) {
        try {
            $request = [System.Net.HttpWebRequest]::Create("http://127.0.0.1:8765/api/status")
            $request.Timeout = 1000
            $request.AllowAutoRedirect = $false
            try {
                $response = $request.GetResponse()
                $code = [int]$response.StatusCode
                $response.Close()
            } catch [System.Net.WebException] {
                if ($_.Exception.Response) {
                    $code = [int]$_.Exception.Response.StatusCode
                    $_.Exception.Response.Close()
                } else {
                    $code = 0
                }
            }
            if ($code -eq 401 -or $code -eq 200 -or $code -eq 503) {
                return
            }
        } catch {
            # Listener not ready yet.
        }
        Start-Sleep -Milliseconds 250
    }
    throw "Warden console did not answer on http://127.0.0.1:8765/ within 180 seconds"
}

if ($Install) {
    New-Item -ItemType Directory -Path $installDir -Force | Out-Null
    Copy-Item -LiteralPath $PSCommandPath -Destination $scriptCopy -Force
    # A .cmd entry is used instead of a .lnk shortcut because this Windows host
    # rejects COM shortcut creation in the Startup folder, while the user can
    # still write a plain file there. No elevation is needed.
    $content = "@echo off`r`npowershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$scriptCopy`" -Start`r`n"
    [System.IO.File]::WriteAllText($startupCmd, $content, [System.Text.Encoding]::ASCII)
    Write-Output "Installed per-user logon entry: $startupCmd"
}

if ($Start) {
    Start-WardenConsole
    Write-Output "Warden console is listening on http://127.0.0.1:8765/"
}
