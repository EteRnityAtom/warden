@echo off
rem Per-user logon entry for the persistent WSL Warden console. No admin rights.
rem Installed by scripts\warden-console-startup.ps1 -Install as a Startup shortcut;
rem this wrapper is kept for manual use: warden-console-startup.cmd
setlocal
set "SCRIPT=%~dp0warden-console-startup.ps1"
if not exist "%SCRIPT%" set "SCRIPT=%LOCALAPPDATA%\Warden\warden-console-startup.ps1"
powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "%SCRIPT%" -Start
exit /b %ERRORLEVEL%
