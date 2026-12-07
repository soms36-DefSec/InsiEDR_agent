@echo off
setlocal
echo ==========================================================
echo    InsiEDR Endpoint Sensor - Start Service
echo ==========================================================
echo.

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [-] ERROR: Administrator privileges required!
    exit /b 1
)

sc query InsiEDR >nul 2>&1
if %errorlevel% neq 0 (
    echo [-] ERROR: InsiEDR service is not installed. Run "%~dp0install.bat" first.
    exit /b 1
)

powershell -NoProfile -Command "$ErrorActionPreference='Stop'; $s=Get-Service InsiEDR; if ($s.Status -eq 'Running') { Write-Host '[+] InsiEDR is already running.'; exit 0 }; if ($s.Status -eq 'StartPending') { $s.WaitForStatus('Running',[TimeSpan]::FromSeconds(30)); exit 0 }; $s.Start(); $s.WaitForStatus('Running',[TimeSpan]::FromSeconds(30)); Write-Host '[+] InsiEDR started.'"
if %errorlevel% neq 0 (
    echo [-] ERROR: Failed to start InsiEDR service.
    exit /b 1
)

if exist "C:\Program Files\InsiEDR\insiedr-updater.exe" (
    "C:\Program Files\InsiEDR\insiedr-updater.exe" --check-service --service-name InsiEDR --timeout-secs 15
)
exit /b %errorlevel%
