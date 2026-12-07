@echo off
setlocal
echo ==========================================================
echo    InsiEDR Endpoint Sensor - Stop Service
echo ==========================================================
echo.

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [-] ERROR: Administrator privileges required!
    exit /b 1
)

sc query InsiEDR >nul 2>&1
if %errorlevel% neq 0 (
    echo [!] InsiEDR service is not installed.
    exit /b 0
)

powershell -NoProfile -Command "$ErrorActionPreference='Stop'; $s=Get-Service InsiEDR; if ($s.Status -eq 'Stopped') { Write-Host '[+] InsiEDR is already stopped.'; exit 0 }; if ($s.Status -ne 'StopPending') { $s.Stop() }; $s.WaitForStatus('Stopped',[TimeSpan]::FromSeconds(45)); Write-Host '[+] InsiEDR stopped cleanly.'"
if %errorlevel% neq 0 (
    echo [-] ERROR: InsiEDR did not stop cleanly within 45 seconds.
    exit /b 1
)
exit /b 0
