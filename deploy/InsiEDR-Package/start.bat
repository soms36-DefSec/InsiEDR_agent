@echo off
setlocal
echo [*] Starting InsiEDR Windows Service under SCM...
sc start InsiEDR
:: 1056 = already running, which the health check below still verifies.
if %errorlevel% neq 0 if %errorlevel% neq 1056 (
    echo [-] ERROR: Failed starting InsiEDR service under SCM.
    exit /b 1
)
"C:\Program Files\InsiEDR\insiedr-updater.exe" --check-service --service-name InsiEDR --expected-version 2.0.0 --timeout-secs 30
if %errorlevel% neq 0 (
    echo [-] ERROR: InsiEDR service did not reach healthy RUNNING state with expected version.
    exit /b 1
)
echo [+] InsiEDR Sensor service started and verified under SCM.
exit /b 0
