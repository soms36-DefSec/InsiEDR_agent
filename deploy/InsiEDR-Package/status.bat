@echo off
setlocal
echo ==========================================================
echo    InsiEDR Endpoint Sensor Status Check (SCM + Live IPC)
echo ==========================================================
echo.
sc query InsiEDR
if exist "C:\Program Files\InsiEDR\insiedr-updater.exe" (
    "C:\Program Files\InsiEDR\insiedr-updater.exe" --check-service --service-name InsiEDR --timeout-secs 5
)
exit /b %errorlevel%
