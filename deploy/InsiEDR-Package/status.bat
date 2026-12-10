@echo off
setlocal
echo ==========================================================
echo    InsiEDR Endpoint Sensor Status Check (SCM + Live IPC)
echo ==========================================================
echo.
sc query InsiEDR
set "SC_ERR=%errorlevel%"
if %SC_ERR% neq 0 (
    echo [-] ERROR: InsiEDR service is not installed or SCM query failed ^(code %SC_ERR%^).
    exit /b 1
)
echo.
powershell -NoProfile -Command "$ErrorActionPreference='Stop'; try { $t=Get-ScheduledTask -TaskName 'InsiEDR-Broker'; Write-Host ('[+] InsiEDR-Broker task: ' + $t.State) } catch { if ($_.Exception -is [System.UnauthorizedAccessException] -or $_.CategoryInfo.Category -eq 'PermissionDenied' -or $_.Exception.Message -match 'AccessDenied|Access is denied|Unauthorized') { Write-Host '[i] InsiEDR-Broker task: access denied from unprivileged shell (run elevated to inspect)' } elseif ($_.CategoryInfo.Category -eq 'ObjectNotFound' -or $_.Exception.Message -match 'No MSFT_ScheduledTask objects found') { Write-Host '[!] WARNING: InsiEDR-Broker scheduled task is MISSING.' } else { Write-Host ('[!] WARNING: Could not query InsiEDR-Broker scheduled task: ' + $_.Exception.Message) } }"
if not exist "C:\Program Files\InsiEDR\insiedr-updater.exe" (
    echo [-] ERROR: Missing C:\Program Files\InsiEDR\insiedr-updater.exe.
    exit /b 1
)
"C:\Program Files\InsiEDR\insiedr-updater.exe" --check-brokers --service-name InsiEDR --wait-secs 0
set "BROKER_ERR=%errorlevel%"
"C:\Program Files\InsiEDR\insiedr-updater.exe" --check-service --service-name InsiEDR --timeout-secs 5
set "SVC_ERR=%errorlevel%"

if %SVC_ERR% neq 0 exit /b 1
if "%BROKER_ERR%"=="4" exit /b 1
if "%BROKER_ERR%"=="5" exit /b 1
if "%BROKER_ERR%"=="0" exit /b 0
if "%BROKER_ERR%"=="3" exit /b 0
exit /b 1
