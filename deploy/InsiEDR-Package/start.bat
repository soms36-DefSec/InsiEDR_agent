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

if not exist "C:\Program Files\InsiEDR\insiedr-updater.exe" (
    echo [-] ERROR: Missing C:\Program Files\InsiEDR\insiedr-updater.exe.
    exit /b 1
)
"C:\Program Files\InsiEDR\insiedr-updater.exe" --check-service --service-name InsiEDR --timeout-secs 15
if %errorlevel% neq 0 (
    echo [-] ERROR: InsiEDR service failed live health verification.
    exit /b 1
)

powershell -NoProfile -Command "$ErrorActionPreference='Stop'; try { $svc=Get-CimInstance Win32_Service -Filter ('Name=' + [char]39 + 'InsiEDR' + [char]39) -ErrorAction Stop; $startName=([string]$svc.StartName).Trim(); if ($svc -and $startName -and ($startName -notmatch '^(NT AUTHORITY\\)?LocalSystem$')) { $sid=[System.Diagnostics.Process]::GetCurrentProcess().SessionId; if ($sid -lt 1) { Write-Host '[i] Running in Session 0 under non-LocalSystem account; broker will start via InsiEDR-Broker at user logon.'; exit 0 }; $curr=[System.Security.Principal.WindowsIdentity]::GetCurrent().Name; $exps=@(Get-WmiObject Win32_Process -Filter ('Name=' + [char]39 + 'explorer.exe' + [char]39 + ' AND SessionId=' + $sid) -ErrorAction SilentlyContinue); $matched=$false; foreach ($e in $exps) { $o=$e.GetOwner(); if ($o -and $o.ReturnValue -eq 0) { $own=if ($o.Domain) { $o.Domain + '\' + $o.User } else { $o.User }; if ($own -ieq $curr) { $matched=$true; break } } }; if (-not $matched) { Write-Host ('[i] Current user (' + $curr + ') does not match session ' + $sid + ' explorer.exe owner; broker will start via InsiEDR-Broker at user logon.'); exit 0 }; $existing=@(Get-Process insiedr-broker -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $sid }); if ($existing.Count -eq 0) { Start-Process -FilePath 'C:\Program Files\InsiEDR\insiedr-broker.exe' -WindowStyle Hidden; Write-Host ('[+] Launched interactive broker in Session ' + $sid + ' for ' + $curr + ' (' + $startName + ' service mode).') } else { Write-Host ('[i] Interactive broker already running in Session ' + $sid + '.') } } } catch { Write-Host ('[!] WARNING: Could not inspect service account or launch broker (' + $_.Exception.Message + '); broker will start via InsiEDR-Broker at user logon.') }"

"C:\Program Files\InsiEDR\insiedr-updater.exe" --check-brokers --service-name InsiEDR --wait-secs 15
set "BROKER_ERR=%errorlevel%"
if "%BROKER_ERR%"=="0" (
    echo [+] Interactive broker coverage verified.
) else if "%BROKER_ERR%"=="3" (
    echo [!] WARNING: One or more active interactive sessions do not have insiedr-broker.exe running yet ^(exit 3^).
) else if "%BROKER_ERR%"=="4" (
    echo [!] WARNING: Rogue insiedr-broker.exe process detected in Session 0 ^(exit 4^).
) else if "%BROKER_ERR%"=="5" (
    echo [!] WARNING: Active session^(s^) missing broker and Session 0 rogue broker detected ^(exit 5^).
) else (
    echo [!] WARNING: insiedr-updater.exe --check-brokers returned exit code %BROKER_ERR%.
)
exit /b 0
