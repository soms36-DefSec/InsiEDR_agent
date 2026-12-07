@echo off
setlocal EnableDelayedExpansion

:: ==============================================================
:: InsiEDR Enterprise Native Sensor - Single-Service & Least-Privilege Installer
:: ==============================================================

echo ==========================================================
echo    InsiEDR Enterprise Windows Native Sensor Installer
echo ==========================================================
echo.

echo [*] Checking Administrator Privileges...
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [-] ERROR: Administrator privileges required!
    exit /b 1
)
echo [+] Administrator privileges confirmed.

:: Saved before the argument loop: shift also moves the script path, so it would point elsewhere later.
set "PKG_DIR=%~dp0"
set "INSTALL_DIR=C:\Program Files\InsiEDR"
set "DATA_DIR=C:\ProgramData\InsiEDR"
set "SERVICE_ACCOUNT=LocalSystem"
set "ARG_SERVER_URL="
set "ARG_AES_KEY="
set "ARG_ENROLL_TOKEN="
set "ARG_AGENT_TOKEN="
set "ARG_ED25519_PUBKEY="
set "ARG_TLS_CA="

:parse_args
if "%~1"=="" goto args_done
if /I "%~1"=="--local-service" (
    set "SERVICE_ACCOUNT=NT AUTHORITY\LocalService"
    shift
    goto parse_args
)
if /I "%~1"=="--server-url" (
    set "ARG_SERVER_URL=%~2"
    shift
    shift
    goto parse_args
)
if /I "%~1"=="--aes-key" (
    set "ARG_AES_KEY=%~2"
    shift
    shift
    goto parse_args
)
if /I "%~1"=="--enrollment-token" (
    set "ARG_ENROLL_TOKEN=%~2"
    shift
    shift
    goto parse_args
)
if /I "%~1"=="--agent-token" (
    set "ARG_AGENT_TOKEN=%~2"
    shift
    shift
    goto parse_args
)
if /I "%~1"=="--tls-ca" (
    set "ARG_TLS_CA=%~2"
    shift
    shift
    goto parse_args
)
if /I "%~1"=="--ed25519-pubkey" (
    set "ARG_ED25519_PUBKEY=%~2"
    shift
    shift
    goto parse_args
)
shift
goto parse_args

:args_done
:: Token-only install: the AES key comes from site.key next to install.bat (never committed),
:: and the server URL defaults to the value in the packaged agent_config.json.
if not defined ARG_AES_KEY if exist "%PKG_DIR%site.key" (
    for /f "usebackq delims=" %%K in (`powershell -NoProfile -Command "(Get-Content -LiteralPath (Join-Path $env:PKG_DIR 'site.key') -Raw).Trim()"`) do set "ARG_AES_KEY=%%K"
)
if not defined ARG_AGENT_TOKEN if exist "%PKG_DIR%agent.token" (
    for /f "usebackq delims=" %%T in (`powershell -NoProfile -Command "(Get-Content -LiteralPath (Join-Path $env:PKG_DIR 'agent.token') -Raw).Trim()"`) do set "ARG_AGENT_TOKEN=%%T"
)
if not defined ARG_ENROLL_TOKEN if exist "%PKG_DIR%enrollment.token" (
    for /f "usebackq delims=" %%E in (`powershell -NoProfile -Command "(Get-Content -LiteralPath (Join-Path $env:PKG_DIR 'enrollment.token') -Raw).Trim()"`) do set "ARG_ENROLL_TOKEN=%%E"
)
if /I "%SERVICE_ACCOUNT%"=="NT AUTHORITY\LocalService" (
    echo [!] WARNING: --local-service mode restricts Security EventLog, ETW Kernel Sessions, and NTFS USN Journal access
    echo     unless SeSecurityPrivilege and Event Log Readers / Performance Log Users memberships are provisioned.
)

echo [*] Checking package contents before touching any existing installation...
for %%F in (insiedr-service.exe insiedr-broker.exe insiedr-updater.exe agent_config.json) do (
    if not exist "%PKG_DIR%%%F" (
        echo [-] ERROR: Package is incomplete: %%F is missing. Nothing was changed.
        exit /b 1
    )
)

echo [*] Cleaning up any previous running instances...
:: The service saves its open window while stopping. Killing it would lose data and trigger SCM recovery.
powershell -NoProfile -Command "$s=Get-Service InsiEDR -ErrorAction SilentlyContinue; if (-not $s -or $s.Status -eq 'Stopped') { exit 0 }; try { if ($s.Status -ne 'StopPending') { $s.Stop() }; $s.WaitForStatus('Stopped',[TimeSpan]::FromSeconds(45)); exit 0 } catch { Write-Host $_; exit 1 }"
if %errorlevel% neq 0 (
    echo [-] ERROR: The existing InsiEDR service did not stop. Nothing was changed.
    exit /b 1
)
ping -n 3 127.0.0.1 >nul
schtasks /delete /tn "InsiEDR" /f >nul 2>&1
schtasks /delete /tn "InsiEDR Agent" /f >nul 2>&1
schtasks /delete /tn "InsiEDR_Agent" /f >nul 2>&1
schtasks /delete /tn "InsiEDR-Watchdog" /f >nul 2>&1
schtasks /delete /tn "InsiEDR-Broker" /f >nul 2>&1
reg delete "HKLM\Software\Microsoft\Windows\CurrentVersion\Run" /v "InsiEDR" /f >nul 2>&1
taskkill /F /IM insiedr-service.exe >nul 2>&1
taskkill /F /IM insiedr-broker.exe >nul 2>&1
taskkill /F /IM insiedr-watchdog.exe >nul 2>&1

if not exist "%INSTALL_DIR%" mkdir "%INSTALL_DIR%"
if not exist "%DATA_DIR%" mkdir "%DATA_DIR%"

echo [*] Deploying native sensor binaries and updater...
for %%F in (insiedr-service.exe insiedr-broker.exe insiedr-updater.exe) do (
    copy /Y "%PKG_DIR%%%F" "%INSTALL_DIR%\" >nul
    if !errorlevel! neq 0 (
        echo [-] ERROR: Could not copy %%F. The service is stopped; close anything using the file and run install.bat again.
        exit /b 1
    )
)
:: SCM recovery replaces the old watchdog, which restarted the service after an administrator stopped it.
if exist "%INSTALL_DIR%\insiedr-watchdog.exe" del /F /Q "%INSTALL_DIR%\insiedr-watchdog.exe" >nul 2>&1
if exist "%INSTALL_DIR%\agent_config.json" del /F /Q "%INSTALL_DIR%\agent_config.json" >nul 2>&1

:: The folder is closed to ordinary users before any key is written into it.
icacls "%DATA_DIR%" /inheritance:r /grant "*S-1-5-18:(OI)(CI)F" /grant "*S-1-5-32-544:(OI)(CI)F" /grant "*S-1-5-19:(OI)(CI)M" >nul 2>&1
if %errorlevel% neq 0 (
    echo [-] ERROR: Could not protect %DATA_DIR%. No configuration was written.
    exit /b 1
)
if not exist "%DATA_DIR%\agent_config.json" (
    copy /Y "%PKG_DIR%agent_config.json" "%DATA_DIR%\agent_config.json" >nul
)
powershell -NoProfile -Command "$ErrorActionPreference='Stop'; try { $p=Join-Path $env:DATA_DIR 'agent_config.json'; $pkgCfg=(Get-Content (Join-Path $env:PKG_DIR 'agent_config.json') -Raw | ConvertFrom-Json); $j=$null; try { $raw=Get-Content $p -Raw; if ($raw) { $j=$raw | ConvertFrom-Json } } catch {}; if (-not $j) { $j=$pkgCfg }; $set={ param($n,$v) if ($v) { $j | Add-Member -NotePropertyName $n -NotePropertyValue $v -Force } }; & $set 'agent_id' ('AGENT-' + $env:COMPUTERNAME); & $set 'server_url' $env:ARG_SERVER_URL; if (-not $j.server_url -and $pkgCfg.server_url) { & $set 'server_url' $pkgCfg.server_url }; if (-not $j.crypto_scheme -and $pkgCfg.crypto_scheme) { & $set 'crypto_scheme' $pkgCfg.crypto_scheme }; if ($pkgCfg.egress_profile) { & $set 'egress_profile' $pkgCfg.egress_profile }; & $set 'aes_key_base64' $env:ARG_AES_KEY; & $set 'agent_token' $env:ARG_AGENT_TOKEN; & $set 'enrollment_token' $env:ARG_ENROLL_TOKEN; & $set 'ed25519_public_key_hex' $env:ARG_ED25519_PUBKEY; & $set 'tls_ca_cert_path' $env:ARG_TLS_CA; [IO.File]::WriteAllText($p, ($j | ConvertTo-Json -Depth 10)); if (-not $j.server_url -or -not $j.aes_key_base64) { exit 2 } } catch { Write-Host $_; exit 1 }"
set "CFG_RESULT=%errorlevel%"
if "%CFG_RESULT%"=="2" (
    echo [-] ERROR: server_url and aes_key_base64 are required. Put site.key next to install.bat or pass --aes-key; set server_url with --server-url if needed.
    exit /b 1
)
if not "%CFG_RESULT%"=="0" (
    echo [-] ERROR: Could not update %DATA_DIR%\agent_config.json.
    exit /b 1
)
if exist "%PKG_DIR%insiedr_amsi.dll" (
    copy /Y "%PKG_DIR%insiedr_amsi.dll" "%INSTALL_DIR%\" >nul
    regsvr32 /s "%INSTALL_DIR%\insiedr_amsi.dll" >nul 2>&1
    echo [+] InsiEDR AMSI Security Provider registered.
)

if not exist "%INSTALL_DIR%\insiedr-service.exe" (
    echo [-] ERROR: Failed to copy insiedr-service.exe to %INSTALL_DIR%.
    exit /b 1
)

echo [*] Applying hardened least-privilege ACLs...
:: SIDs instead of names, so this also works on Windows in other languages.
icacls "%INSTALL_DIR%" /inheritance:r /grant "*S-1-5-18:(OI)(CI)F" /grant "*S-1-5-32-544:(OI)(CI)F" /grant "*S-1-5-19:(OI)(CI)RX" /grant "*S-1-5-32-545:(OI)(CI)RX" >nul 2>&1
if %errorlevel% neq 0 (
    echo [-] ERROR: Could not protect %INSTALL_DIR%. A service that users can replace must not start.
    exit /b 1
)

echo [*] Registering single InsiEDR service (%SERVICE_ACCOUNT%) under Windows SCM and unprivileged per-session broker...
:: An upgrade reconfigures the existing service, so a failed upgrade never leaves the PC without one.
set "SC_ACTION=create"
sc query InsiEDR >nul 2>&1
if %errorlevel% equ 0 set "SC_ACTION=config"
sc %SC_ACTION% InsiEDR binPath= "\"%INSTALL_DIR%\insiedr-service.exe\"" start= auto obj= "%SERVICE_ACCOUNT%" DisplayName= "InsiEDR Security Sensor"
if %errorlevel% neq 0 (
    echo [-] ERROR: Failed to register InsiEDR Windows service under SCM. Installation failed.
    exit /b 1
)
sc description InsiEDR "Collects endpoint security telemetry for InsiEDR. Managed by your administrator." >nul 2>&1
sc failure InsiEDR reset= 86400 actions= restart/5000/restart/10000/restart/30000 >nul 2>&1
:: Also apply recovery actions when the service stops itself with an error, not only on a crash.
sc failureflag InsiEDR 1 >nul 2>&1
if %errorlevel% neq 0 echo [!] WARNING: Could not enable recovery for non-crash failures.

echo [*] Running fast configuration self-check from System32 context...
pushd "%SystemRoot%\System32"
"%INSTALL_DIR%\insiedr-service.exe" --self-check
set "SC_SELFCHECK=%errorlevel%"
popd
if not "%SC_SELFCHECK%"=="0" (
    echo [-] ERROR: insiedr-service.exe --self-check failed. Fix configuration before starting service.
    exit /b 1
)

sc start InsiEDR
if %errorlevel% neq 0 (
    echo [-] ERROR: Failed to start InsiEDR Windows service under SCM. Installation failed.
    exit /b 1
)

:: The running service must report the version of the binary just installed (not a fixed number).
set "PKG_VERSION="
for /f "usebackq tokens=2" %%V in (`"%INSTALL_DIR%\insiedr-service.exe" --version`) do set "PKG_VERSION=%%V"
if not defined PKG_VERSION (
    echo [-] ERROR: Could not read the version of the installed insiedr-service.exe. Installation failed.
    sc stop InsiEDR >nul 2>&1
    exit /b 1
)
if exist "%INSTALL_DIR%\insiedr-updater.exe" (
    "%INSTALL_DIR%\insiedr-updater.exe" --check-service --service-name InsiEDR --expected-version !PKG_VERSION! --timeout-secs 30
    if !errorlevel! neq 0 (
        echo [-] ERROR: InsiEDR service failed post-start SCM running/version health verification. Installation failed.
        sc stop InsiEDR >nul 2>&1
        exit /b 1
    )
) else (
    echo [-] ERROR: Missing insiedr-updater.exe required for service version verification.
    sc stop InsiEDR >nul 2>&1
    exit /b 1
)

:: Unprivileged interactive per-session broker (no /rl HIGHEST elevation, runs cleanly per Console/RDP logon)
:: Principal S-1-5-32-545 = the built-in Users group, so the broker runs in every user's session, not only the installer's.
powershell -NoProfile -Command "$ErrorActionPreference='Stop'; try { $a=New-ScheduledTaskAction -Execute ([char]34+'%INSTALL_DIR%\insiedr-broker.exe'+[char]34); $t=New-ScheduledTaskTrigger -AtLogOn; $p=New-ScheduledTaskPrincipal -GroupId 'S-1-5-32-545' -RunLevel Limited; $s=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances Parallel; Register-ScheduledTask -TaskName 'InsiEDR-Broker' -Action $a -Trigger $t -Principal $p -Settings $s -Force | Out-Null } catch { Write-Host $_; exit 1 }"
if %errorlevel% neq 0 (
    echo [-] ERROR: Failed registering InsiEDR-Broker scheduled task.
    exit /b 1
)

echo [+] Deployment complete: SCM service running + version verified + least-privilege interactive broker configured.
exit /b 0
