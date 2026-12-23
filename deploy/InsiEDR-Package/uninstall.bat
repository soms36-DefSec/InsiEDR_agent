@echo off
setlocal EnableDelayedExpansion

echo ==========================================================
echo    InsiEDR Enterprise Windows Native Sensor Uninstaller
echo ==========================================================
echo.

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [-] ERROR: Administrator privileges required^^!
    echo     Right-click uninstall.bat and select "Run as administrator",
    echo     or run it from an Administrator Command Prompt.
    exit /b 1
)

set "SILENT_MODE=0"
set "KEEP_DATA=0"
:parse_args
if "%~1"=="" goto args_done
if /I "%~1"=="--silent" set "SILENT_MODE=1"
if /I "%~1"=="--keep-data" set "KEEP_DATA=1"
shift
goto parse_args
:args_done

echo [*] Disabling SCM recovery and stopping sensor service...
sc query InsiEDR >nul 2>&1
if %errorlevel% equ 0 (
    sc failure InsiEDR reset= 0 actions= "" >nul 2>&1
    sc failureflag InsiEDR 0 >nul 2>&1
)
powershell -NoProfile -Command "$s=Get-Service InsiEDR -ErrorAction SilentlyContinue; if (-not $s -or $s.Status -eq 'Stopped') { exit 0 }; try { if ($s.Status -ne 'StopPending') { $s.Stop() }; $s.WaitForStatus('Stopped',[TimeSpan]::FromSeconds(25)); exit 0 } catch { Write-Host $_; exit 1 }"
if %errorlevel% neq 0 echo [^^!] WARNING: The service did not stop within 25s; forcing process termination.

echo [*] Removing auto-start tasks before terminating processes...
schtasks /delete /tn "InsiEDR" /f >nul 2>&1
schtasks /delete /tn "InsiEDR Agent" /f >nul 2>&1
schtasks /delete /tn "InsiEDR_Agent" /f >nul 2>&1
schtasks /delete /tn "InsiEDR-Watchdog" /f >nul 2>&1
schtasks /delete /tn "InsiEDR-Broker" /f >nul 2>&1
reg delete "HKLM\Software\Microsoft\Windows\CurrentVersion\Run" /v "InsiEDR" /f >nul 2>&1

taskkill /F /IM insiedr-service.exe >nul 2>&1
taskkill /F /IM insiedr-broker.exe >nul 2>&1
:: A killed service leaves its trace sessions running.
for %%S in (InsiEDR-Kernel-Trace InsiEDR-Process-Trace InsiEDR-File-Trace) do logman stop %%S -ets >nul 2>&1
taskkill /F /IM insiedr-watchdog.exe >nul 2>&1
taskkill /F /IM insiedr-updater.exe >nul 2>&1
ping -n 3 127.0.0.1 >nul

if exist "C:\Program Files\InsiEDR\insiedr_amsi.dll" (
    regsvr32 /u /s "C:\Program Files\InsiEDR\insiedr_amsi.dll" >nul 2>&1
)

echo [*] Removing Windows service...
sc query InsiEDR >nul 2>&1
if %errorlevel% equ 0 (
    sc delete InsiEDR >nul 2>&1
    set "SC_DEL_ERR=!errorlevel!"
    if !SC_DEL_ERR! neq 0 if !SC_DEL_ERR! neq 1072 if !SC_DEL_ERR! neq 1060 (
        echo [^^!] WARNING: sc delete InsiEDR returned code !SC_DEL_ERR! ^(service may be marked for deletion on reboot^).
    )
)

:: Without the agent nothing would ever lift a network isolation again.
netsh advfirewall firewall show rule name=InsiEDR_Isolation_AllowServer >nul 2>&1
if %errorlevel% equ 0 (
    echo [*] Lifting the network isolation of this PC...
    netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound >nul
    for %%R in (AllowServer AllowServer_In AllowDHCP_Out AllowDHCP_In AllowDNS_Out AllowLoopback_Out AllowLoopback_In BlockAll) do (
        netsh advfirewall firewall delete rule name=InsiEDR_Isolation_%%R >nul 2>&1
    )
)

echo [*] Cleaning installation binaries...
if exist "C:\Program Files\InsiEDR" (
    rmdir /S /Q "C:\Program Files\InsiEDR" >nul 2>&1
)
if exist "C:\Program Files\InsiEDR" (
    rem Files still loaded, such as insiedr_amsi.dll held by running PowerShell processes, are deleted at the next restart.
    powershell -NoProfile -Command "$sig='[DllImport(\"kernel32.dll\",CharSet=CharSet.Unicode,SetLastError=true)] public static extern bool MoveFileEx(string a,string b,int f);'; $k=Add-Type -MemberDefinition $sig -Name Mfx -Namespace InsiEDR -PassThru; $d='C:\Program Files\InsiEDR'; Get-ChildItem -LiteralPath $d -Recurse -Force -File | ForEach-Object { [void]$k::MoveFileEx($_.FullName,[NullString]::Value,4) }; Get-ChildItem -LiteralPath $d -Recurse -Force -Directory | Sort-Object { $_.FullName.Length } -Descending | ForEach-Object { [void]$k::MoveFileEx($_.FullName,[NullString]::Value,4) }; [void]$k::MoveFileEx($d,[NullString]::Value,4)" >nul 2>&1
    echo [^^!] Some files in C:\Program Files\InsiEDR are in use. They will be removed at the next restart.
)

if "%KEEP_DATA%"=="1" (
    echo [+] Uninstalled. Data was kept in C:\ProgramData\InsiEDR. It contains the fleet key.
    exit /b 0
)
if "%SILENT_MODE%"=="1" (
    if exist "C:\ProgramData\InsiEDR" rmdir /S /Q "C:\ProgramData\InsiEDR" >nul 2>&1
    if exist "C:\ProgramData\InsiEDR" (
        powershell -NoProfile -Command "$sig='[DllImport(\"kernel32.dll\",CharSet=CharSet.Unicode,SetLastError=true)] public static extern bool MoveFileEx(string a,string b,int f);'; $k=Add-Type -MemberDefinition $sig -Name Mfx -Namespace InsiEDR -PassThru; $d='C:\ProgramData\InsiEDR'; Get-ChildItem -LiteralPath $d -Recurse -Force -File | ForEach-Object { [void]$k::MoveFileEx($_.FullName,[NullString]::Value,4) }; Get-ChildItem -LiteralPath $d -Recurse -Force -Directory | Sort-Object { $_.FullName.Length } -Descending | ForEach-Object { [void]$k::MoveFileEx($_.FullName,[NullString]::Value,4) }; [void]$k::MoveFileEx($d,[NullString]::Value,4)" >nul 2>&1
    )
    echo [+] Silent uninstall completed cleanly.
    exit /b 0
)

set /p REMOVE_DATA="Remove local offline spooled data (C:\ProgramData\InsiEDR)? (Y/N, default Y): "
if /i "%REMOVE_DATA%" neq "N" (
    if exist "C:\ProgramData\InsiEDR" rmdir /S /Q "C:\ProgramData\InsiEDR" >nul 2>&1
    if exist "C:\ProgramData\InsiEDR" (
        powershell -NoProfile -Command "$sig='[DllImport(\"kernel32.dll\",CharSet=CharSet.Unicode,SetLastError=true)] public static extern bool MoveFileEx(string a,string b,int f);'; $k=Add-Type -MemberDefinition $sig -Name Mfx -Namespace InsiEDR -PassThru; $d='C:\ProgramData\InsiEDR'; Get-ChildItem -LiteralPath $d -Recurse -Force -File | ForEach-Object { [void]$k::MoveFileEx($_.FullName,[NullString]::Value,4) }; Get-ChildItem -LiteralPath $d -Recurse -Force -Directory | Sort-Object { $_.FullName.Length } -Descending | ForEach-Object { [void]$k::MoveFileEx($_.FullName,[NullString]::Value,4) }; [void]$k::MoveFileEx($d,[NullString]::Value,4)" >nul 2>&1
    )
    echo [*] Removed local spool data directory.
)

echo [+] InsiEDR Agent has been completely uninstalled.
exit /b 0
