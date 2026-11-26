@echo off
setlocal
echo [*] Stopping InsiEDR Windows Service under SCM...
sc stop InsiEDR
if %errorlevel% neq 0 (
    echo [!] Notice: sc stop InsiEDR returned code %errorlevel%.
)
taskkill /F /IM insiedr-broker.exe >nul 2>&1
taskkill /F /IM insiedr-watchdog.exe >nul 2>&1
echo [+] InsiEDR stop requested.
exit /b 0
