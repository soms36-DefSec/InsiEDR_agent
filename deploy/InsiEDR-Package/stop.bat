@echo off
setlocal
echo [*] Stopping InsiEDR Windows Service under SCM...
powershell -NoProfile -Command "$s=Get-Service InsiEDR -ErrorAction SilentlyContinue; if (-not $s -or $s.Status -eq 'Stopped') { exit 0 }; try { if ($s.Status -ne 'StopPending') { $s.Stop() }; $s.WaitForStatus('Stopped',[TimeSpan]::FromSeconds(45)); exit 0 } catch { Write-Host $_; exit 1 }"
if %errorlevel% neq 0 (
    echo [-] ERROR: InsiEDR did not stop. Run this as administrator and check status.bat.
    exit /b 1
)
taskkill /F /IM insiedr-broker.exe >nul 2>&1
echo [+] InsiEDR is stopped. It starts again at the next boot or with start.bat.
exit /b 0
