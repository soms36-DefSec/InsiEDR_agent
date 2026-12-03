# Intune / GPO detection: exit 0 with output means "installed and running".
$service = Get-Service InsiEDR -ErrorAction SilentlyContinue
$updater = "$env:ProgramFiles\InsiEDR\insiedr-updater.exe"
if (-not $service -or -not (Test-Path $updater)) { exit 1 }
$status = & $updater --check-service --service-name InsiEDR --timeout-secs 20
if ($LASTEXITCODE -ne 0) { exit 1 }
Write-Output $status
exit 0
