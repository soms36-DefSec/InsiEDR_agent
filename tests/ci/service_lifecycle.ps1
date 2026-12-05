# Installs the packaged agent on a CI machine and checks the service from the outside:
# install, secret encryption, pipe and folder permissions, crash recovery, resource use, uninstall.
# Needs an administrator shell. Each result is printed as a GitHub annotation.
param(
    [Parameter(Mandatory = $true)][string]$PackageDir,
    [int]$SampleSeconds = 180
)
$ErrorActionPreference = 'Stop'
# An unexpected error would otherwise appear only in the job log, which needs a sign-in to read.
trap {
    Write-Host "::error title=Service lifecycle::STOPPED at line $($_.InvocationInfo.ScriptLineNumber): $($_.Exception.Message) [$($_.InvocationInfo.Line.Trim())]"
    exit 1
}
$script:failures = 0
function Pass([string]$what) { Write-Host "::notice title=Service lifecycle::PASS $what" }
function Fail([string]$what) { Write-Host "::error title=Service lifecycle::FAIL $what"; $script:failures++ }
# Annotations are readable without signing in; job logs are not.
function Show-Log([string]$title, $lines) {
    $text = (($lines | Select-Object -Last 40) -join '%0A') -replace "`r", ''
    Write-Host "::warning title=$title::$text"
}
function Check([bool]$ok, [string]$what) { if ($ok) { Pass $what } else { Fail $what } }

$dataDir = 'C:\ProgramData\InsiEDR'
$installDir = 'C:\Program Files\InsiEDR'
$configPath = Join-Path $dataDir 'agent_config.json'
$serviceExe = Join-Path $installDir 'insiedr-service.exe'

function Wait-ServiceState([string]$state, [int]$seconds) {
    $deadline = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $deadline) {
        $s = Get-Service InsiEDR -ErrorAction SilentlyContinue
        if ($s -and $s.Status -eq $state) { return $true }
        Start-Sleep -Seconds 1
    }
    return $false
}
function Get-ServicePid { (Get-CimInstance Win32_Service -Filter "Name='InsiEDR'").ProcessId }
function Read-Config { Get-Content $configPath -Raw | ConvertFrom-Json }

# Test values for this throwaway machine only. No server listens on this address; the agent spools.
$bytes = New-Object byte[] 32
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$aesKey = [Convert]::ToBase64String($bytes)
$enrollToken = 'ci-enroll-' + [guid]::NewGuid().ToString('N')

# 1. Install
$env:INSIEDR_CI_AES = $aesKey
$env:INSIEDR_CI_TOKEN = $enrollToken
# Quoted as the instructions say: base64 keys end in '=', which batch files treat as a separator.
# A wrapper file avoids cmd /c stripping quotes from the command line.
$wrapper = Join-Path $env:TEMP 'insiedr_ci_install.cmd'
Set-Content -Path $wrapper -Encoding ascii -Value "@call `"$PackageDir\install.bat`" --server-url http://127.0.0.1:18080 --aes-key `"%INSIEDR_CI_AES%`" --enrollment-token `"%INSIEDR_CI_TOKEN%`""
$installLog = & cmd.exe /c "$wrapper 2>&1"
$installCode = $LASTEXITCODE
$installLog | Write-Host
if ($installCode -ne 0) { Show-Log 'install.bat output' $installLog }
Check ($installCode -eq 0) "install.bat exits 0 (got $installCode)"
Check (Wait-ServiceState 'Running' 30) 'service is running after install'
& powershell -NoProfile -File "$PackageDir\detect.ps1" | Out-Null
Check ($LASTEXITCODE -eq 0) 'detect.ps1 reports installed and running'
Check ($null -ne (Get-ScheduledTask -TaskName 'InsiEDR-Broker' -ErrorAction SilentlyContinue)) 'broker logon task registered'
$svc = Get-CimInstance Win32_Service -Filter "Name='InsiEDR'"
Check ($svc.StartMode -eq 'Auto') "service starts automatically (start mode $($svc.StartMode))"
$failureCfg = (& sc.exe qfailure InsiEDR) -join "`n"
Check ($failureCfg -match 'RESTART') 'SCM recovery restarts the service'

# 2. Secrets encrypted with DPAPI, and the service still reads them
Stop-Service InsiEDR
$sealOut = & cmd.exe /c "`"$serviceExe`" --seal-config 2>&1"
$sealCode = $LASTEXITCODE
Check ($sealCode -eq 0) '--seal-config exits 0'
$cfg = Read-Config
if (-not ($cfg.aes_key_base64 -like 'dpapi:*')) {
    # Random test values on a throwaway machine; only the first characters are shown.
    $head = { param($v) if ($v) { ([string]$v).Substring(0, [Math]::Min(6, ([string]$v).Length)) } else { '<empty>' } }
    Show-Log 'seal diagnostics' (@("exit $sealCode", "aes starts '$(& $head $cfg.aes_key_base64)'", "token starts '$(& $head $cfg.enrollment_token)'", "file $((Get-Item $configPath).LastWriteTime.ToString('HH:mm:ss.fff')) now $((Get-Date).ToString('HH:mm:ss.fff'))") + @($sealOut))
}
Check ($cfg.aes_key_base64 -like 'dpapi:*' -and $cfg.enrollment_token -like 'dpapi:*') 'key and enrollment token are stored encrypted'
Check (-not ((Get-Content $configPath -Raw).Contains($aesKey))) 'plain key no longer appears in the file'
Start-Service InsiEDR
Start-Sleep -Seconds 20
Check ((Get-Service InsiEDR).Status -eq 'Running') 'service runs on the encrypted configuration'
Stop-Service InsiEDR
& $serviceExe --unseal-config
$cfg = Read-Config
Check ($LASTEXITCODE -eq 0 -and $cfg.aes_key_base64 -eq $aesKey -and $cfg.enrollment_token -eq $enrollToken) '--unseal-config restores the original values'
& $serviceExe --seal-config | Out-Null
Start-Service InsiEDR
Check (Wait-ServiceState 'Running' 30) 'service running again after sealing'
Start-Sleep -Seconds 5

# 3. A normal user may talk to the pipe but not impersonate the service or read the data folder
$user = 'insiedrci'
$password = 'Ci!' + [guid]::NewGuid().ToString('N')
$securePassword = ConvertTo-SecureString $password -AsPlainText -Force
New-LocalUser -Name $user -Password $securePassword -AccountNeverExpires | Out-Null
$resultFile = 'C:\Users\Public\insiedr_ci_user.txt'
Remove-Item $resultFile -ErrorAction SilentlyContinue
$probe = @'
$out = @()
try {
    $p = New-Object System.IO.Pipes.NamedPipeServerStream('InsiEDR-Telemetry-IPC', 'InOut', 1, 'Message')
    $p.Dispose(); $out += 'create=allowed'
} catch { $out += 'create=denied' }
try {
    $c = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'InsiEDR-Telemetry-IPC', 'InOut')
    $c.Connect(5000); $c.Dispose(); $out += 'connect=allowed'
} catch { $out += 'connect=denied' }
try { [IO.File]::ReadAllText('C:\ProgramData\InsiEDR\agent_config.json') | Out-Null; $out += 'config=readable' } catch { $out += 'config=denied' }
try { [IO.File]::WriteAllText('C:\Program Files\InsiEDR\ci.txt', 'x'); $out += 'bin=writable' } catch { $out += 'bin=denied' }
Set-Content -Path 'C:\Users\Public\insiedr_ci_user.txt' -Value ($out -join "`n")
'@
$probePath = 'C:\Users\Public\insiedr_ci_probe.ps1'
Set-Content -Path $probePath -Value $probe
try {
    $cred = New-Object System.Management.Automation.PSCredential(".\$user", $securePassword)
    Start-Process powershell.exe -Credential $cred -LoadUserProfile -WindowStyle Hidden -Wait `
        -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $probePath
    $answers = if (Test-Path $resultFile) { (Get-Content $resultFile) -join ' ' } else { '' }
    if (-not $answers) {
        Fail 'normal-user probe produced no result'
    } else {
        Check ($answers -match 'create=denied') "normal user cannot create a pipe instance ($answers)"
        Check ($answers -match 'connect=allowed') 'normal user can connect to the pipe'
        Check ($answers -match 'config=denied') 'normal user cannot read the configuration'
        Check ($answers -match 'bin=denied') 'normal user cannot write to the program folder'
    }
} catch {
    Fail "could not run the probe as a normal user: $_"
} finally {
    Remove-LocalUser -Name $user -ErrorAction SilentlyContinue
    Remove-Item $probePath, $resultFile -ErrorAction SilentlyContinue
}

# 4. A crashed service is restarted by SCM and keeps its spool
$oldPid = Get-ServicePid
& taskkill.exe /F /PID $oldPid | Out-Null
Start-Sleep -Seconds 3
$restarted = $false
$deadline = (Get-Date).AddSeconds(45)
while ((Get-Date) -lt $deadline) {
    $newPid = Get-ServicePid
    if ((Get-Service InsiEDR).Status -eq 'Running' -and $newPid -and $newPid -ne $oldPid) { $restarted = $true; break }
    Start-Sleep -Seconds 1
}
Check $restarted "SCM restarts the service after it is killed (old pid $oldPid, new pid $(Get-ServicePid))"
Start-Sleep -Seconds 15
Check ((Get-Service InsiEDR).Status -eq 'Running') 'service stays up after the restart'
Check (Test-Path (Join-Path $dataDir 'spool.db')) 'spool database kept across the crash'

# 5. Resource use while idle and with some activity
$cores = [Environment]::ProcessorCount
$procId = Get-ServicePid
$proc = Get-Process -Id $procId
$startCpu = $proc.TotalProcessorTime
$start = Get-Date
$peakMb = 0
$activity = Join-Path $env:TEMP 'insiedr_ci_activity'
New-Item -ItemType Directory -Force $activity | Out-Null
while (((Get-Date) - $start).TotalSeconds -lt $SampleSeconds) {
    1..20 | ForEach-Object { Set-Content (Join-Path $activity "f$_.txt") (Get-Random) }
    & cmd.exe /c "whoami >nul"
    $proc.Refresh()
    $peakMb = [Math]::Max($peakMb, [Math]::Round($proc.WorkingSet64 / 1MB, 1))
    Start-Sleep -Seconds 5
}
Remove-Item $activity -Recurse -Force
$proc.Refresh()
$cpuPct = [Math]::Round(100 * ($proc.TotalProcessorTime - $startCpu).TotalSeconds / ((Get-Date) - $start).TotalSeconds / $cores, 2)
Write-Host "::notice title=Service lifecycle::Resource use over $SampleSeconds s: average CPU $cpuPct% of $cores cores, peak working set $peakMb MB, handles $($proc.HandleCount)"
Check ($proc.Id -eq $procId -and -not $proc.HasExited) 'service process did not restart during sampling'
Check ($cpuPct -lt 5) "average CPU under 5% ($cpuPct%)"
Check ($peakMb -lt 300) "peak memory under 300 MB ($peakMb MB)"

# 6. Uninstall removes everything
$wrapper = Join-Path $env:TEMP 'insiedr_ci_uninstall.cmd'
Set-Content -Path $wrapper -Encoding ascii -Value "@call `"$PackageDir\uninstall.bat`" --silent"
$uninstallLog = & cmd.exe /c "$wrapper 2>&1"
$uninstallCode = $LASTEXITCODE
$uninstallLog | Write-Host
if ($uninstallCode -ne 0) { Show-Log 'uninstall.bat output' $uninstallLog }
Check ($uninstallCode -eq 0) "uninstall.bat exits 0 (got $uninstallCode)"
Check ($null -eq (Get-Service InsiEDR -ErrorAction SilentlyContinue)) 'service removed'
Check (-not (Get-Process insiedr-service -ErrorAction SilentlyContinue)) 'no agent process left'
Check ($null -eq (Get-ScheduledTask -TaskName 'InsiEDR-Broker' -ErrorAction SilentlyContinue)) 'broker task removed'
$left = @($installDir, $dataDir | Where-Object { Test-Path $_ })
# AMSI keeps insiedr_amsi.dll loaded in running PowerShell processes (this runner too), so only that file
# may stay behind, scheduled for deletion at restart, and only once its AMSI registration is gone.
$amsiRegistered = Test-Path 'Registry::HKLM\SOFTWARE\Microsoft\AMSI\Providers\{4d8b41d8-927a-45c6-a6f7-4a47e53b0b2e}'
Check (-not $amsiRegistered) 'AMSI provider registration removed'
if ($left -contains $installDir) {
    $remaining = @(Get-ChildItem $installDir -Recurse -Force -File -ErrorAction SilentlyContinue | ForEach-Object Name)
    $pending = [string](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations
    if (-not $amsiRegistered -and ($remaining | Where-Object { $_ -ne 'insiedr_amsi.dll' }).Count -eq 0 -and $pending -like '*InsiEDR*') {
        Write-Host "Install folder left with only insiedr_amsi.dll ($($remaining.Count) file), deletion scheduled at restart"
        $left = @($left | Where-Object { $_ -ne $installDir })
    }
}
if ($left) {
    Show-Log 'left after uninstall' (@($uninstallLog | Select-Object -Last 15) + @($left | ForEach-Object { Get-ChildItem $_ -Recurse -Force -ErrorAction SilentlyContinue | ForEach-Object FullName }))
}
Check ($left.Count -eq 0) "program and data folders removed (left: $($left -join ', '))"

if ($script:failures -gt 0) {
    Write-Host "::error title=Service lifecycle::$($script:failures) check(s) failed"
    exit 1
}
Write-Host '::notice title=Service lifecycle::All checks passed'
exit 0
