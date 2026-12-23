# Installs the packaged agent on a CI machine and checks the service from the outside:
# install, secret encryption, pipe and folder permissions, resource use, what it collects without a
# server, crash recovery, delivery once a server is there, uninstall.
# Needs an administrator shell. Each result is printed as a GitHub annotation.
param(
    [Parameter(Mandatory = $true)][string]$PackageDir,
    [int]$SampleSeconds = 180
)
$ErrorActionPreference = 'Stop'
# An unexpected error would otherwise appear only in the job log, which needs a sign-in to read.
trap {
    Show-Passed
    Write-Host "::error title=Service lifecycle::STOPPED at line $($_.InvocationInfo.ScriptLineNumber): $($_.Exception.Message) [$($_.InvocationInfo.Line.Trim())]"
    exit 1
}
$script:failures = 0
$script:passed = @()
# GitHub shows ten notes of a kind per step, so the passes go into one.
function Pass([string]$what) { Write-Host "PASS $what"; $script:passed += $what }
function Show-Passed { Write-Host "::notice title=Service lifecycle::PASSED $($script:passed.Count): $($script:passed -join ' | ')" }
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
# Every event still stored on this PC, read the way testers do it (docs/LOCAL_TESTING_GUIDE.md).
function Read-Spool {
    $file = Join-Path $env:TEMP 'insiedr_ci_export.ndjson'
    & $serviceExe --export $file | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "--export exits $LASTEXITCODE" }
    Get-Content $file -Encoding UTF8 | ForEach-Object { $_ | ConvertFrom-Json }
}

# Test values for this throwaway machine only. No server listens on this address; the agent spools.
$bytes = New-Object byte[] 32
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$aesKey = [Convert]::ToBase64String($bytes)
$agentToken = 'ci-agent-' + [guid]::NewGuid().ToString('N')

# 1. Install
$env:INSIEDR_CI_AES = $aesKey
$env:INSIEDR_CI_TOKEN = $agentToken
# Quoted as the instructions say: base64 keys end in '=', which batch files treat as a separator.
# A wrapper file avoids cmd /c stripping quotes from the command line.
$wrapper = Join-Path $env:TEMP 'insiedr_ci_install.cmd'
Set-Content -Path $wrapper -Encoding ascii -Value "@call `"$PackageDir\install.bat`" --server-url http://127.0.0.1:18080 --aes-key `"%INSIEDR_CI_AES%`" --agent-token `"%INSIEDR_CI_TOKEN%`""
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
    Show-Log 'seal diagnostics' (@("exit $sealCode", "aes starts '$(& $head $cfg.aes_key_base64)'", "token starts '$(& $head $cfg.agent_token)'", "file $((Get-Item $configPath).LastWriteTime.ToString('HH:mm:ss.fff')) now $((Get-Date).ToString('HH:mm:ss.fff'))") + @($sealOut))
}
Check ($cfg.aes_key_base64 -like 'dpapi:*' -and $cfg.agent_token -like 'dpapi:*') 'key and agent token are stored encrypted'
Check (-not ((Get-Content $configPath -Raw).Contains($aesKey))) 'plain key no longer appears in the file'
Start-Service InsiEDR
Start-Sleep -Seconds 20
Check ((Get-Service InsiEDR).Status -eq 'Running') 'service runs on the encrypted configuration'
Stop-Service InsiEDR
& $serviceExe --unseal-config
$cfg = Read-Config
Check ($LASTEXITCODE -eq 0 -and $cfg.aes_key_base64 -eq $aesKey -and $cfg.agent_token -eq $agentToken) '--unseal-config restores the original values'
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

# 4. Resource use with some activity. Typing, clipboard and activity need the session helper, which the
# service starts in every signed-in session.
$deadline = (Get-Date).AddSeconds(60)
while (-not (Get-Process insiedr-broker -ErrorAction SilentlyContinue) -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 2 }
if (Get-Process insiedr-broker -ErrorAction SilentlyContinue) {
    Pass 'service starts the session helper'
} else {
    # It is started only where a user is at the screen. Without one, the test does what the logon task does.
    $why = "sessions: $((& cmd.exe /c 'quser 2>&1') -join ' / '); log: $((Select-String 'Broker' "$dataDir\logs\insiedr-service.log" | Select-Object -Last 4).Line -join ' / ')"
    if ($why -match '\bActive\b') { Fail "service starts the session helper ($why)" }
    else { Write-Host "::notice title=Service lifecycle::Nobody is signed in here, so the test starts the session helper ($why)" }
    Start-Process (Join-Path $installDir 'insiedr-broker.exe') -WindowStyle Hidden
}
$cores = [Environment]::ProcessorCount
$procId = Get-ServicePid
$proc = Get-Process -Id $procId
$startCpu = $proc.TotalProcessorTime
$start = Get-Date
$peakMb = 0
$activity = Join-Path $env:TEMP 'insiedr_ci_activity'
New-Item -ItemType Directory -Force $activity | Out-Null
Add-Type -Namespace CI -Name Keyboard -MemberDefinition '[DllImport("user32.dll")] public static extern void keybd_event(byte key, byte scan, uint flags, IntPtr extra);'
$document = Join-Path $env:USERPROFILE 'Documents\insiedr_ci.txt'
New-Item -ItemType Directory -Force (Split-Path $document) | Out-Null
$connection = $null
while (((Get-Date) - $start).TotalSeconds -lt $SampleSeconds) {
    1..20 | ForEach-Object { Set-Content (Join-Path $activity "f$_.txt") (Get-Random) }
    & cmd.exe /c "whoami >nul"
    # F13 types nothing, but is timed like every other key: held for 60 ms, 90 ms between keys.
    1..5 | ForEach-Object {
        [CI.Keyboard]::keybd_event(0x7C, 0, 0, [IntPtr]::Zero); Start-Sleep -Milliseconds 60
        [CI.Keyboard]::keybd_event(0x7C, 0, 2, [IntPtr]::Zero); Start-Sleep -Milliseconds 90
    }
    try { Set-Clipboard "insiedr $(Get-Random)" } catch { Write-Host "clipboard busy: $_" }
    Resolve-DnsName "insiedr-$(Get-Random).example.com" -ErrorAction SilentlyContinue | Out-Null
    if (-not $connection -and ((Get-Date) - $start).TotalSeconds -gt 70) {
        $connection = New-Object Net.Sockets.TcpClient('github.com', 443)
        Set-Content $document 'live test'
    }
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

# 5. Nothing has listened on the server address so far. The events are complete and readable on this PC.
$deadline = (Get-Date).AddSeconds(200)
do {
    Start-Sleep -Seconds 5
    $events = @(Read-Spool)
    $windows = @($events | Where-Object event_type -eq 'window-summary' | ForEach-Object { $_.payload.counters })
} while (-not ($windows | Where-Object { $_.clipboard_changes -gt 0 -and $_.activity_active_samples -gt 0 }) -and (Get-Date) -lt $deadline)
$counts = $events | Group-Object event_type | Sort-Object Name | ForEach-Object { "$($_.Name) $($_.Count)" }
Write-Host "::notice title=Service lifecycle::Records collected without a server: $($counts -join ', ')"
$last = ($events | Where-Object event_type -eq 'window-summary' | Select-Object -Last 1).payload
$health = $last.source_health.PSObject.Properties | Group-Object Value | ForEach-Object { "$($_.Name): $($_.Group.Name -join ' ')" }
Write-Host "::notice title=Service lifecycle::Last window: $(@($last.collectors_observed).Count) collectors reported, $($health -join '; ')"
$blank = @($events | Where-Object { -not ($_.event_id -and $_.event_time -and $_.event_type -and $_.status -and $_.agent_id -and $_.hostname -and $_.username -and $_.payload) })
Check ($events.Count -gt 0 -and $blank.Count -eq 0) "exported records are complete ($($events.Count), $($blank.Count) with blank fields)"
foreach ($type in 'window-summary', 'process-watcher', 'dns-monitor', 'network', 'file-integrity-monitor', 'keystroke-biometrics') {
    Check ($events.event_type -contains $type) "service reports $type"
}
$starts = @($events | Where-Object event_type -eq 'process-watcher' | ForEach-Object { $_.payload.events } | Where-Object event_action -eq 'process_start')
$named = @($starts | Where-Object { $_.user_name -and $null -ne $_.session_id })
$paths = @($starts | Where-Object { $_.image_path -match '^([A-Z]:|\\)\\' })
Check ($starts.Count -gt 50 -and $named.Count -ge 0.9 * $starts.Count) "process starts name their user and session ($($named.Count) of $($starts.Count))"
Check ($paths.Count -ge 0.9 * $starts.Count) "process starts have a normal path ($($paths.Count) of $($starts.Count))"
$pairs = @($events | Where-Object event_type -eq 'keystroke-biometrics' | ForEach-Object { $_.payload.keystroke_timings })
Check ($pairs.Count -gt 50) "typing arrives as timing pairs ($($pairs.Count))"
Check (@($windows | Where-Object { $_.clipboard_changes -gt 0 -and $_.activity_active_samples -gt 0 }).Count -gt 0) 'clipboard changes and user activity are counted'
if ($connection) { $connection.Dispose() }
Remove-Item $document -ErrorAction SilentlyContinue

# 6. A crashed service is restarted by SCM and keeps every stored event
$stored = @((Read-Spool).event_id)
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
$kept = @((Read-Spool).event_id)
$lost = @($stored | Where-Object { $kept -notcontains $_ })
Check ($stored.Count -gt 0 -and $lost.Count -eq 0) "no stored event is lost in a crash ($($lost.Count) of $($stored.Count))"

# 7. The server appears: the service finds it by itself, delivers what is stored once, and goes on
$received = Join-Path $env:TEMP 'insiedr_ci_received.txt'
Set-Content $received $null
$waiting = @((Read-Spool).batch_id | Select-Object -Unique)
$server = Start-Process python -PassThru -WindowStyle Hidden -ArgumentList "`"$PSScriptRoot\mock_server.py`"", 18080, "`"$dataDir\spool.db`"", "`"$received`""
$start = Get-Date
do {
    Start-Sleep -Seconds 2
    & cmd.exe /c "whoami >nul"
    $got = @(Get-Content $received)
    $missing = @($waiting | Where-Object { $got -notcontains $_ })
    $new = @($got | Where-Object { $waiting -notcontains $_ })
    $seconds = [int]((Get-Date) - $start).TotalSeconds
} while (($missing -or -not $new) -and $seconds -lt 300)
$repeated = @($got | Group-Object | Where-Object Count -gt 1)
Check ($waiting.Count -gt 0 -and $missing.Count -eq 0 -and $repeated.Count -eq 0) "all $($waiting.Count) stored batches reach the server once ($($missing.Count) missing, $($repeated.Count) repeated)"
Check ($new.Count -gt 0) "new events follow over the restored connection ($seconds s after the server appeared)"
Stop-Process -Id $server.Id

# 8. Uninstall removes everything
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

Show-Passed
if ($script:failures -gt 0) {
    Write-Host "::error title=Service lifecycle::$($script:failures) check(s) failed"
    exit 1
}
exit 0
