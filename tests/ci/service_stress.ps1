# Puts the installed agent under load and checks its log against what really happened: every program, lookup,
# failed logon, connection, file and autostart entry must be reported once, with the right program, user and time.
# Needs an administrator shell on a disposable machine. Each result is printed as a GitHub annotation.
param(
    [Parameter(Mandatory = $true)][string]$PackageDir,
    [int]$Rounds = 10,
    [int]$Burst = 1000
)
$ErrorActionPreference = 'Stop'
trap {
    Write-Host "::error title=Service stress::STOPPED at line $($_.InvocationInfo.ScriptLineNumber): $($_.Exception.Message) [$($_.InvocationInfo.Line.Trim())]"
    exit 1
}
Add-Type -Path "$PSScriptRoot\Load.cs"

$dataDir = 'C:\ProgramData\InsiEDR'
$installDir = 'C:\Program Files\InsiEDR'
$me = (whoami).Trim()
$session = (Get-Process -Id $PID).SessionId
$address = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } | Select-Object -First 1).IPAddress
$run = 's' + [guid]::NewGuid().ToString('N').Substring(0, 8) # marks everything this run does
$documents = Join-Path $env:USERPROFILE 'Documents'
$project = Join-Path $documents 'Project'
$downloads = Join-Path $env:USERPROFILE 'Downloads'
$cloud = Join-Path $env:USERPROFILE 'OneDrive'
$flood = Join-Path $env:TEMP "$run-flood"
$autostart = 'Software\Microsoft\Windows\CurrentVersion\Run'

$script:report = @()
$script:failures = 0
function Report([bool]$ok, [string]$what) {
    $line = "$(if ($ok) { 'ok' } else { 'FAIL' }) $what"
    Write-Host $line
    $script:report += $line
    if (-not $ok) { $script:failures++ }
}
function Did([string]$kind, [string]$key) { [Load]::Add($kind, $key, $PID, [DateTime]::UtcNow) }
function Wait-Until([DateTime]$when) { while ((Get-Date) -lt $when) { Start-Sleep -Milliseconds 500 } }

# 1. Install next to a Documents folder that is already in use. No server listens, so everything stays in the spool.
New-Item -ItemType Directory -Force $documents, $project, $downloads, $cloud | Out-Null
1..30 | ForEach-Object { Set-Content (Join-Path $documents ('older {0:00}.txt' -f $_)) $_ }
# A text-only printer that throws the pages away.
Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Ports' -Name 'nul:' -Value ''
Restart-Service Spooler -Force
Add-PrinterDriver -Name 'Generic / Text Only'
Add-Printer -Name "$run-printer" -DriverName 'Generic / Text Only' -PortName 'nul:'
$key = New-Object byte[] 32
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($key)
$wrapper = Join-Path $env:TEMP 'insiedr_stress_install.cmd'
Set-Content $wrapper -Encoding ascii "@call `"$PackageDir\install.bat`" --server-url http://127.0.0.1:18080 --aes-key `"$([Convert]::ToBase64String($key))`""
& cmd.exe /c "$wrapper 2>&1" | Write-Host
if ($LASTEXITCODE -ne 0) { throw "install.bat exits $LASTEXITCODE" }
Remove-Item $wrapper
$ready = (Get-Date).AddSeconds(75) # the first cycle only records what exists
if (-not (Get-Process insiedr-broker -ErrorAction SilentlyContinue)) {
    # The service starts the session helper only where a user is at the screen; see service_lifecycle.ps1.
    Start-Process "$installDir\insiedr-broker.exe" -WindowStyle Hidden
}
$service = Get-Process insiedr-service
Wait-Until $ready

# 2. The same activity once a minute: does every minute look the same in the log?
$pipes = @()
for ($r = 1; $r -le $Rounds; $r++) {
    $next = (Get-Date).AddSeconds(60)
    [Load]::Phase = "round$r"
    [Load]::Programs("$run-r$r", 40, 4)
    [Load]::Lookups("$run-r$r", 30, 4)
    [Load]::FailedLogons("$run-r$r", 5, 1)
    [Load]::Connections("$run-r$r", $address, 20, 2)
    foreach ($i in 1..4) {
        foreach ($folder in $documents, $project) {
            $path = Join-Path $folder "$run-r$r-$i.txt"
            Set-Content $path "round $r"
            Did 'file created' $path
        }
    }
    [Load]::Copies("$run-r$r", $downloads, $cloud, 3)
    if ($r -eq 1) {
        foreach ($i in 1..4) {
            Set-ItemProperty "HKLM:\$autostart" "$run-machine-$i" 'notepad.exe'; Did 'autostart' "$run-machine-$i"
            Set-ItemProperty "HKCU:\$autostart" "$run-user-$i" 'notepad.exe'; Did 'autostart' "$run-user-$i"
        }
        foreach ($i in 1..2) {
            & schtasks.exe /create /tn "$run-task-$i" /tr notepad.exe /sc once /st 23:59 /f | Out-Null; Did 'autostart' "$run-task-$i"
            & sc.exe create "$run-service-$i" binPath= 'C:\Windows\System32\notepad.exe' start= auto | Out-Null; Did 'autostart' "$run-service-$i"
        }
        foreach ($i in 1..3) {
            $pipes += New-Object IO.Pipes.NamedPipeServerStream("msagent_$run-$i")
            Did 'suspicious pipe' "msagent_$run-$i"
        }
    }
    "page $r" | Out-Printer -Name "$run-printer"
    try { Set-Clipboard "$run $r" } catch { Write-Host "clipboard busy: $_" }
    [Load]::Keys(20)
    Wait-Until $next
}
$settled = (Get-Date).AddSeconds(70)

# 3. Everything at once, while files come and go by the thousand.
[Load]::Phase = 'burst'
$cpu = $service.TotalProcessorTime
$start = Get-Date
[Load]::Burst("$run-burst", $address, $flood, $downloads, $cloud, $Burst)
$burstSeconds = [Math]::Round(((Get-Date) - $start).TotalSeconds, 1)
[Load]::Keys(100)
Wait-Until $settled
$service.Refresh()
$cpuPct = [Math]::Round(100 * ($service.TotalProcessorTime - $cpu).TotalSeconds / ((Get-Date) - $start).TotalSeconds / [Environment]::ProcessorCount, 1)

# 4. Files that have been seen for a while are changed and deleted.
[Load]::Phase = 'late'
foreach ($r in 1..$Rounds) {
    foreach ($folder in $documents, $project) {
        $path = Join-Path $folder "$run-r$r-1.txt"; Set-Content $path 'changed'; Did 'file changed' $path
        $path = Join-Path $folder "$run-r$r-2.txt"; Remove-Item $path; Did 'file deleted' $path
    }
}
# Windows corrects the clock of a PC now and then. The log has to follow.
[Load]::Phase = 'clock'
Set-Date (Get-Date).AddSeconds(30) | Out-Null
[Load]::Programs("$run-clock", 20, 4)
[Load]::Lookups("$run-clock", 20, 4)
# Autostart entries are read once per window of three minutes.
Start-Sleep -Seconds 200

# 5. Compare.
$service.Refresh()
$export = Join-Path $env:TEMP 'insiedr_stress.ndjson'
& "$installDir\insiedr-service.exe" --export $export | Write-Host
if ($LASTEXITCODE -ne 0) { throw "--export exits $LASTEXITCODE" }
$records = @(Get-Content $export -Encoding UTF8 | ForEach-Object { $_ | ConvertFrom-Json })
$log = @{}
foreach ($record in $records) {
    if (-not $log[$record.event_type]) { $log[$record.event_type] = New-Object Collections.ArrayList }
    if ($record.payload.events) { $log[$record.event_type].AddRange(@($record.payload.events)) }
}
function Events([string]$type, [string]$action) { @($log[$type] | Where-Object { $_ -and (-not $action -or $_.event_action -eq $action) }) }
function Sum-Of($objects, [string]$name) { [int](($objects | ForEach-Object { [int]$_.$name } | Measure-Object -Sum).Sum) }
function Seconds-Off($done, $event) { [Math]::Abs(([DateTime]::Parse($event.event_time).ToUniversalTime() - $done.At).TotalSeconds) }

# $keyOf names the action an event belongs to, $wrongIn lists what is wrong in it. A program without a command line
# is found by its process id. Windows reuses those, so the time has to match as well.
function Compare-Log([string]$kind, $events, [scriptblock]$keyOf, [scriptblock]$wrongIn, [string]$title = $kind) {
    $found = @{}
    foreach ($event in $events) {
        $key = & $keyOf $event
        if (-not $key) { continue }
        if (-not $found["$key"]) { $found["$key"] = New-Object Collections.ArrayList }
        [void]$found["$key"].Add($event)
    }
    $done = @([Load]::Log | Where-Object Kind -eq $kind)
    $once = 0; $repeated = 0; $missing = @{}; $wrong = @{}; $names = @()
    foreach ($one in $done) {
        $hits = @($found[$one.Key] | Where-Object { $_ })
        if (-not $hits) { $hits = @($found["pid $($one.Pid)"] | Where-Object { $_ -and (Seconds-Off $one $_) -lt 0.2 } | Select-Object -First 1) }
        if ($hits.Count -eq 0) { $missing[$one.Phase]++; $names += $one.Key; continue }
        if ($hits.Count -eq 1) { $once++ } else { $repeated++ }
        foreach ($what in @(& $wrongIn $one $hits[0])) { if ($what) { $wrong["$what/$($one.Phase)"]++ } }
    }
    $text = "${title}: $($done.Count) done, $once reported once"
    if ($repeated) { $text += ", $repeated repeated" }
    foreach ($set in @(@('missing', $missing), @('wrong', $wrong))) {
        if ($set[1].Count) { $text += ", $($set[0]) " + (($set[1].GetEnumerator() | Sort-Object Name | ForEach-Object { "$($_.Name) $($_.Value)" }) -join ' ') }
    }
    if ($names -and $names.Count -le 4) { $text += " ($($names -join ', '))" }
    Report ($once -eq $done.Count -and $wrong.Count -eq 0) $text
}
$whoAndWhen = {
    param($one, $event)
    if ($event.pid -ne $one.Pid) { 'program' }
    if ($event.user_name -ne $me) { 'user' }
    if ((Seconds-Off $one $event) -gt 2) { 'time' }
}
Compare-Log 'program' (Events 'process-watcher' 'process_start') { param($e) if ($e.cmd -match "$run-\w+-\d+$") { $Matches[0] } else { "pid $($e.pid)" } } {
    param($one, $event)
    if ($event.pid -ne $one.Pid) { 'pid' }
    if ((Seconds-Off $one $event) -gt 2) { 'time' }
    if ($event.user_name -ne $me) { 'user' }
    if ($event.session_id -ne $session) { 'session' }
    if ($event.ppid -ne $PID) { 'parent' }
    if ($event.image_path -ne "$env:SystemRoot\System32\cmd.exe") { 'path' }
    if ($event.cmd -notlike "*$($one.Key)*") { 'command-line' }
}
# The end of a program has no command line. It belongs to the start with the same process_guid.
$started = @{}
foreach ($event in (Events 'process-watcher' 'process_start')) { if ($event.cmd -match "$run-\w+-\d+$") { $started[$event.process_guid] = $Matches[0] } }
Compare-Log 'program' (Events 'process-watcher' 'process_stop') { param($e) if ($e.process_guid) { $started[$e.process_guid] } } {
    param($one, $event)
    if ($event.pid -ne $one.Pid) { 'pid' }
    if ($event.process_name -ne 'cmd.exe') { 'name' }
    if ($event.user_name -ne $me) { 'user' }
    if ((Seconds-Off $one $event) -gt 10) { 'time' }
} 'program end'
Compare-Log 'lookup' @(Events 'dns-monitor' | Where-Object query_type -eq 1) { param($e) $e.query_name } $whoAndWhen
Compare-Log 'failed logon' (Events 'logon' 'logon_failure') { param($e) $e.user_name } { param($one, $event) if ((Seconds-Off $one $event) -gt 2) { 'time' } }
Compare-Log 'connection' (Events 'network' 'connection_opened') { param($e) "$($e.local_addr)>$($e.remote_addr)" } $whoAndWhen
Compare-Log 'connection' (Events 'network' 'connection_closed') { param($e) "$($e.local_addr)>$($e.remote_addr)" } $whoAndWhen 'connection end'
foreach ($change in @(@('file created', 'created'), @('file changed', 'modified'), @('file deleted', 'deleted'))) {
    Compare-Log $change[0] (Events 'file-integrity-monitor' $change[1]) { param($e) $e.path } {
        param($one, $event)
        if ($event.op -eq 'DELETED') { return } # noticed at the next scan
        if (-not $event.sha256) { 'hash' }
        if ((Seconds-Off $one $event) -gt 2) { 'time' }
    }
}
Compare-Log 'cloud file' @(Events 'data-movement' | Where-Object event_action -ne 'staged_for_sync') { param($e) $e.destination_path } {
    param($one, $event)
    if ($event.process_id -ne $one.Pid) { 'program' }
    if ($event.user_name -ne $me) { 'user' }
    if ($event.source_path -ne (Join-Path $downloads (Split-Path $one.Key -Leaf))) { 'source' }
    if ((Seconds-Off $one $event) -gt 2) { 'time' }
}
Compare-Log 'autostart' (Events 'persistence-monitor') { param($e) if ($e.target -match "$run-\w+-\d") { $Matches[0] } } { }
Compare-Log 'suspicious pipe' (Events 'named-pipe-monitor') { param($e) $e.pipe_name } { }

$printed = @(Events 'print-monitor' | Where-Object { $_.printer_name -eq "$run-printer" -and $_.outcome -eq 'completed' })
$named = @($printed | Where-Object { $me -like "*\$($_.user_name.Split('\')[-1])" }).Count
Report ($printed.Count -eq $Rounds -and $named -eq $Rounds) "printing: $Rounds documents, $($printed.Count) reported, $named with the right user"

$typed = @([Load]::Log | Where-Object Kind -eq 'key').Count
$typing = @($records | Where-Object event_type -eq 'keystroke-biometrics' | ForEach-Object { $_.payload })
$keys = Sum-Of $typing 'total_keys_sampled'
$pairs = @($typing | ForEach-Object { $_.keystroke_timings })
$held = @($pairs | Where-Object { $_[0] -lt 55 -or $_[0] -gt 110 }).Count
Report ($keys -eq $typed -and $pairs.Count -eq $typed -and $held -eq 0) "typing: $typed keys, $keys reported with $($pairs.Count) timings, $held with a wrong hold time"
$windows = @($records | Where-Object event_type -eq 'window-summary' | ForEach-Object { $_.payload })
$copies = Sum-Of $windows.counters 'clipboard_changes'
Report ($copies -ge $Rounds) "clipboard: $Rounds copies, $copies changes counted"

$ids = @($records.event_id) + @($log.Values | ForEach-Object { $_ } | ForEach-Object { $_.event_id })
Report (@($ids | Select-Object -Unique).Count -eq $ids.Count) "event ids: $($ids.Count), all different"
Report (-not $service.HasExited -and $service.PeakWorkingSet64 -lt 300MB) "service kept running: $cpuPct% CPU in the busiest minute, $([int]($service.PeakWorkingSet64 / 1MB)) MB at most, burst of $burstSeconds s"
$dropped = Sum-Of $windows.counters 'etw_dropped_events'
Report ($dropped -eq 0) "kernel events: $dropped dropped"
Write-Host "::notice title=Service stress::$($windows.Count) windows; gaps: $((@($windows.gap_reasons | Where-Object { $_ } | Group-Object | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join ', '))"
Write-Host "::notice title=Service stress::$($script:report -join ' | ')"
if ($script:failures) {
    Write-Host "::error title=Service stress::$($script:failures) of $($script:report.Count) checks failed"
    exit 1
}
