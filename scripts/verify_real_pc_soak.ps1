<#
.SYNOPSIS
    Verifies a real Windows PC InsiEDR agent deployment over a >= 1 hour soak and
    validates Schema v2 telemetry across live server exports or offline fixtures.

.DESCRIPTION
    Enforces a minimum 60-minute soak duration unless -AllowShortSmoke is explicitly
    specified. Resolves the expected agent version dynamically from
    `insiedr-service.exe --version` (or Cargo.toml in -DryRun mode) without hard-coding
    version numbers or printing any secrets.

.EXAMPLE
    .\scripts\verify_real_pc_soak.ps1 -DurationMinutes 60 -ServerUrl http://172.16.22.198

.EXAMPLE
    .\scripts\verify_real_pc_soak.ps1 -DryRun -AllowShortSmoke -DurationMinutes 1 -ValidateFixturePath .\fixture.ndjson
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 10080)]
    [int]$DurationMinutes = 60,

    [ValidateRange(1, 3600)]
    [int]$SampleIntervalSeconds = 60,

    [switch]$AllowShortSmoke,

    [switch]$DryRun,

    [string]$ValidateFixturePath,

    [string]$InstallDir = 'C:\Program Files\InsiEDR',

    [string]$DataDir = 'C:\ProgramData\InsiEDR',

    [string]$ServerUrl,

    [string]$OperatorApiKey,

    [string]$AgentId = ("AGENT-$env:COMPUTERNAME"),

    [string]$ReportOutPath,

    [double]$MaxAvgCpuPct = 3.5,

    [double]$MaxPeakMemoryMb = 150.0
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$InformationPreference = 'Continue'

$script:CheckResults = [System.Collections.Generic.List[pscustomobject]]::new()
$script:FailureCount = 0
$script:WarningCount = 0

function Add-CheckResult {
    param(
        [ValidateSet('PASS', 'FAIL', 'WARN', 'INFO')]
        [string]$Status,
        [string]$Category,
        [string]$Message
    )

    $entry = [pscustomobject]@{
        TimestampUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        Status       = $Status
        Category     = $Category
        Message      = $Message
    }
    $script:CheckResults.Add($entry)

    if ($Status -eq 'FAIL') { $script:FailureCount++ }
    elseif ($Status -eq 'WARN') { $script:WarningCount++ }

    Write-Information -MessageData ("[{0}] [{1}] {2}" -f $Status, $Category, $Message) -InformationAction Continue
}

function Test-IsEnumerableCollection {
    param([object]$Value)
    if ($null -eq $Value) { return $false }
    if ($Value -is [string] -or $Value -is [System.Collections.IDictionary]) { return $false }
    return (
        $Value -is [System.Array] -or
        $Value -is [System.Collections.IList] -or
        $Value -is [System.Collections.IEnumerable]
    )
}

function Test-HasProperty {
    param(
        [object]$Object,
        [string]$PropertyName
    )
    if ($null -eq $Object) { return $false }
    if ($Object -is [System.Collections.IDictionary]) {
        return $Object.Contains($PropertyName)
    }
    if ($Object -is [string] -or $Object -is [ValueType] -or (Test-IsEnumerableCollection $Object)) {
        return $false
    }
    foreach ($p in $Object.PSObject.Properties) {
        if ($p.Name -eq $PropertyName) { return $true }
    }
    return $false
}

function Get-PropertyValue {
    param(
        [object]$Object,
        [string]$PropertyName
    )
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) {
        Write-Output -NoEnumerate $Object[$PropertyName]
    } else {
        Write-Output -NoEnumerate $Object.$PropertyName
    }
}

function Test-IsWholeNumber {
    param([object]$Value)
    if ($null -eq $Value) { return $false }
    return (
        $Value -is [int] -or
        $Value -is [long] -or
        $Value -is [int16] -or
        $Value -is [uint16] -or
        $Value -is [uint32] -or
        $Value -is [uint64] -or
        $Value -is [byte]
    )
}

function Test-IsNumeric {
    param([object]$Value)
    if ($null -eq $Value) { return $false }
    return (
        (Test-IsWholeNumber $Value) -or
        $Value -is [double] -or
        $Value -is [float] -or
        $Value -is [decimal]
    )
}

function Resolve-ExpectedAgentVersion {
    param(
        [string]$ServiceExePath,
        [switch]$IsDryRun
    )

    if (-not $IsDryRun -and (Test-Path -LiteralPath $ServiceExePath -PathType Leaf)) {
        $verOutput = & $ServiceExePath --version 2>$null
        if ($LASTEXITCODE -eq 0 -and $verOutput) {
            $firstLine = ($verOutput | Select-Object -First 1).ToString().Trim()
            if ($firstLine -match '^insiedr-service\s+([^\s]+)$') {
                return $Matches[1]
            }
        }
        throw "Failed to parse version from '$ServiceExePath --version' output: $verOutput"
    }

    $cargoPath = Join-Path $PSScriptRoot '..\Cargo.toml'
    if (Test-Path -LiteralPath $cargoPath -PathType Leaf) {
        $cargoRaw = Get-Content -LiteralPath $cargoPath -Raw -Encoding UTF8
        if ($cargoRaw -match '(?m)^version\s*=\s*"([^"]+)"') {
            return $Matches[1]
        }
    }

    throw "Unable to determine expected agent version dynamically from '$ServiceExePath' or '$cargoPath'."
}

function Get-UpdaterDiagnostics {
    param([string]$UpdaterExePath)

    $rawJson = & $UpdaterExePath --export-diagnostics 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "insiedr-updater.exe --export-diagnostics exited with code ${LASTEXITCODE}: $rawJson"
    }
    $joined = ($rawJson | Out-String).Trim()
    return ($joined | ConvertFrom-Json)
}

function Test-DpapiConfigSealing {
    param(
        [string]$ConfigDir,
        [switch]$RequireSealed
    )

    $cfgPath = Join-Path $ConfigDir 'agent_config.json'
    if (-not (Test-Path -LiteralPath $cfgPath -PathType Leaf)) {
        Add-CheckResult -Status 'FAIL' -Category 'DPAPI' -Message "Config file not found: $cfgPath"
        return $false
    }

    $cfg = Get-Content -LiteralPath $cfgPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $allSealed = $true
    foreach ($secretProp in @('aes_key_base64', 'agent_token', 'enrollment_token')) {
        if (Test-HasProperty -Object $cfg -PropertyName $secretProp) {
            $val = [string](Get-PropertyValue -Object $cfg -PropertyName $secretProp)
            if (-not [string]::IsNullOrEmpty($val)) {
                if ($val.StartsWith('dpapi:', [System.StringComparison]::Ordinal)) {
                    Add-CheckResult -Status 'PASS' -Category 'DPAPI' -Message "$secretProp is DPAPI-sealed (dpapi:* prefix verified; value redacted)."
                } else {
                    $allSealed = $false
                    $sev = if ($RequireSealed) { 'FAIL' } else { 'WARN' }
                    Add-CheckResult -Status $sev -Category 'DPAPI' -Message "$secretProp is not yet DPAPI-sealed (expected dpapi:* after CONFIG_SEAL_DELAY = 600s)."
                }
            }
        }
    }

    $lkgFiles = @(Get-ChildItem -LiteralPath $ConfigDir -Filter '*.lkg.bak' -File -ErrorAction SilentlyContinue)
    if ($lkgFiles.Count -gt 0) {
        $allSealed = $false
        $sev = if ($RequireSealed) { 'FAIL' } else { 'WARN' }
        Add-CheckResult -Status $sev -Category 'DPAPI' -Message "Found $($lkgFiles.Count) plaintext .lkg.bak backup file(s) in $ConfigDir."
    } else {
        Add-CheckResult -Status 'PASS' -Category 'DPAPI' -Message "Zero .lkg.bak plaintext backup leftovers in $ConfigDir."
    }

    return $allSealed
}

function Test-ServiceLogHealth {
    param([string]$LogPath)

    if (-not (Test-Path -LiteralPath $LogPath -PathType Leaf)) {
        Add-CheckResult -Status 'FAIL' -Category 'ServiceLog' -Message "Service log not found: $LogPath"
        return
    }

    $lines = @(Get-Content -LiteralPath $LogPath -Tail 2000 -ErrorAction Stop)
    $fatalMatches = @($lines | Where-Object {
        $_ -match 'panicked at|\[Config\] Cannot decrypt|\[Window\] Seal failed|HTTP 422|quarantined'
    })
    $warnMatches = @($lines | Where-Object {
        $_ -match 'HTTP 503|HTTP 429|collector timed out|timeout'
    })
    $etwConfirmed = @($lines | Where-Object { $_ -match '\[ETW\] Real-time Kernel ETW Session active' }).Count -gt 0

    if ($fatalMatches.Count -gt 0) {
        Add-CheckResult -Status 'FAIL' -Category 'ServiceLog' -Message "Found $($fatalMatches.Count) fatal/quarantine log line(s); latest: $($fatalMatches[-1])"
    } else {
        Add-CheckResult -Status 'PASS' -Category 'ServiceLog' -Message "Zero panic, decryption, seal-failure, or 422 quarantine lines in last $($lines.Count) log lines."
    }

    if ($warnMatches.Count -gt 0) {
        Add-CheckResult -Status 'WARN' -Category 'ServiceLog' -Message "Observed $($warnMatches.Count) transient 429/503/timeout line(s) in log."
    }

    if ($etwConfirmed) {
        Add-CheckResult -Status 'PASS' -Category 'ServiceLog' -Message "Log confirms '[ETW] Real-time Kernel ETW Session active'."
    } else {
        Add-CheckResult -Status 'WARN' -Category 'ServiceLog' -Message "Did not see '[ETW] Real-time Kernel ETW Session active' in recent log tail (may have rotated earlier)."
    }
}

function Parse-TelemetryRecords {
    param([string]$RawText)

    $trimmed = $RawText.Trim()
    if (-not $trimmed) { return @() }

    if ($trimmed.StartsWith('[')) {
        $parsed = $trimmed | ConvertFrom-Json
        return @($parsed)
    }

    if ($trimmed.StartsWith('{')) {
        try {
            $single = $trimmed | ConvertFrom-Json
            if ($null -ne $single) {
                return @($single)
            }
        } catch {
            # Fall through to NDJSON line-by-line parsing when multiple JSON objects are newline-delimited.
        }
    }

    $items = [System.Collections.Generic.List[object]]::new()
    $lines = @($trimmed -split "\r?\n" | Where-Object { $_.Trim().Length -gt 0 })
    if ($lines.Count -eq 1) {
        $items.Add(($lines[0] | ConvertFrom-Json))
        return $items.ToArray()
    }

    foreach ($line in $lines) {
        $items.Add(($line | ConvertFrom-Json))
    }
    return $items.ToArray()
}

function Get-RecordTimestampText {
    param([object]$Object)
    if ($null -eq $Object) { return $null }
    foreach ($tsKey in @('collected_at', 'event_time', 'received_at', 'timestamp')) {
        if (Test-HasProperty $Object $tsKey) {
            $val = Get-PropertyValue $Object $tsKey
            if ($null -ne $val -and -not [string]::IsNullOrWhiteSpace([string]$val)) {
                return [string]$val
            }
        }
    }
    return $null
}

function Resolve-CollectorName {
    param(
        [object]$Item,
        [switch]$IncludeEventType
    )
    if ($null -eq $Item) { return $null }
    $keys = if ($IncludeEventType) {
        @('collector', 'collector_name', 'name', 'event_type')
    } else {
        @('collector', 'collector_name', 'name')
    }
    foreach ($key in $keys) {
        if (Test-HasProperty $Item $key) {
            $val = [string](Get-PropertyValue $Item $key)
            if (-not [string]::IsNullOrWhiteSpace($val)) {
                return $val
            }
        }
    }
    return $null
}

function Resolve-CollectorPayload {
    param([object]$Item)
    if ($null -eq $Item) { return $null }
    $payloadObj = $Item
    $matchedKey = $false
    foreach ($pKey in @('payload', 'payload_json', 'metrics')) {
        if (Test-HasProperty $Item $pKey) {
            $candidate = Get-PropertyValue $Item $pKey
            if ($null -ne $candidate -or -not $matchedKey) {
                $payloadObj = $candidate
                $matchedKey = $true
            }
            if ($null -ne $candidate) {
                break
            }
        }
    }
    if ($payloadObj -is [string] -and -not [string]::IsNullOrWhiteSpace($payloadObj)) {
        $payloadObj = $payloadObj | ConvertFrom-Json
    }
    return $payloadObj
}

function Add-CollectorCollectionEntries {
    param(
        [object]$Collection,
        [System.Collections.Generic.List[pscustomobject]]$TargetList,
        [string]$FallbackTimestamp
    )
    if ($null -eq $Collection) { return }

    if (Test-IsEnumerableCollection $Collection) {
        foreach ($item in @($Collection)) {
            if ($null -eq $item) { continue }
            if ($item -is [string] -and -not [string]::IsNullOrWhiteSpace($item)) {
                $item = $item | ConvertFrom-Json
            }
            $cName = Resolve-CollectorName -Item $item -IncludeEventType
            if (-not $cName) { continue }
            $payloadObj = Resolve-CollectorPayload -Item $item
            $ts = Get-RecordTimestampText $item
            if (-not $ts) { $ts = Get-RecordTimestampText $payloadObj }
            if (-not $ts) { $ts = $FallbackTimestamp }
            $TargetList.Add([pscustomobject]@{
                Collector   = $cName
                Payload     = $payloadObj
                CollectedAt = $ts
            })
        }
        return
    }

    if ($Collection -is [System.Collections.IDictionary]) {
        foreach ($key in $Collection.Keys) {
            $pVal = $Collection[$key]
            if ($pVal -is [string] -and -not [string]::IsNullOrWhiteSpace($pVal)) {
                $pVal = $pVal | ConvertFrom-Json
            }
            $payloadObj = Resolve-CollectorPayload -Item $pVal
            $ts = Get-RecordTimestampText $pVal
            if (-not $ts) { $ts = Get-RecordTimestampText $payloadObj }
            if (-not $ts) { $ts = $FallbackTimestamp }
            $TargetList.Add([pscustomobject]@{
                Collector   = [string]$key
                Payload     = $payloadObj
                CollectedAt = $ts
            })
        }
        return
    }

    if ($Collection -is [string] -or $Collection -is [ValueType]) { return }

    foreach ($prop in $Collection.PSObject.Properties) {
        $pVal = $prop.Value
        if ($pVal -is [string] -and -not [string]::IsNullOrWhiteSpace($pVal)) {
            $pVal = $pVal | ConvertFrom-Json
        }
        $payloadObj = Resolve-CollectorPayload -Item $pVal
        $ts = Get-RecordTimestampText $pVal
        if (-not $ts) { $ts = Get-RecordTimestampText $payloadObj }
        if (-not $ts) { $ts = $FallbackTimestamp }
        $TargetList.Add([pscustomobject]@{
            Collector   = [string]$prop.Name
            Payload     = $payloadObj
            CollectedAt = $ts
        })
    }
}

function Extract-CollectorEntries {
    param([object[]]$Records)

    $entries = [System.Collections.Generic.List[pscustomobject]]::new()

    foreach ($rec in $Records) {
        if ($null -eq $rec) { continue }
        $recTs = Get-RecordTimestampText $rec

        # Case 1: /api/v1/export/logs.json -> { collector / collector_name / event_type, payload / payload_json / metrics }
        $colName = Resolve-CollectorName -Item $rec -IncludeEventType
        if ($colName -and ((Test-HasProperty $rec 'payload') -or (Test-HasProperty $rec 'payload_json') -or (Test-HasProperty $rec 'metrics'))) {
            $payload = Resolve-CollectorPayload -Item $rec
            $entryTs = if ($recTs) { $recTs } else { Get-RecordTimestampText $payload }
            $entries.Add([pscustomobject]@{
                Collector   = $colName
                Payload     = $payload
                CollectedAt = $entryTs
            })
            continue
        }

        # Case 2: /api/v1/export/training-dataset.json -> { raw_logs: { collectors: [...] / {...}, events: [...] } } or single collector
        if (Test-HasProperty $rec 'raw_logs') {
            $rawLogs = Get-PropertyValue $rec 'raw_logs'
            if ($rawLogs -is [string] -and -not [string]::IsNullOrWhiteSpace($rawLogs)) {
                $rawLogs = $rawLogs | ConvertFrom-Json
            }
            if ($null -ne $rawLogs) {
                $rawTs = Get-RecordTimestampText $rawLogs
                if (-not $rawTs) { $rawTs = $recTs }
                $handledRaw = $false

                if (Test-HasProperty $rawLogs 'collectors') {
                    $cols = Get-PropertyValue $rawLogs 'collectors'
                    Add-CollectorCollectionEntries -Collection $cols -TargetList $entries -FallbackTimestamp $rawTs
                    $handledRaw = $true
                }
                if (Test-HasProperty $rawLogs 'events') {
                    $evs = Get-PropertyValue $rawLogs 'events'
                    Add-CollectorCollectionEntries -Collection $evs -TargetList $entries -FallbackTimestamp $rawTs
                    $handledRaw = $true
                }
                if ($handledRaw) { continue }

                $rawColName = Resolve-CollectorName -Item $rawLogs -IncludeEventType
                if ($rawColName) {
                    $pObj = Resolve-CollectorPayload -Item $rawLogs
                    $entries.Add([pscustomobject]@{
                        Collector   = $rawColName
                        Payload     = $pObj
                        CollectedAt = $rawTs
                    })
                    continue
                }
            }
        }

        # Case 3: Direct TelemetryPayload ({ collectors: [...] / {...} }) or TelemetryBatch ({ events: [...] })
        $handledDirect = $false
        if (Test-HasProperty $rec 'collectors') {
            $cols = Get-PropertyValue $rec 'collectors'
            Add-CollectorCollectionEntries -Collection $cols -TargetList $entries -FallbackTimestamp $recTs
            $handledDirect = $true
        }
        if (Test-HasProperty $rec 'events') {
            $evs = Get-PropertyValue $rec 'events'
            Add-CollectorCollectionEntries -Collection $evs -TargetList $entries -FallbackTimestamp $recTs
            $handledDirect = $true
        }
        if ($handledDirect) { continue }

        # Case 4: Flat collector record directly containing schema v2 fields
        if ($colName) {
            $entries.Add([pscustomobject]@{
                Collector   = $colName
                Payload     = $rec
                CollectedAt = $recTs
            })
        }
    }

    return $entries.ToArray()
}

function Assert-SchemaV2Envelope {
    param(
        [string]$CollectorName,
        [object]$Payload,
        [string]$ExpectedVersion
    )

    $errors = [System.Collections.Generic.List[string]]::new()

    if (-not (Test-HasProperty $Payload 'record_username')) {
        $errors.Add('missing record_username')
    } else {
        $u = Get-PropertyValue $Payload 'record_username'
        if ([string]::IsNullOrWhiteSpace([string]$u)) {
            $errors.Add('empty record_username')
        }
    }

    if (-not (Test-HasProperty $Payload 'record_session_id')) {
        $errors.Add('missing record_session_id key (must be integer or explicit null)')
    } else {
        $sid = Get-PropertyValue $Payload 'record_session_id'
        if ($null -ne $sid -and (-not (Test-IsWholeNumber $sid) -or [long]$sid -lt 0)) {
            $errors.Add("invalid record_session_id '$sid' (expected non-negative integer or null)")
        }
    }

    if (-not (Test-HasProperty $Payload 'record_seq')) {
        $errors.Add('missing record_seq')
    } else {
        $seq = Get-PropertyValue $Payload 'record_seq'
        if (-not (Test-IsWholeNumber $seq) -or [long]$seq -lt 0) {
            $errors.Add("invalid record_seq '$seq'")
        }
    }

    if (-not (Test-HasProperty $Payload 'record_schema_version')) {
        $errors.Add('missing record_schema_version')
    } else {
        $sv = Get-PropertyValue $Payload 'record_schema_version'
        if (-not (Test-IsWholeNumber $sv) -or [long]$sv -ne 2) {
            $errors.Add("record_schema_version is '$sv' (expected 2)")
        }
    }

    if (-not (Test-HasProperty $Payload 'agent_version')) {
        $errors.Add('missing agent_version')
    } else {
        $av = [string](Get-PropertyValue $Payload 'agent_version')
        if ($av -ne $ExpectedVersion) {
            $errors.Add("agent_version is '$av' (expected dynamic '$ExpectedVersion')")
        }
    }

    if ($errors.Count -gt 0) {
        Add-CheckResult -Status 'FAIL' -Category 'SchemaV2' -Message "${CollectorName} envelope check failed: $($errors -join '; ')"
        return $false
    }
    return $true
}

function Get-ChronologicalCollectorSamples {
    param([System.Collections.Generic.List[object]]$Samples)

    $sortable = [System.Collections.Generic.List[pscustomobject]]::new()
    foreach ($s in $Samples) {
        $dto = [System.DateTimeOffset]::MinValue
        $hasTs = $false
        if (-not [string]::IsNullOrWhiteSpace([string]$s.CollectedAt)) {
            $hasTs = [System.DateTimeOffset]::TryParse(
                [string]$s.CollectedAt,
                [System.Globalization.CultureInfo]::InvariantCulture,
                [System.Globalization.DateTimeStyles]::AssumeUniversal,
                [ref]$dto
            )
        }

        $seqVal = [long]0
        $hasSeq = $false
        if (Test-HasProperty $s.Payload 'record_seq') {
            $rawSeq = Get-PropertyValue $s.Payload 'record_seq'
            if (Test-IsWholeNumber $rawSeq) {
                $hasSeq = $true
                $seqVal = [long]$rawSeq
            }
        }

        $sortable.Add([pscustomobject]@{
            Entry      = $s
            HasTs      = $hasTs
            TsUtcTicks = if ($hasTs) { $dto.UtcTicks } else { [long]0 }
            HasSeq     = $hasSeq
            SeqVal     = $seqVal
            OrderIndex = [int]$s.OrderIndex
        })
    }

    $sortable | Sort-Object -Property @(
        @{ Expression = 'HasTs'; Descending = $false },
        @{ Expression = 'TsUtcTicks'; Descending = $false },
        @{ Expression = 'HasSeq'; Descending = $false },
        @{ Expression = 'SeqVal'; Descending = $false },
        @{ Expression = 'OrderIndex'; Descending = $false }
    ) | ForEach-Object { $_.Entry }
}

function Test-SchemaV2Telemetry {
    param(
        [string]$RawText,
        [string]$ExpectedVersion,
        [string]$SourceLabel
    )

    $records = @(Parse-TelemetryRecords -RawText $RawText)
    if ($records.Count -eq 0) {
        Add-CheckResult -Status 'FAIL' -Category 'SchemaV2' -Message "No telemetry records found in $SourceLabel."
        return
    }

    $entries = @(Extract-CollectorEntries -Records $records)
    if ($entries.Count -eq 0) {
        Add-CheckResult -Status 'FAIL' -Category 'SchemaV2' -Message "Could not extract any collector entries from $($records.Count) record(s) in $SourceLabel."
        return
    }

    Add-CheckResult -Status 'INFO' -Category 'SchemaV2' -Message "Parsed $($entries.Count) collector entry/entries from $SourceLabel (expected agent_version=$ExpectedVersion)."

    $byCollector = @{}
    $envelopePass = 0
    $envelopeFail = 0
    $entryIdx = 0
    foreach ($entry in $entries) {
        if (-not $byCollector.ContainsKey($entry.Collector)) {
            $byCollector[$entry.Collector] = [System.Collections.Generic.List[object]]::new()
        }
        $byCollector[$entry.Collector].Add([pscustomobject]@{
            Collector   = $entry.Collector
            Payload     = $entry.Payload
            CollectedAt = $entry.CollectedAt
            OrderIndex  = $entryIdx
        })
        $entryIdx++

        if (Assert-SchemaV2Envelope -CollectorName $entry.Collector -Payload $entry.Payload -ExpectedVersion $ExpectedVersion) {
            $envelopePass++
        } else {
            $envelopeFail++
        }
    }

    if ($envelopeFail -eq 0) {
        Add-CheckResult -Status 'PASS' -Category 'SchemaV2' -Message "All $envelopePass inspected collector record(s) passed Schema v2 envelope assertions (record_username, record_session_id, record_seq, record_schema_version=2, agent_version=$ExpectedVersion)."
    }

    $wsSamples = [System.Collections.Generic.List[object]]::new()
    if ($byCollector.ContainsKey('window-summary')) {
        foreach ($s in $byCollector['window-summary']) { $wsSamples.Add($s) }
    }
    if ($byCollector.ContainsKey('WindowSummary')) {
        foreach ($s in $byCollector['WindowSummary']) { $wsSamples.Add($s) }
    }
    $hasStrictWindowSummary = $wsSamples.Count -gt 0
    $hasValidWindowSummary = $false
    if ($hasStrictWindowSummary) {
        $orderedWs = @(Get-ChronologicalCollectorSamples -Samples $wsSamples)
        $wsLatest = $orderedWs[-1].Payload
        $wsId = if (Test-HasProperty $wsLatest 'window_id') { [string](Get-PropertyValue $wsLatest 'window_id') } else { '' }
        $hasValidWindowSummary = (-not [string]::IsNullOrWhiteSpace($wsId)) -and (
            (Test-HasProperty $wsLatest 'counters') -or
            (Test-HasProperty $wsLatest 'collectors_observed') -or
            (Test-HasProperty $wsLatest 'window_start_utc') -or
            (Test-HasProperty $wsLatest 'source_health')
        )
        if ($hasValidWindowSummary) {
            Add-CheckResult -Status 'INFO' -Category 'SchemaV2' -Message "Observed valid 'window-summary' batch (window_id=$wsId; expected under egress_profile='strict' and for non-event collectors such as usn-monitor under egress_profile='default')."
        } else {
            Add-CheckResult -Status 'FAIL' -Category 'Collector:window-summary' -Message "Observed 'window-summary' record but missing required window-summary fields (window_id plus counters/collectors_observed/window_start_utc/source_health)."
        }
    }

    $targetCollectors = @('usn-monitor', 'dns-monitor', 'email-monitor', 'network', 'devices', 'logon')
    foreach ($target in $targetCollectors) {
        if (-not $byCollector.ContainsKey($target)) {
            if ($hasValidWindowSummary) {
                $scopeLabel = if ($ValidateFixturePath) { 'fixture' } else { 'live export' }
                Add-CheckResult -Status 'WARN' -Category "Collector:$target" -Message "Individual '$target' records absent in $scopeLabel (covered via valid 'window-summary', as expected for non-event collectors such as usn-monitor under egress_profile='default' or under egress_profile='strict')."
            } else {
                Add-CheckResult -Status 'FAIL' -Category "Collector:$target" -Message "Required Step 3 collector '$target' missing from $SourceLabel."
            }
            continue
        }

        $orderedSamples = @(Get-ChronologicalCollectorSamples -Samples $byCollector[$target])
        $payloadSamples = @($orderedSamples | ForEach-Object { $_.Payload })
        $latest = $orderedSamples[-1].Payload

        switch ($target) {
            'usn-monitor' {
                $ok = (Test-HasProperty $latest 'usn_records_captured') -and (
                    (Test-HasProperty $latest 'partial_interval_file_deletes') -or
                    (Test-HasProperty $latest 'daily_file_deletes_utc') -or
                    (Test-HasProperty $latest 'file_delete_count')
                )
                if ($ok) {
                    Add-CheckResult -Status 'PASS' -Category 'Collector:usn-monitor' -Message "Verified usn-monitor fields (usn_records_captured=$(Get-PropertyValue $latest 'usn_records_captured'))."
                } else {
                    Add-CheckResult -Status 'FAIL' -Category 'Collector:usn-monitor' -Message "Missing required usn-monitor fields (usn_records_captured / delete metrics)."
                }
            }
            'dns-monitor' {
                $etwActive = (Test-HasProperty $latest 'etw_realtime_active') -and ([bool](Get-PropertyValue $latest 'etw_realtime_active') -eq $true)
                $hasCore = (Test-HasProperty $latest 'total_queries_captured') -and (Test-HasProperty $latest 'channel') -and $etwActive
                $hasWindowKeys = (Test-HasProperty $latest 'etw_dns_events_seen_window') -and (Test-HasProperty $latest 'etw_dns_events_unparsed_window')
                $latestSeen = if (Test-HasProperty $latest 'etw_dns_events_seen_window') { Get-PropertyValue $latest 'etw_dns_events_seen_window' } else { $null }
                $latestWindowValid = ($null -eq $latestSeen) -or ((Test-IsNumeric $latestSeen) -and ([double]$latestSeen -ge 0))
                $numericWindowSamples = @($payloadSamples | Where-Object {
                    if (Test-HasProperty $_ 'etw_dns_events_seen_window') {
                        $v = Get-PropertyValue $_ 'etw_dns_events_seen_window'
                        (Test-IsNumeric $v) -and ([double]$v -ge 0)
                    } else {
                        $false
                    }
                })
                $nullWindowSamples = @($payloadSamples | Where-Object {
                    (Test-HasProperty $_ 'etw_dns_events_seen_window') -and ($null -eq (Get-PropertyValue $_ 'etw_dns_events_seen_window'))
                })
                if ($hasCore -and $hasWindowKeys -and $latestWindowValid) {
                    $detail = if ($numericWindowSamples.Count -gt 0) {
                        "steady-state numeric etw_dns_events_seen_window observed ($($numericWindowSamples.Count) sample(s); first-sample null=$($nullWindowSamples.Count))"
                    } else {
                        "first-sample etw_dns_events_seen_window=null observed (awaiting 2nd poll for numeric delta)"
                    }
                    Add-CheckResult -Status 'PASS' -Category 'Collector:dns-monitor' -Message "Verified dns-monitor fields ($detail)."
                } else {
                    Add-CheckResult -Status 'FAIL' -Category 'Collector:dns-monitor' -Message "Missing or inactive dns-monitor fields (require total_queries_captured, channel, etw_realtime_active=true, etw_dns_events_seen_window, etw_dns_events_unparsed_window)."
                }
            }
            'email-monitor' {
                $hasCore = (Test-HasProperty $latest 'email_clients_installed') -and (Test-HasProperty $latest 'coverage_status') -and (Test-HasProperty $latest 'outbound_monitoring_status') -and (Test-HasProperty $latest 'mail_network')
                if (-not $hasCore) {
                    Add-CheckResult -Status 'FAIL' -Category 'Collector:email-monitor' -Message "Missing required email-monitor fields (email_clients_installed, coverage_status, outbound_monitoring_status, mail_network)."
                } else {
                    $outStatus = [string](Get-PropertyValue $latest 'outbound_monitoring_status')
                    if ($outStatus -eq 'available') {
                        if ((Test-HasProperty $latest 'outbound_attachment_count') -and (Test-IsNumeric (Get-PropertyValue $latest 'outbound_attachment_count'))) {
                            Add-CheckResult -Status 'PASS' -Category 'Collector:email-monitor' -Message "Verified email-monitor with mail_audit.jsonl active (outbound_attachment_count=$(Get-PropertyValue $latest 'outbound_attachment_count'))."
                        } else {
                            Add-CheckResult -Status 'FAIL' -Category 'Collector:email-monitor' -Message "outbound_monitoring_status is 'available' but outbound_attachment_count is missing or non-numeric."
                        }
                    } else {
                        Add-CheckResult -Status 'PASS' -Category 'Collector:email-monitor' -Message "Verified email-monitor (outbound_monitoring_status='$outStatus'; outbound_attachment_count cleanly omitted without mail_audit.jsonl)."
                    }
                }
            }
            'network' {
                $ok = (Test-HasProperty $latest 'active_connections_count') -and
                      (Test-HasProperty $latest 'ending_active_connections') -and
                      (Test-HasProperty $latest 'connections_opened') -and
                      (Test-HasProperty $latest 'connections_closed') -and
                      (Test-HasProperty $latest 'rx_bytes_delta') -and
                      (Test-HasProperty $latest 'tx_bytes_delta')
                if ($ok) {
                    Add-CheckResult -Status 'PASS' -Category 'Collector:network' -Message "Verified network fields (active_connections_count=$(Get-PropertyValue $latest 'active_connections_count'))."
                } else {
                    Add-CheckResult -Status 'FAIL' -Category 'Collector:network' -Message "Missing required network fields (active_connections_count, ending_active_connections, connections_opened, connections_closed, rx_bytes_delta, tx_bytes_delta)."
                }
            }
            'devices' {
                $hasDeviceListOrEvents = (Test-HasProperty $latest 'present_devices') -or (Test-HasProperty $latest 'events')
                $ok = (Test-HasProperty $latest 'usb_devices_count') -and
                      (Test-HasProperty $latest 'usb_connect_count') -and
                      (Test-HasProperty $latest 'usb_disconnect_count') -and
                      $hasDeviceListOrEvents -and
                      (Test-HasProperty $latest 'ending_connected')
                if ($ok) {
                    Add-CheckResult -Status 'PASS' -Category 'Collector:devices' -Message "Verified devices fields (usb_devices_count=$(Get-PropertyValue $latest 'usb_devices_count'), usb_connect_count=$(Get-PropertyValue $latest 'usb_connect_count'))."
                } else {
                    Add-CheckResult -Status 'FAIL' -Category 'Collector:devices' -Message "Missing required devices fields (usb_devices_count, usb_connect_count, usb_disconnect_count, present_devices|events, ending_connected)."
                }
            }
            'logon' {
                $hasCore = (Test-HasProperty $latest 'concurrent_sessions') -and
                           (Test-HasProperty $latest 'active_sessions') -and
                           (Test-HasProperty $latest 'interactive_duration_seconds')
                $durVal = if ($hasCore) { Get-PropertyValue $latest 'interactive_duration_seconds' } else { $null }
                if ($hasCore -and (Test-IsNumeric $durVal) -and ([double]$durVal -ge 0)) {
                    Add-CheckResult -Status 'PASS' -Category 'Collector:logon' -Message "Verified logon fields (concurrent_sessions=$(Get-PropertyValue $latest 'concurrent_sessions'), interactive_duration_seconds=$durVal)."
                } else {
                    Add-CheckResult -Status 'FAIL' -Category 'Collector:logon' -Message "Missing or invalid logon fields (concurrent_sessions, active_sessions, interactive_duration_seconds)."
                }
            }
        }
    }

    if ($byCollector.ContainsKey('print-monitor')) {
        $orderedPm = @(Get-ChronologicalCollectorSamples -Samples $byCollector['print-monitor'])
        $pm = $orderedPm[-1].Payload
        if ((Test-HasProperty $pm 'printers_installed') -and (Test-HasProperty $pm 'print_jobs_status')) {
            Add-CheckResult -Status 'PASS' -Category 'Collector:print-monitor' -Message "Verified optional print-monitor fields (print_jobs_status=$(Get-PropertyValue $pm 'print_jobs_status'))."
        } else {
            Add-CheckResult -Status 'WARN' -Category 'Collector:print-monitor' -Message "print-monitor present but missing printers_installed or print_jobs_status."
        }
    } else {
        Add-CheckResult -Status 'INFO' -Category 'Collector:print-monitor' -Message "Optional print-monitor not present in this sample (verify manually if PrintService/Operational is enabled)."
    }
}

# ---------------------------------------------------------------------------
# Entry Point & Duration Gate
# ---------------------------------------------------------------------------
if ($DurationMinutes -lt 60 -and -not $AllowShortSmoke) {
    throw "Refusing to run soak verification with DurationMinutes=$DurationMinutes (< 60 minutes). Step 3 requires >= 1 hour real-PC soak; pass -AllowShortSmoke explicitly for short smoke or dry-run validation."
}

$serviceExe = Join-Path $InstallDir 'insiedr-service.exe'
$updaterExe = Join-Path $InstallDir 'insiedr-updater.exe'
$expectedVersion = Resolve-ExpectedAgentVersion -ServiceExePath $serviceExe -IsDryRun:([bool]$DryRun)
Add-CheckResult -Status 'INFO' -Category 'Version' -Message "Resolved expected agent version dynamically: $expectedVersion"

$metricsSummary = [ordered]@{
    agent_id             = $AgentId
    expected_version     = $expectedVersion
    duration_minutes     = $DurationMinutes
    dry_run              = [bool]$DryRun
    allow_short_smoke    = [bool]$AllowShortSmoke
    initial_pid          = $null
    crash_restarts       = 0
    avg_cpu_pct          = $null
    peak_memory_mb       = $null
    initial_queue_depth  = $null
    final_queue_depth    = $null
    max_quarantined      = $null
    dpapi_sealed_at_end  = $null
}

if (-not $DryRun) {
    # 1. Service & SCM Recovery
    $svc = Get-Service -Name 'InsiEDR' -ErrorAction SilentlyContinue
    if (-not $svc -or $svc.Status -ne 'Running') {
        throw "InsiEDR service is not Running (status: $($svc.Status))."
    }
    $wmiSvc = Get-CimInstance -ClassName Win32_Service -Filter "Name='InsiEDR'"
    if ($wmiSvc.StartMode -ne 'Auto') {
        Add-CheckResult -Status 'FAIL' -Category 'Service' -Message "InsiEDR StartMode is '$($wmiSvc.StartMode)' (expected 'Auto')."
    } else {
        Add-CheckResult -Status 'PASS' -Category 'Service' -Message "InsiEDR service is Running with StartMode=Auto (PID $($wmiSvc.ProcessId))."
    }

    $qfailure = (& sc.exe qfailure InsiEDR 2>&1) -join "`n"
    if ($qfailure -match 'RESTART') {
        Add-CheckResult -Status 'PASS' -Category 'Service' -Message 'SCM crash recovery (RESTART) configured.'
    } else {
        Add-CheckResult -Status 'FAIL' -Category 'Service' -Message 'SCM crash recovery RESTART action missing.'
    }

    # 2. Updater IPC + Version Check
    $checkOut = & $updaterExe --check-service --service-name InsiEDR --expected-version $expectedVersion --timeout-secs 30 2>&1
    $checkText = ($checkOut | Out-String).Trim()
    if ($LASTEXITCODE -eq 0 -and $checkText -match 'etw_active=true' -and $checkText -match [regex]::Escape("version=$expectedVersion")) {
        Add-CheckResult -Status 'PASS' -Category 'UpdaterIPC' -Message "insiedr-updater --check-service passed: $checkText"
    } else {
        Add-CheckResult -Status 'FAIL' -Category 'UpdaterIPC' -Message "insiedr-updater --check-service failed (exit=$LASTEXITCODE): $checkText"
    }

    # 3. Broker Scheduled Task, AMSI CLSID & Named Pipe
    $brokerTask = Get-ScheduledTask -TaskName 'InsiEDR-Broker' -ErrorAction SilentlyContinue
    if ($brokerTask) {
        Add-CheckResult -Status 'PASS' -Category 'Broker' -Message "Scheduled task 'InsiEDR-Broker' registered (State=$($brokerTask.State))."
    } else {
        Add-CheckResult -Status 'FAIL' -Category 'Broker' -Message "Scheduled task 'InsiEDR-Broker' is missing."
    }

    $amsiGuid = '{4D8B41D8-927A-45C6-A6F7-4A47E53B0B2E}'
    $amsiProviderExists = Test-Path -LiteralPath "Registry::HKLM\SOFTWARE\Microsoft\AMSI\Providers\$amsiGuid"
    $amsiClsidExists = Test-Path -LiteralPath "Registry::HKLM\SOFTWARE\Classes\CLSID\$amsiGuid"
    if ($amsiProviderExists -and $amsiClsidExists) {
        Add-CheckResult -Status 'PASS' -Category 'AMSI' -Message "AMSI provider CLSID $amsiGuid registered in HKLM."
    } else {
        Add-CheckResult -Status 'FAIL' -Category 'AMSI' -Message "AMSI provider CLSID $amsiGuid registration incomplete (Provider=$amsiProviderExists, CLSID=$amsiClsidExists)."
    }

    if ([System.IO.Directory]::GetFiles('\\.\pipe\') -contains '\\.\pipe\InsiEDR-Telemetry-IPC') {
        Add-CheckResult -Status 'PASS' -Category 'IPC' -Message 'Named pipe \\.\pipe\InsiEDR-Telemetry-IPC is active.'
    } else {
        Add-CheckResult -Status 'FAIL' -Category 'IPC' -Message 'Named pipe \\.\pipe\InsiEDR-Telemetry-IPC not found.'
    }

    # 4. Initial Diagnostics & DPAPI check
    $initDiag = Get-UpdaterDiagnostics -UpdaterExePath $updaterExe
    if ($initDiag.etw_health.etw_active -and $initDiag.etw_health.dns_client_etw_active -and $initDiag.etw_health.kernel_process_etw_active -and $initDiag.etw_health.kernel_file_etw_active) {
        Add-CheckResult -Status 'PASS' -Category 'Diagnostics' -Message 'Initial ETW health flags all true (kernel_process, kernel_file, dns_client).'
    } else {
        Add-CheckResult -Status 'FAIL' -Category 'Diagnostics' -Message "One or more ETW health flags false: $($initDiag.etw_health | ConvertTo-Json -Compress)"
    }

    if (-not $initDiag.config_redacted.aes_key_configured) {
        Add-CheckResult -Status 'FAIL' -Category 'Diagnostics' -Message 'config_redacted.aes_key_configured is false.'
    } else {
        Add-CheckResult -Status 'PASS' -Category 'Diagnostics' -Message 'config_redacted.aes_key_configured is true.'
    }

    $metricsSummary.initial_queue_depth = [long]$initDiag.spool_stats.queue_depth
    $metricsSummary.max_quarantined = [long]$initDiag.spool_stats.quarantined_count
    if ($metricsSummary.max_quarantined -gt 0) {
        Add-CheckResult -Status 'FAIL' -Category 'Spool' -Message "Initial quarantined_count is $($metricsSummary.max_quarantined) (expected 0)."
    }

    # Initial check warns if still inside CONFIG_SEAL_DELAY (600s); post-soak enforces sealing after >= 11m / 60m soak.
    [void](Test-DpapiConfigSealing -ConfigDir $DataDir -RequireSealed:$false)

    # 5. Soak Sampling Loop
    $initialPid = [int]$wmiSvc.ProcessId
    $metricsSummary.initial_pid = $initialPid
    $proc = Get-Process -Id $initialPid -ErrorAction Stop
    $startCpu = $proc.TotalProcessorTime
    $soakStart = Get-Date
    $soakEnd = $soakStart.AddMinutes($DurationMinutes)
    $cores = [Environment]::ProcessorCount
    $peakMemMb = [Math]::Round($proc.WorkingSet64 / 1MB, 2)
    $prevQueueDepth = $metricsSummary.initial_queue_depth
    $monotonicQueueGrowth = 0

    Add-CheckResult -Status 'INFO' -Category 'Soak' -Message "Starting $DurationMinutes-minute soak loop (interval=${SampleIntervalSeconds}s, PID=$initialPid)..."

    while ((Get-Date) -lt $soakEnd) {
        $remaining = ($soakEnd - (Get-Date)).TotalSeconds
        if ($remaining -le 0) { break }
        Start-Sleep -Seconds ([Math]::Min($SampleIntervalSeconds, [Math]::Ceiling($remaining)))

        $curWmi = Get-CimInstance -ClassName Win32_Service -Filter "Name='InsiEDR'"
        if (-not $curWmi -or $curWmi.State -ne 'Running') {
            Add-CheckResult -Status 'FAIL' -Category 'Soak' -Message "Service stopped running during soak (State=$($curWmi.State))."
            break
        }
        if ([int]$curWmi.ProcessId -ne $initialPid) {
            $metricsSummary.crash_restarts++
            Add-CheckResult -Status 'FAIL' -Category 'Soak' -Message "InsiEDR PID changed during soak ($initialPid -> $($curWmi.ProcessId)); crash/restart detected."
            $initialPid = [int]$curWmi.ProcessId
            $proc = Get-Process -Id $initialPid -ErrorAction SilentlyContinue
            if ($proc) { $startCpu = $proc.TotalProcessorTime }
        } else {
            $proc.Refresh()
            $memMb = [Math]::Round($proc.WorkingSet64 / 1MB, 2)
            if ($memMb -gt $peakMemMb) { $peakMemMb = $memMb }
        }

        $diag = Get-UpdaterDiagnostics -UpdaterExePath $updaterExe
        $qDepth = [long]$diag.spool_stats.queue_depth
        $qCount = [long]$diag.spool_stats.quarantined_count
        if ($qCount -gt $metricsSummary.max_quarantined) {
            $metricsSummary.max_quarantined = $qCount
            Add-CheckResult -Status 'FAIL' -Category 'Spool' -Message "quarantined_count increased to $qCount during soak."
        }
        if ($qDepth -gt $prevQueueDepth) { $monotonicQueueGrowth++ } else { $monotonicQueueGrowth = 0 }
        $prevQueueDepth = $qDepth
        $metricsSummary.final_queue_depth = $qDepth
    }

    $elapsedSecs = [Math]::Max(1.0, ((Get-Date) - $soakStart).TotalSeconds)
    $proc.Refresh()
    $avgCpuPct = [Math]::Round(100.0 * ($proc.TotalProcessorTime - $startCpu).TotalSeconds / $elapsedSecs / $cores, 2)
    $metricsSummary.avg_cpu_pct = $avgCpuPct
    $metricsSummary.peak_memory_mb = $peakMemMb

    if ($metricsSummary.crash_restarts -eq 0) {
        Add-CheckResult -Status 'PASS' -Category 'Soak' -Message "Zero crash/restart events over $([Math]::Round($elapsedSecs / 60, 1)) minutes (PID remained $initialPid)."
    }

    if ($avgCpuPct -le $MaxAvgCpuPct) {
        Add-CheckResult -Status 'PASS' -Category 'Resource' -Message "Average CPU ${avgCpuPct}% <= limit ${MaxAvgCpuPct}% ($cores logical cores)."
    } else {
        Add-CheckResult -Status 'FAIL' -Category 'Resource' -Message "Average CPU ${avgCpuPct}% exceeded limit ${MaxAvgCpuPct}%."
    }

    if ($peakMemMb -le $MaxPeakMemoryMb) {
        if ($peakMemMb -gt 100.0) {
            Add-CheckResult -Status 'WARN' -Category 'Resource' -Message "Peak memory ${peakMemMb} MB exceeded 100 MB warning threshold (still within hard limit ${MaxPeakMemoryMb} MB)."
        } else {
            Add-CheckResult -Status 'PASS' -Category 'Resource' -Message "Peak memory ${peakMemMb} MB <= 100 MB target."
        }
    } else {
        Add-CheckResult -Status 'FAIL' -Category 'Resource' -Message "Peak memory ${peakMemMb} MB exceeded limit ${MaxPeakMemoryMb} MB."
    }

    if ($ServerUrl -and $monotonicQueueGrowth -ge 5 -and $metricsSummary.final_queue_depth -gt 0) {
        Add-CheckResult -Status 'WARN' -Category 'Spool' -Message "Spool queue_depth grew across $monotonicQueueGrowth consecutive samples (final=$($metricsSummary.final_queue_depth))."
    } elseif ($metricsSummary.max_quarantined -eq 0) {
        Add-CheckResult -Status 'PASS' -Category 'Spool' -Message "Spool healthy: quarantined_count=0, final queue_depth=$($metricsSummary.final_queue_depth)."
    }

    # 6. Post-soak DPAPI Sealing (must be sealed after >= 10 minutes) & Log Health
    $requireSealedNow = ($elapsedSecs -ge 660) -or ($DurationMinutes -ge 60)
    $metricsSummary.dpapi_sealed_at_end = Test-DpapiConfigSealing -ConfigDir $DataDir -RequireSealed:$requireSealedNow
    Test-ServiceLogHealth -LogPath (Join-Path $DataDir 'logs\insiedr-service.log')
} else {
    Add-CheckResult -Status 'INFO' -Category 'DryRun' -Message 'Live service, DPAPI, and soak sampling skipped because -DryRun was specified.'
}

# ---------------------------------------------------------------------------
# Server Connectivity & Live Export Verification
# ---------------------------------------------------------------------------
if ($ServerUrl -and -not $DryRun) {
    $baseUrl = $ServerUrl.TrimEnd('/')
    $liveResp = Invoke-RestMethod -Uri "$baseUrl/api/health/live" -Method Get -TimeoutSec 15
    if ($liveResp.ok -eq $true) {
        Add-CheckResult -Status 'PASS' -Category 'Server' -Message "$baseUrl/api/health/live returned ok=true."
    } else {
        Add-CheckResult -Status 'FAIL' -Category 'Server' -Message "$baseUrl/api/health/live unexpected response."
    }

    $readyResp = Invoke-RestMethod -Uri "$baseUrl/api/health/ready" -Method Get -TimeoutSec 15
    if ($readyResp.ok -eq $true) {
        Add-CheckResult -Status 'PASS' -Category 'Server' -Message "$baseUrl/api/health/ready returned ok=true (database=$($readyResp.database))."
    } else {
        Add-CheckResult -Status 'FAIL' -Category 'Server' -Message "$baseUrl/api/health/ready unexpected response."
    }

    $resolvedApiKey = if ($OperatorApiKey) { $OperatorApiKey } else { $env:INSIEDR_OPERATOR_API_KEY }
    if ($resolvedApiKey) {
        $headers = @{ 'X-API-Key' = $resolvedApiKey }
        $agentsResp = Invoke-RestMethod -Uri "$baseUrl/api/v1/agents" -Headers $headers -Method Get -TimeoutSec 20
        $matchedAgent = @($agentsResp.agents | Where-Object { $_.agent_id -eq $AgentId -or $_.hostname -eq $env:COMPUTERNAME })
        if ($matchedAgent.Count -gt 0) {
            Add-CheckResult -Status 'PASS' -Category 'Server' -Message "Agent '$AgentId' visible in /api/v1/agents."
        } else {
            Add-CheckResult -Status 'FAIL' -Category 'Server' -Message "Agent '$AgentId' not found in /api/v1/agents."
        }

        $exportUri = "$baseUrl/api/v1/export/logs.json?agent_id=$([Uri]::EscapeDataString($AgentId))&include_payload=true&limit=500"
        $exportRaw = Invoke-WebRequest -UseBasicParsing -Uri $exportUri -Headers $headers -Method Get -TimeoutSec 30
        if ($exportRaw.Content -and $exportRaw.Content.Trim().Length -gt 0) {
            Test-SchemaV2Telemetry -RawText $exportRaw.Content -ExpectedVersion $expectedVersion -SourceLabel $exportUri
        } else {
            $trainUri = "$baseUrl/api/v1/export/training-dataset.json?days=1&limit=200"
            $trainRaw = Invoke-WebRequest -UseBasicParsing -Uri $trainUri -Headers $headers -Method Get -TimeoutSec 30
            Test-SchemaV2Telemetry -RawText $trainRaw.Content -ExpectedVersion $expectedVersion -SourceLabel $trainUri
        }
    } else {
        Add-CheckResult -Status 'WARN' -Category 'Server' -Message 'Operator API key not provided (-OperatorApiKey or INSIEDR_OPERATOR_API_KEY); skipping authenticated /api/v1/agents and export schema checks.'
    }
}

# ---------------------------------------------------------------------------
# Offline Fixture Schema v2 Verification
# ---------------------------------------------------------------------------
if ($ValidateFixturePath) {
    if (-not (Test-Path -LiteralPath $ValidateFixturePath -PathType Leaf)) {
        throw "ValidateFixturePath does not exist: $ValidateFixturePath"
    }
    $fixtureRaw = Get-Content -LiteralPath $ValidateFixturePath -Raw -Encoding UTF8
    Test-SchemaV2Telemetry -RawText $fixtureRaw -ExpectedVersion $expectedVersion -SourceLabel $ValidateFixturePath
}

# ---------------------------------------------------------------------------
# Optional Report Output & Final Exit
# ---------------------------------------------------------------------------
if ($ReportOutPath) {
    $reportDir = Split-Path -Parent $ReportOutPath
    if ($reportDir -and -not (Test-Path -LiteralPath $reportDir)) {
        New-Item -ItemType Directory -Path $reportDir -Force | Out-Null
    }
    if ($ReportOutPath.EndsWith('.md', [System.StringComparison]::OrdinalIgnoreCase)) {
        $mdLines = [System.Collections.Generic.List[string]]::new()
        $mdLines.Add('# InsiEDR Real-PC Soak Verification Report')
        $mdLines.Add("- Generated UTC: $((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))")
        $mdLines.Add("- Agent ID: $($metricsSummary.agent_id)")
        $mdLines.Add("- Expected Version: $($metricsSummary.expected_version)")
        $mdLines.Add("- Failures: $($script:FailureCount), Warnings: $($script:WarningCount)")
        $mdLines.Add('')
        $mdLines.Add('| Time (UTC) | Status | Category | Message |')
        $mdLines.Add('|---|---|---|---|')
        foreach ($r in $script:CheckResults) {
            $mdLines.Add("| $($r.TimestampUtc) | $($r.Status) | $($r.Category) | $($r.Message -replace '\|','/') |")
        }
        Set-Content -LiteralPath $ReportOutPath -Value $mdLines -Encoding UTF8
    } else {
        $reportObj = [ordered]@{
            generated_utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            failures      = $script:FailureCount
            warnings      = $script:WarningCount
            summary       = $metricsSummary
            checks        = $script:CheckResults
        }
        Set-Content -LiteralPath $ReportOutPath -Value ($reportObj | ConvertTo-Json -Depth 6) -Encoding UTF8
    }
    Add-CheckResult -Status 'INFO' -Category 'Report' -Message "Wrote soak verification report to $ReportOutPath"
}

Write-Information -MessageData ("=== Summary: Failures={0}, Warnings={1}, TotalChecks={2} ===" -f $script:FailureCount, $script:WarningCount, $script:CheckResults.Count) -InformationAction Continue
if ($script:FailureCount -gt 0) {
    exit 1
}
exit 0
