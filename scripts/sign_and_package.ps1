<#
.SYNOPSIS
    Signs the four InsiEDR Windows agent binaries, verifies Authenticode signatures,
    regenerates post-signing SHA256SUMS.txt, and optionally generates WDAC / AppLocker
    allow-list policies and a signed distribution ZIP archive.

.DESCRIPTION
    Targets the four executable/DLL binaries in the InsiEDR agent package:
      - insiedr-service.exe
      - insiedr-broker.exe
      - insiedr-updater.exe
      - insiedr_amsi.dll

    Also validates that all 10 expected package files are present before regenerating
    SHA256SUMS.txt (excluding SHA256SUMS.txt, site.key, *.xml, and *.zip).
    Agent version is resolved dynamically from `insiedr-service.exe --version` with
    a fallback to Cargo.toml; no version string is hard-coded.

.EXAMPLE
    .\scripts\sign_and_package.ps1 -PackageDir .\release -Thumbprint 0123456789ABCDEF0123456789ABCDEF01234567 -CreateZip -GenerateAppControlPolicy

.EXAMPLE
    .\scripts\sign_and_package.ps1 -PackageDir .\release -Thumbprint 0000000000000000000000000000000000000000 -WhatIf -GenerateAppControlPolicy
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$PackageDir,

    [string]$Thumbprint,

    [string]$PfxPath,

    [Security.SecureString]$PfxPassword,

    [string]$TimestampUrl = 'http://timestamp.digicert.com',

    [string]$SigntoolPath,

    [string]$OutputZipPath,

    [switch]$CreateZip,

    [switch]$GenerateAppControlPolicy,

    [string]$AppControlOutDir,

    [switch]$PolicyOnly,

    [switch]$SkipVerify
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$InformationPreference = 'Continue'

$TargetBinaries = @(
    'insiedr-service.exe',
    'insiedr-broker.exe',
    'insiedr-updater.exe',
    'insiedr_amsi.dll'
)

$ExpectedPackageFiles = @(
    'insiedr-service.exe',
    'insiedr-broker.exe',
    'insiedr-updater.exe',
    'insiedr_amsi.dll',
    'agent_config.json',
    'install.bat',
    'uninstall.bat',
    'status.bat',
    'detect.ps1',
    'INSTRUCTIONS.txt'
)

function Write-StatusMessage {
    param([string]$Message)
    Write-Information -MessageData $Message -InformationAction Continue
}

function Resolve-SigntoolExecutable {
    param(
        [string]$ExplicitPath,
        [switch]$AllowMissing
    )

    if ($ExplicitPath) {
        if (-not (Test-Path -LiteralPath $ExplicitPath -PathType Leaf)) {
            throw "Specified -SigntoolPath does not exist: $ExplicitPath"
        }
        return (Resolve-Path -LiteralPath $ExplicitPath).Path
    }

    $fromPath = Get-Command -Name 'signtool.exe' -ErrorAction SilentlyContinue
    if ($fromPath) {
        return $fromPath.Source
    }

    $candidates = New-Object System.Collections.Generic.List[string]
    $roots = @(${env:ProgramFiles(x86)}, $env:ProgramFiles) | Where-Object { $_ }
    foreach ($root in $roots) {
        $sdkPattern = Join-Path $root 'Windows Kits\10\bin\*\x64\signtool.exe'
        $found = @(Get-ChildItem -Path $sdkPattern -File -ErrorAction SilentlyContinue |
            Sort-Object {
                $verDir = Split-Path (Split-Path $_.DirectoryName -Parent) -Leaf
                $parsed = [version]'0.0.0.0'
                if ([version]::TryParse($verDir, [ref]$parsed)) { $parsed } else { [version]'0.0.0.0' }
            } -Descending)
        foreach ($item in $found) {
            $candidates.Add($item.FullName)
        }

        $ackPath = Join-Path $root 'Windows Kits\10\App Certification Kit\signtool.exe'
        if (Test-Path -LiteralPath $ackPath -PathType Leaf) {
            $candidates.Add($ackPath)
        }
    }

    if ($candidates.Count -gt 0) {
        return $candidates[0]
    }

    if ($AllowMissing) {
        Write-Warning 'signtool.exe was not found on PATH or in Windows 10/11 SDK (x64); continuing in simulated/policy mode.'
        return 'signtool.exe'
    }

    throw 'signtool.exe not found. Install the Windows 10/11 SDK (Signing Tools for Desktop Apps) or pass -SigntoolPath.'
}

function Resolve-InsiEdrVersion {
    param([string]$ResolvedPackageDir)

    $serviceExe = Join-Path $ResolvedPackageDir 'insiedr-service.exe'
    if (Test-Path -LiteralPath $serviceExe -PathType Leaf) {
        try {
            $item = Get-Item -LiteralPath $serviceExe
            if ($item.Length -ge 64) {
                $header = [byte[]]::new(2)
                $fs = [System.IO.File]::OpenRead($serviceExe)
                try { $readCount = $fs.Read($header, 0, 2) } finally { $fs.Dispose() }
                if ($readCount -eq 2 -and $header[0] -eq 0x4D -and $header[1] -eq 0x5A) {
                    $verOut = & $serviceExe --version 2>$null
                    if ($LASTEXITCODE -eq 0 -and $verOut) {
                        $line = ($verOut | Select-Object -First 1).ToString().Trim()
                        if ($line -match '^insiedr-service\s+([^\s]+)$') {
                            return $Matches[1]
                        }
                    }
                }
            }
        } catch {
            Write-Verbose "Could not execute insiedr-service.exe --version directly ($($_.Exception.Message)); falling back to Cargo.toml."
        }
    }

    $cargoCandidates = @(
        (Join-Path $PSScriptRoot '..\Cargo.toml'),
        (Join-Path (Split-Path -Parent $ResolvedPackageDir) 'Cargo.toml')
    )
    foreach ($cargoPath in $cargoCandidates) {
        if (Test-Path -LiteralPath $cargoPath -PathType Leaf) {
            $content = Get-Content -LiteralPath $cargoPath -Raw -Encoding UTF8
            if ($content -match '(?m)^version\s*=\s*"([^"]+)"') {
                return $Matches[1]
            }
        }
    }

    return 'unknown'
}

function Find-CertificateLocation {
    param([string]$NormalizedThumbprint)

    foreach ($store in @('CurrentUser', 'LocalMachine')) {
        $certPath = "Cert:\$store\My\$NormalizedThumbprint"
        if (Test-Path -LiteralPath $certPath) {
            return $store
        }
    }
    return $null
}

function New-AppLockerRuleXml {
    param(
        [string]$BinaryPath,
        [string]$RuleId
    )

    $fileName = [System.IO.Path]::GetFileName($BinaryPath)
    $escapedFileName = [System.Security.SecurityElement]::Escape($fileName)
    $sig = $null
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $BinaryPath -ErrorAction SilentlyContinue
    } catch {
        $sig = $null
    }

    if ($sig -and $sig.Status -eq 'Valid' -and $sig.SignerCertificate) {
        $publisher = [System.Security.SecurityElement]::Escape($sig.SignerCertificate.Subject)
        return @"
      <FilePublisherRule Id="$RuleId" Name="Allow signed $escapedFileName" Description="Publisher allow rule for InsiEDR component $escapedFileName" UserOrGroupSid="S-1-1-0" Action="Allow">
        <Conditions>
          <FilePublisherCondition PublisherName="$publisher" ProductName="*" BinaryName="$escapedFileName">
            <BinaryVersionRange LowSection="*" HighSection="*" />
          </FilePublisherCondition>
        </Conditions>
      </FilePublisherRule>
"@
    }

    $fileLen = (Get-Item -LiteralPath $BinaryPath).Length
    $hashHex = (Get-FileHash -LiteralPath $BinaryPath -Algorithm SHA256).Hash.ToUpperInvariant()
    return @"
      <!-- Unsigned fallback rule; re-generate after Authenticode signing to switch to FilePublisherRule -->
      <FileHashRule Id="$RuleId" Name="Allow hash $escapedFileName" Description="SHA256 hash allow rule for InsiEDR component $escapedFileName" UserOrGroupSid="S-1-1-0" Action="Allow">
        <Conditions>
          <FileHashCondition>
            <FileHash Type="SHA256" Data="0x$hashHex" SourceFileName="$escapedFileName" SourceFileLength="$fileLen" />
          </FileHashCondition>
        </Conditions>
      </FileHashRule>
"@
}

function Invoke-AppControlPolicyGeneration {
    param(
        [string]$ResolvedPackageDir,
        [string]$OutDir,
        [string]$AgentVersion
    )

    if (-not (Test-Path -LiteralPath $OutDir)) {
        New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
    }

    $appLockerPath = Join-Path $OutDir 'InsiEDR-AppLocker-AllowList.xml'
    $exeRules = New-Object System.Collections.Generic.List[string]
    $dllRules = New-Object System.Collections.Generic.List[string]

    foreach ($bin in $TargetBinaries) {
        $binPath = Join-Path $ResolvedPackageDir $bin
        $guid = [guid]::NewGuid().ToString()
        $ruleXml = New-AppLockerRuleXml -BinaryPath $binPath -RuleId $guid
        if ($bin.EndsWith('.dll', [System.StringComparison]::OrdinalIgnoreCase)) {
            $dllRules.Add($ruleXml)
        } else {
            $exeRules.Add($ruleXml)
        }
    }

    $xmlBody = @"
<?xml version="1.0" encoding="utf-8"?>
<!-- InsiEDR v$AgentVersion AppLocker Allow-List Policy (Exe + Dll collections) -->
<AppLockerPolicy Version="1">
  <RuleCollection Type="Exe" EnforcementMode="Enabled">
$($exeRules -join "`r`n")
  </RuleCollection>
  <RuleCollection Type="Dll" EnforcementMode="Enabled">
$($dllRules -join "`r`n")
  </RuleCollection>
</AppLockerPolicy>
"@
    Set-Content -LiteralPath $appLockerPath -Value $xmlBody -Encoding utf8
    Write-StatusMessage "[+] Wrote AppLocker allow-list XML: $appLockerPath"

    $wdacXmlPath = Join-Path $OutDir 'InsiEDR-WDAC-SignerAndHash.xml'
    $newCiPolicy = Get-Command -Name 'New-CIPolicy' -ErrorAction SilentlyContinue
    if ($newCiPolicy) {
        New-CIPolicy -Level Publisher -Fallback Hash -UserPEs -MultiplePolicyFormat -FilePath $wdacXmlPath -ScanPath $ResolvedPackageDir | Out-Null
        Write-StatusMessage "[+] Wrote WDAC supplemental policy XML: $wdacXmlPath"
    } else {
        $guidancePath = Join-Path $OutDir 'InsiEDR-WDAC-Guidance.txt'
        $guidance = @"
WDAC (ConfigCI) module is not available on this host (New-CIPolicy not found).
Run the following elevated commands on Windows 10/11 Enterprise/Pro or Server with ConfigCI installed after signing:

  New-CIPolicy -Level Publisher -Fallback Hash -UserPEs -MultiplePolicyFormat -FilePath "$wdacXmlPath" -ScanPath "$ResolvedPackageDir"
  ConvertFrom-CIPolicy -XmlFilePath "$wdacXmlPath" -BinaryFilePath "$(Join-Path $OutDir 'InsiEDR-WDAC-SignerAndHash.cip')"
  CiTool --update-policy "$(Join-Path $OutDir 'InsiEDR-WDAC-SignerAndHash.cip')"
"@
        Set-Content -LiteralPath $guidancePath -Value $guidance -Encoding ascii
        Write-StatusMessage "[!] ConfigCI (New-CIPolicy) unavailable; wrote WDAC command guidance to $guidancePath"
    }
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
if (-not (Test-Path -LiteralPath $PackageDir -PathType Container)) {
    throw "PackageDir does not exist or is not a directory: $PackageDir"
}
$resolvedPackageDir = (Resolve-Path -LiteralPath $PackageDir).Path

if ($PolicyOnly) {
    $GenerateAppControlPolicy = $true
}

if ($Thumbprint -and $PfxPath) {
    throw 'Specify either -Thumbprint OR -PfxPath, not both.'
}

if (-not $PolicyOnly -and -not $Thumbprint -and -not $PfxPath) {
    throw 'Signing credentials required: specify -Thumbprint <SHA1> or -PfxPath <path>, or pass -PolicyOnly.'
}

$normalizedThumbprint = $null
$certStoreLocation = $null
if ($Thumbprint) {
    $normalizedThumbprint = ($Thumbprint -replace '\s+', '').ToUpperInvariant()
    if ($normalizedThumbprint -notmatch '^[0-9A-F]{40}$') {
        throw "Invalid -Thumbprint '$Thumbprint': expected 40 hexadecimal characters."
    }
    $certStoreLocation = Find-CertificateLocation -NormalizedThumbprint $normalizedThumbprint
    if (-not $certStoreLocation) {
        if ($WhatIfPreference -or $PolicyOnly) {
            Write-Warning "Certificate thumbprint $normalizedThumbprint was not found in CurrentUser\My or LocalMachine\My (expected during -WhatIf dry-run)."
        } else {
            throw "Certificate thumbprint $normalizedThumbprint not found in Cert:\CurrentUser\My or Cert:\LocalMachine\My."
        }
    }
}

if ($PfxPath -and -not (Test-Path -LiteralPath $PfxPath -PathType Leaf)) {
    throw "PFX file not found: $PfxPath"
}

foreach ($expectedFile in $ExpectedPackageFiles) {
    $expectedPath = Join-Path $resolvedPackageDir $expectedFile
    if (-not (Test-Path -LiteralPath $expectedPath -PathType Leaf)) {
        throw "Package is incomplete: missing expected file '$expectedFile' in $resolvedPackageDir"
    }
}
Write-StatusMessage "[+] Verified all $($ExpectedPackageFiles.Count) expected package files exist in $resolvedPackageDir"

$agentVersion = Resolve-InsiEdrVersion -ResolvedPackageDir $resolvedPackageDir
Write-StatusMessage "[*] Resolved InsiEDR agent version: $agentVersion"

if (-not $PolicyOnly) {
    $signtool = Resolve-SigntoolExecutable -ExplicitPath $SigntoolPath -AllowMissing:([bool]$WhatIfPreference)

    foreach ($bin in $TargetBinaries) {
        $binPath = Join-Path $resolvedPackageDir $bin
        if ($PSCmdlet.ShouldProcess($binPath, "Authenticode sign (SHA256 + RFC3161 timestamp $TimestampUrl)")) {
            $signArgs = [System.Collections.Generic.List[string]]::new()
            $signArgs.Add('sign')
            $signArgs.Add('/fd')
            $signArgs.Add('SHA256')
            if ($normalizedThumbprint) {
                $signArgs.Add('/sha1')
                $signArgs.Add($normalizedThumbprint)
                if ($certStoreLocation -eq 'LocalMachine') {
                    $signArgs.Add('/sm')
                }
            } else {
                $signArgs.Add('/f')
                $signArgs.Add((Resolve-Path -LiteralPath $PfxPath).Path)
            }
            $signArgs.Add('/tr')
            $signArgs.Add($TimestampUrl)
            $signArgs.Add('/td')
            $signArgs.Add('SHA256')
            $signArgs.Add('/d')
            $signArgs.Add("InsiEDR Endpoint Sensor v$agentVersion")

            $bstr = [IntPtr]::Zero
            try {
                if ($PfxPath -and $PfxPassword) {
                    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($PfxPassword)
                    $plainPwd = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
                    $signArgs.Add('/p')
                    $signArgs.Add($plainPwd)
                }

                $signArgs.Add($binPath)
                & $signtool @signArgs
                if ($LASTEXITCODE -ne 0) {
                    throw "signtool sign failed for $bin (exit code $LASTEXITCODE)"
                }
            } finally {
                if ($bstr -ne [IntPtr]::Zero) {
                    [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
                }
                $plainPwd = $null
            }

            if (-not $SkipVerify) {
                & $signtool verify /pa /all $binPath
                if ($LASTEXITCODE -ne 0) {
                    throw "signtool verify /pa /all failed for $bin (exit code $LASTEXITCODE)"
                }
                $authSig = Get-AuthenticodeSignature -LiteralPath $binPath
                if ($authSig.Status -ne 'Valid') {
                    throw "Get-AuthenticodeSignature returned '$($authSig.Status)' for $bin"
                }
                Write-StatusMessage "[+] Signed and verified $bin (Signer: $($authSig.SignerCertificate.Subject))"
            } else {
                Write-StatusMessage "[+] Signed $bin (-SkipVerify set)"
            }
        }
    }

    $sumsPath = Join-Path $resolvedPackageDir 'SHA256SUMS.txt'
    if ($PSCmdlet.ShouldProcess($sumsPath, 'Regenerate post-signing SHA256SUMS.txt')) {
        $filesToHash = @(Get-ChildItem -LiteralPath $resolvedPackageDir -File |
            Where-Object {
                $_.Name -ne 'SHA256SUMS.txt' -and
                $_.Name -ne 'site.key' -and
                $_.Extension -notin @('.xml', '.zip')
            } |
            Sort-Object Name)

        $lines = foreach ($file in $filesToHash) {
            $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
            "$hash  $($file.Name)"
        }
        Set-Content -LiteralPath $sumsPath -Value $lines -Encoding ascii
        Write-StatusMessage "[+] Regenerated $sumsPath ($($filesToHash.Count) entries, lowercase SHA256)"
    }
}

if ($GenerateAppControlPolicy) {
    $resolvedAppControlDir = if ($AppControlOutDir) {
        $AppControlOutDir
    } else {
        Join-Path (Split-Path -Parent $resolvedPackageDir) 'app-control'
    }

    if ($PSCmdlet.ShouldProcess($resolvedAppControlDir, 'Generate WDAC and AppLocker allow-list policy files')) {
        Invoke-AppControlPolicyGeneration -ResolvedPackageDir $resolvedPackageDir -OutDir $resolvedAppControlDir -AgentVersion $agentVersion
    }
}

if ($CreateZip -or $OutputZipPath) {
    $zipTarget = if ($OutputZipPath) {
        $OutputZipPath
    } else {
        Join-Path (Split-Path -Parent $resolvedPackageDir) "insiedr-agent-v$agentVersion-signed.zip"
    }

    if ($PSCmdlet.ShouldProcess($zipTarget, 'Create signed distribution ZIP archive (excluding site.key)')) {
        $zipParent = Split-Path -Parent $zipTarget
        if ($zipParent -and -not (Test-Path -LiteralPath $zipParent)) {
            New-Item -ItemType Directory -Path $zipParent -Force | Out-Null
        }
        if (Test-Path -LiteralPath $zipTarget) {
            Remove-Item -LiteralPath $zipTarget -Force
        }
        $archiveInputs = @(Get-ChildItem -LiteralPath $resolvedPackageDir -File |
            Where-Object { $_.Name -ne 'site.key' -and $_.Extension -ne '.zip' } |
            Select-Object -ExpandProperty FullName)
        Compress-Archive -LiteralPath $archiveInputs -DestinationPath $zipTarget -Force
        $zipHash = (Get-FileHash -LiteralPath $zipTarget -Algorithm SHA256).Hash.ToLowerInvariant()
        Write-StatusMessage "[+] Created signed archive: $zipTarget (SHA256: $zipHash)"
    }
}

Write-StatusMessage '[+] sign_and_package.ps1 completed cleanly.'
