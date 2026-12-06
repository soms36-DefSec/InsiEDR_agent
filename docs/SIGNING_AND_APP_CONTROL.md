# InsiEDR Windows Agent Code Signing & Application Control Guide

This guide covers Authenticode code signing, post-signing checksum regeneration, and Windows Defender Application Control (WDAC) / AppLocker allow-listing for the InsiEDR Windows Endpoint Sensor package.

> **Important:** CI builds (`unsigned-windows-agent` from `.github/workflows/ci-cd.yml`) produce **unsigned** binaries. On hardened Windows 11 endpoints with Microsoft Defender SmartScreen, Windows Defender, WDAC, or AppLocker enabled, unsigned executables or DLLs may be blocked or quarantined before installation. Always sign the release binaries with your organization's code-signing certificate before wide lab or production rollout.

---

## 1. Signing Scope & Package Contents

### 1.1 Four Binaries Requiring Authenticode Signatures

All four PE binaries shipped in the package must be signed with SHA-256 Authenticode and an RFC 3161 timestamp:

| Binary | Role | Loaded / Executed As |
|---|---|---|
| `insiedr-service.exe` | Core telemetry Windows Service (`InsiEDR`) | `LocalSystem` (or `NT AUTHORITY\LocalService` with `--local-service`) |
| `insiedr-broker.exe` | Per-session interactive user telemetry broker (`InsiEDR-Broker` scheduled task) | Interactive `Users` (`S-1-5-32-545`, Limited run level) |
| `insiedr-updater.exe` | SCM IPC health probe (`--check-service`), redacted diagnostics (`--export-diagnostics`), and atomic binary updater/rollback | Elevated CLI / `InsiEDR` update workflow |
| `insiedr_amsi.dll` | InsiEDR AMSI provider COM DLL (`CLSID {4D8B41D8-927A-45C6-A6F7-4A47E53B0B2E}`) | **Loaded in-process** by PowerShell, `wscript.exe`, `cscript.exe`, and other AMSI hosts |

### 1.2 Full 10-File Distribution Package

In addition to the four signed binaries above, the distribution package contains six script/configuration files from `deploy/InsiEDR-Package/`:

- `agent_config.json`
- `install.bat`
- `uninstall.bat`
- `status.bat`
- `detect.ps1`
- `INSTRUCTIONS.txt`

Plus `SHA256SUMS.txt` (regenerated **after** signing). `site.key` is provisioned separately on-site and is **never** included in `SHA256SUMS.txt`, Git, or release ZIP archives.

---

## 2. Prerequisites on the Signing Workstation

1. **Windows 10/11 SDK (`signtool.exe`)**:
   - Install the Windows SDK component **Windows SDK Signing Tools for Desktop Apps**.
   - Typical path: `C:\Program Files (x86)\Windows Kits\10\bin\<sdk-version>\x64\signtool.exe`.
2. **Code Signing Certificate**:
   - Organization Validation (OV) or Extended Validation (EV) Code Signing certificate issued by a trusted internal enterprise PKI (AD CS) or public CA.
   - Accessible either via:
     - **Windows Certificate Store** (`Cert:\CurrentUser\My\<THUMBPRINT>` or `Cert:\LocalMachine\My\<THUMBPRINT>`, including HSM/USB token certs), **or**
     - **PFX file** (`.pfx`) with a `SecureString` password.
3. **RFC 3161 Timestamp Server** (ensures signatures remain valid after certificate expiration):
   - Primary: `http://timestamp.digicert.com`
   - Fallback: `http://timestamp.sectigo.com`

---

## 3. Automated Signing & Packaging (`scripts/sign_and_package.ps1`)

The repository provides `scripts/sign_and_package.ps1` to validate package completeness, resolve the version dynamically from `insiedr-service.exe --version` (falling back to `Cargo.toml`), sign all four binaries, verify signatures, regenerate `SHA256SUMS.txt`, and optionally generate WDAC/AppLocker allow-list policies and a signed `.zip` archive.

### 3.1 Dry-Run (`-WhatIf`) Without Modifying Files

```powershell
.\scripts\sign_and_package.ps1 `
  -PackageDir C:\ReleaseStaging\InsiEDR-Package `
  -Thumbprint 0000000000000000000000000000000000000000 `
  -GenerateAppControlPolicy `
  -WhatIf
```

### 3.2 Sign Using Windows Certificate Store Thumbprint (Recommended for Tokens / AD CS)

```powershell
.\scripts\sign_and_package.ps1 `
  -PackageDir C:\ReleaseStaging\InsiEDR-Package `
  -Thumbprint "<40_HEX_CERT_THUMBPRINT>" `
  -GenerateAppControlPolicy `
  -CreateZip
```

### 3.3 Sign Using a Password-Protected PFX File

```powershell
$pfxPwd = Read-Host -Prompt "Enter PFX password" -AsSecureString
.\scripts\sign_and_package.ps1 `
  -PackageDir C:\ReleaseStaging\InsiEDR-Package `
  -PfxPath C:\SecureKeys\insiedr-codesign.pfx `
  -PfxPassword $pfxPwd `
  -TimestampUrl http://timestamp.digicert.com `
  -GenerateAppControlPolicy `
  -CreateZip
```

### 3.4 Generate AppLocker / WDAC Policy Only (`-PolicyOnly`)

```powershell
.\scripts\sign_and_package.ps1 `
  -PackageDir C:\ReleaseStaging\InsiEDR-Package `
  -PolicyOnly `
  -AppControlOutDir C:\ReleaseStaging\app-control
```

---

## 4. Manual `signtool.exe` Signing & Verification Commands

If signing manually instead of using `scripts/sign_and_package.ps1`:

### 4.1 Sign Each of the 4 Binaries

Using a certificate store thumbprint (add `/sm` if the certificate is in `LocalMachine\My`):

```powershell
$pkg = "C:\ReleaseStaging\InsiEDR-Package"
$thumb = "<40_HEX_CERT_THUMBPRINT>"
$ver = ((& "$pkg\insiedr-service.exe" --version) -split '\s+')[1]

foreach ($bin in @('insiedr-service.exe', 'insiedr-broker.exe', 'insiedr-updater.exe', 'insiedr_amsi.dll')) {
    & signtool.exe sign /fd SHA256 /sha1 $thumb /tr http://timestamp.digicert.com /td SHA256 /d "InsiEDR Endpoint Sensor v$ver" (Join-Path $pkg $bin)
    if ($LASTEXITCODE -ne 0) { throw "Signing failed for $bin" }
}
```

### 4.2 Verify Signatures on All 4 Binaries

`signtool verify /pa /all` works for both `.exe` and `.dll` binaries:

```powershell
foreach ($bin in @('insiedr-service.exe', 'insiedr-broker.exe', 'insiedr-updater.exe', 'insiedr_amsi.dll')) {
    $path = Join-Path $pkg $bin
    & signtool.exe verify /pa /all $path
    if ($LASTEXITCODE -ne 0) { throw "signtool verify failed for $bin" }
    $sig = Get-AuthenticodeSignature -LiteralPath $path
    if ($sig.Status -ne 'Valid') { throw "Get-AuthenticodeSignature invalid for $bin ($($sig.Status))" }
    Write-Output "$bin : $($sig.Status) | $($sig.SignerCertificate.Subject)"
}
```

---

## 5. Post-Signing `SHA256SUMS.txt` Regeneration & Verification

### 5.1 Why Regeneration Is Mandatory

Authenticode signing modifies the PE header/security directory of all four binaries. Therefore, the `SHA256SUMS.txt` generated by CI for `unsigned-windows-agent` is invalidated immediately upon signing and **must** be regenerated before deployment.

### 5.2 Format & Casing Notes

- `.github/workflows/ci-cd.yml` generates `SHA256SUMS.txt` using PowerShell `Get-FileHash` (which emits uppercase hex) sorted by `Name`, formatted as `<64-hex>  <filename>` (two spaces), ASCII encoded.
- `scripts/sign_and_package.ps1` writes standard `sha256sum`-compatible **lowercase** hex (`<64-hex>  <filename>`) sorted by `Name`, ASCII encoded, excluding `SHA256SUMS.txt`, `site.key`, `*.xml`, and `*.zip`.
- Always compare hashes **case-insensitively** during verification (`sha256sum -c` and PowerShell `-ieq` are case-insensitive).

### 5.3 Verify `SHA256SUMS.txt` Before Deployment

```powershell
$pkg = "C:\InsiEDR-Package"
Get-Content -LiteralPath (Join-Path $pkg 'SHA256SUMS.txt') | ForEach-Object {
    if ($_ -match '^([0-9a-fA-F]{64})\s{2}(.+)$') {
        $expected = $Matches[1]
        $file = Join-Path $pkg $Matches[2]
        $actual = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
        if ($actual -ine $expected) {
            throw "Checksum mismatch for $($Matches[2]): expected $expected, got $actual"
        }
        Write-Output "OK: $($Matches[2])"
    }
}
```

---

## 6. Replacing the Unsigned Draft GitHub Release

When a `v*.*.*` tag is pushed, `.github/workflows/ci-cd.yml` (`release-notes` job) creates a draft GitHub Release containing `insiedr-agent-<tag>-unsigned.zip` with the note:
> `"Unsigned CI artifacts. Sign and replace this archive before publication."`

After signing and verifying on your signing workstation (and with explicit owner confirmation before publishing):

1. Download `unsigned-windows-agent` from the CI run.
2. Run `scripts\sign_and_package.ps1 -PackageDir ... -Thumbprint ... -CreateZip`.
3. Verify the signed ZIP SHA-256 and test installation on a pilot PC.
4. Upload `insiedr-agent-v<version>-signed.zip` (and `SHA256SUMS.txt`) to the draft GitHub release, remove the `-unsigned.zip` asset, and publish only after explicit user/owner confirmation.

---

## 7. Windows Defender Application Control (WDAC) & AppLocker Allow-Listing

### 7.1 WDAC Supplemental Policy

When `ConfigCI` is installed on Windows 10/11 Enterprise/Pro or Server, `scripts/sign_and_package.ps1 -GenerateAppControlPolicy` generates `InsiEDR-WDAC-SignerAndHash.xml` using `New-CIPolicy -Level Publisher -Fallback Hash -UserPEs -MultiplePolicyFormat`.

Convert and deploy the binary policy (`.cip`) on managed endpoints:

```powershell
# Convert XML to binary .cip policy
ConvertFrom-CIPolicy `
  -XmlFilePath .\app-control\InsiEDR-WDAC-SignerAndHash.xml `
  -BinaryFilePath .\app-control\InsiEDR-WDAC-SignerAndHash.cip

# Deploy locally (Windows 11 / Server 2022+) or distribute via Intune/GPO
CiTool --update-policy .\app-control\InsiEDR-WDAC-SignerAndHash.cip
```

### 7.2 AppLocker Allow-List Rules (`Exe` and `Dll` Collections)

`scripts/sign_and_package.ps1 -GenerateAppControlPolicy` also writes `InsiEDR-AppLocker-AllowList.xml` containing:

- **`Exe` RuleCollection**: `insiedr-service.exe`, `insiedr-broker.exe`, `insiedr-updater.exe`
- **`Dll` RuleCollection**: `insiedr_amsi.dll`

> **CRITICAL WARNING FOR APPLOCKER DLL ENFORCEMENT:**
> Because `insiedr_amsi.dll` is registered as a system-wide COM AMSI provider (`{4D8B41D8-927A-45C6-A6F7-4A47E53B0B2E}`), any host process using AMSI (including `powershell.exe`, `wscript.exe`, `cscript.exe`, and Office/CLR script hosts) will attempt to load `C:\Program Files\InsiEDR\insiedr_amsi.dll`. If AppLocker **DLL rules** are enforced in your lab GPO/Intune policy without allowing `insiedr_amsi.dll` under the `Dll` rule collection, script hosts will fail to load the AMSI DLL! Always merge both `Exe` and `Dll` rules from `InsiEDR-AppLocker-AllowList.xml`:

```powershell
# Merge into existing AppLocker policy (test in AuditOnly mode first!)
Set-AppLockerPolicy -XmlPolicy .\app-control\InsiEDR-AppLocker-AllowList.xml -Merge
```

### 7.3 Distinction: Authenticode OS Trust vs. Ed25519 Self-Update Verification

- **Authenticode (`signtool.exe` / WDAC / AppLocker)** proves binary publisher identity to Windows OS, Defender, SmartScreen, and Application Control when binaries are installed or loaded.
- **Ed25519 manifest verification (`ed25519_public_key_hex` in `agent_config.json`)** is used by `insiedr-updater.exe --manifest ... --payload ...` to cryptographically verify self-update payloads before atomic replacement and rollback protection.
- Both mechanisms complement each other: Authenticode protects OS execution/DLL loading, while Ed25519 protects remote update payloads.
