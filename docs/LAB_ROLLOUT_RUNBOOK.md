# Step 4 Lab Rollout Runbook — InsiEDR Windows Agent

This runbook defines the step-by-step operational procedure for rolling out the signed InsiEDR Windows Endpoint Sensor to campus lab PCs (`172.16.22.198`).

> **MANDATORY CONFIRMATION & SAFETY GATE**
> 1. **Explicit User / Owner Confirmation Required:** Do **not** execute any live campus lab rollout, server VM modification, or `git push` / tag push without explicit confirmation from the project owner.
> 2. **Test-Data-Only Rule Until Step 2 Rotation & HTTPS Are Active:** If the server VM (`172.16.22.198`) is still running with unrotated historical AES/DB credentials, plain HTTP (`http://`), or `INSIEDR_STORE_PLAINTEXT_PAYLOADS=true`, **only synthetic/test activity is permitted** — do **not** deploy to PCs handling real student or user data until secrets are rotated and HTTPS (`--server-url https://... --tls-ca ...`) is enabled.

---

## 1. Pre-Flight Gates

Confirm all prerequisites before touching any lab PC:

- [ ] **Steps 1 & 2 Complete:** CI `windows` and `secrets` jobs green; AES key rotation procedure (`docs/KEY_ROTATION_RUNBOOK.md`) completed or planned for test-only vs production.
- [ ] **Step 3 Static & CI Gate Passed:** Part A of `docs/STEP3_VERIFICATION_CHECKLIST.md` passed.
- [ ] **Signed Release Package Ready:** All four binaries (`insiedr-service.exe`, `insiedr-broker.exe`, `insiedr-updater.exe`, `insiedr_amsi.dll`) signed via `scripts/sign_and_package.ps1` and verified (`signtool verify /pa /all` + regenerated `SHA256SUMS.txt`). See `docs/SIGNING_AND_APP_CONTROL.md`.
- [ ] **WDAC / AppLocker Ready (if enforced):** `InsiEDR-AppLocker-AllowList.xml` (`Exe` + `Dll` collections) or WDAC `.cip` supplemental policy staged in GPO/Intune.
- [ ] **Explicit Owner Sign-Off Obtained** for Pilot / Lab Rollout.

---

## 2. Server Readiness & Credential Retrieval (`172.16.22.198`)

### 2.1 Verify Server Health From a Lab PC or Admin Workstation

```powershell
$server = "http://172.16.22.198"   # Use https://<domain-or-ip> once TLS is enabled
(Invoke-WebRequest -UseBasicParsing "$server/api/health/live").StatusCode   # Expect 200
(Invoke-WebRequest -UseBasicParsing "$server/api/health/ready").StatusCode  # Expect 200
```

### 2.2 Retrieve Site Secrets Without Printing or Committing Them

On the server VM (`ssh -o BatchMode=yes sastra@172.16.22.198`):
- **Site AES Key (64 hex characters):** stored as `INSIEDR_AES_KEY` in `~/InsiEDR_Server/.env` (never print into logs, chat, or Git).
- **Enrollment Token:** stored in `~/insiedr-secrets/enrollment_token` (must match `INSIEDR_ENROLLMENT_TOKEN` loaded by the `backend` container).

---

## 3. Package Verification & `site.key` Generation

Unpack the signed release package into a local staging folder (e.g. `C:\InsiEDR-Package`) on an admin workstation or pilot PC.

### 3.1 Verify Signatures and `SHA256SUMS.txt`

```powershell
$pkg = "C:\InsiEDR-Package"
Get-Content -LiteralPath (Join-Path $pkg 'SHA256SUMS.txt') | ForEach-Object {
    if ($_ -match '^([0-9a-fA-F]{64})\s{2}(.+)$') {
        $expected = $Matches[1]
        $actual = (Get-FileHash -LiteralPath (Join-Path $pkg $Matches[2]) -Algorithm SHA256).Hash
        if ($actual -ine $expected) { throw "Checksum mismatch: $($Matches[2])" }
    }
}
foreach ($bin in @('insiedr-service.exe', 'insiedr-broker.exe', 'insiedr-updater.exe', 'insiedr_amsi.dll')) {
    $sig = Get-AuthenticodeSignature -LiteralPath (Join-Path $pkg $bin)
    if ($sig.Status -ne 'Valid') { throw "Invalid signature on $bin ($($sig.Status))" }
}
```

### 3.2 Create `site.key` Locally (Zero-Echo Conversion)

`install.bat` automatically reads a one-line base64 AES key from `site.key` placed beside `install.bat`. Generate `site.key` securely without echoing the hex key to PowerShell history or screen:

```powershell
$secHex = Read-Host -Prompt "Paste 64-hex INSIEDR_AES_KEY" -AsSecureString
$bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secHex)
try {
    $hex = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr).Trim()
    if ($hex -notmatch '^[0-9a-fA-F]{64}$') { throw "Expected 64 hex characters." }
    $bytes = [byte[]]::new(32)
    for ($i = 0; $i -lt 32; $i++) {
        $bytes[$i] = [Convert]::ToByte($hex.Substring($i * 2, 2), 16)
    }
    [Convert]::ToBase64String($bytes) | Set-Content -NoNewline -Encoding ascii -LiteralPath "C:\InsiEDR-Package\site.key"
} finally {
    [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    $hex = $null
}
```

> **Security Rule:** Never commit `site.key` to Git, CI artifacts, or public file shares. Restrict share/staging folder NTFS ACLs to Administrators only.

---

## 4. Stage 0 — Single Pilot PC Install & `>= 1 Hour` Soak Verification

### 4.1 Prepare the Pilot PC

- If the lab PC runs **Deep Freeze**, **Shadow Defender**, or a disk-restore utility, **thaw** the system drive before installing so `C:\Program Files\InsiEDR`, `C:\ProgramData\InsiEDR`, SCM registration, and AMSI COM keys persist across reboots (then re-freeze or configure an exclusion for `C:\ProgramData\InsiEDR` per lab policy).
- Open an **elevated Command Prompt** (`Run as administrator`) in `C:\InsiEDR-Package`.

### 4.2 Install Using `install.bat` and `site.key`

For default HTTP test server (`agent_config.json` defaults to `http://172.16.22.198`):

```cmd
install.bat --enrollment-token "<ENROLLMENT_TOKEN>"
```

For HTTPS deployment (once TLS is configured on Nginx):

```cmd
install.bat --server-url https://172.16.22.198 --tls-ca C:\InsiEDR-Package\ca.pem --enrollment-token "<ENROLLMENT_TOKEN>"
```

Optional flags supported by `install.bat`:
- `--aes-key "<BASE64_KEY>"` (overrides `site.key`; quotes required because base64 keys often end in `=`)
- `--ed25519-pubkey "<HEX>"` (enables cryptographic update verification in `insiedr-updater.exe`)
- `--local-service` (runs service as `NT AUTHORITY\LocalService`; note Security EventLog, ETW Kernel Sessions, and NTFS USN Journal require extra privileges/group memberships in this mode)

### 4.3 Immediate Post-Install Checks

```cmd
status.bat
"C:\Program Files\InsiEDR\insiedr-service.exe" --version
```

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\detect.ps1
Get-Service InsiEDR | Select-Object Name, Status, StartType
Get-ScheduledTask -TaskName InsiEDR-Broker | Select-Object TaskName, State
```

Confirm:
- `install.bat` exited `0`.
- `status.bat` and `detect.ps1` report `health=healthy`, `etw_active=true`, and the dynamic version matching `insiedr-service.exe --version`.

### 4.4 Execute Mandatory `>= 1 Hour` Real-PC Soak & Step 3 Gate

Run from an elevated PowerShell prompt on the pilot PC:

```powershell
$env:INSIEDR_OPERATOR_API_KEY = Read-Host -Prompt "Operator API Key (optional for export check)" -AsSecureString | ForEach-Object {
    $b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($_)
    try { [Runtime.InteropServices.Marshal]::PtrToStringAuto($b) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b) }
}
.\scripts\verify_real_pc_soak.ps1 `
  -DurationMinutes 60 `
  -ServerUrl http://172.16.22.198 `
  -ReportOutPath C:\ProgramData\InsiEDR\soak_report.json
```

Complete every physical/interactive check in `docs/STEP3_VERIFICATION_CHECKLIST.md` Part B (USB plug/unplug, print job if applicable, `interactive_duration_seconds`, reboot persistence, DPAPI `dpapi:` sealing after 10 min) before expanding past 1 PC.

---

## 5. Staged Fleet Rollout (Aligned with `docs/DEPLOYMENT.md`)

Only proceed after Stage 0 (1 PC `>= 1 hour` soak + reboot test) passes and the owner confirms rollout expansion.

| Stage | Target PCs | Minimum Soak / Wait | Stop / Rollback Trigger |
|---|---|---|---|
| **Stage 0 (Pilot A)** | 1 PC | `>= 1 hour` soak + reboot | Any crash, `quarantined_count > 0`, missing collector, or server `4xx`/`5xx` |
| **Stage 0 (Pilot B)** | 5 PCs | 2–4 weeks (or owner-approved lab window) | Any crash loop or user-visible slowdown |
| **Stage 1** | 25 PCs | 3 days | `> 1` PC in `degraded` or `error` state |
| **Stage 2** | 50 PCs | 3 days | Average CPU `> 3%` or working set `> 100 MB` in normal use |
| **Stage 3** | 125 PCs | 1 week | Server ingest lag, backlog growth, or dropped events |
| **Stage 4** | 250 PCs | 1 week | Same as Stage 3 |
| **Stage 5** | 500 PCs | Ongoing | Same as Stage 3 |

### Intune / GPO Scale Deployment Notes

- **Install Command:** `install.bat --enrollment-token "<TOKEN>"` (with `site.key` bundled in the secured Intune `.intunewin` / admin-only GPO share).
- **Detection Rule:** `deploy/InsiEDR-Package/detect.ps1` (exit `0` with output = installed and running).
- **Uninstall Command:** `uninstall.bat --silent`.
- **Token Hygiene:** Because command lines can appear in endpoint management logs, **rotate the enrollment token** (`~/insiedr-secrets/enrollment_token` + `INSIEDR_ENROLLMENT_TOKEN`) after completing a rollout wave (`docs/DEPLOYMENT.md:14`).
- **Backpressure Option:** If the server falls behind under heavy load, `"event_telemetry_enabled": false` in `agent_config.json` limits egress to 180-second window summaries.

---

## 6. Server-Side & PostgreSQL Verification

Within ~3–5 minutes of agent startup (`heartbeat_interval_secs = 180`, `window_interval_secs = 180`):

1. **API Checks:**
   - `GET http://172.16.22.198/api/v1/agents` (header `X-API-Key`) lists `AGENT-<COMPUTERNAME>` online.
   - Dashboard Log Explorer displays incoming rows for the lab PC.
   - `GET /api/v1/export/training-dataset.json?days=1&limit=200` and `/api/v1/export/training-dataset.csv?days=1&limit=200` return decrypted, Schema v2 records (`record_schema_version = 2`, `record_username`, `record_session_id`, `record_seq`, `agent_version`).
2. **PostgreSQL & Container Verification on VM (`sastra@172.16.22.198` in `~/InsiEDR_Server`):**
   ```bash
   docker compose logs --tail 200 backend nginx
   docker compose exec -T db psql -U insiedr -d insiedr_db -c "
     SELECT count(*) AS agents FROM agents;
     SELECT count(*) AS creds FROM agent_credentials;
     SELECT count(*) AS raw_payloads FROM raw_payloads;
     SELECT count(*) AS collector_results FROM collector_results;
     SELECT count(*) AS quarantined FROM batch_quarantine;
   "
   ```
   Confirm `quarantined` (`batch_quarantine`) is `0` and `raw_payloads` / `collector_results` grow cleanly on each 180s window.

---

## 7. Rollback & Decommissioning

1. **Rollback a Single Agent Binary Update:**
   ```cmd
   "C:\Program Files\InsiEDR\insiedr-updater.exe" --rollback "C:\Program Files\InsiEDR\insiedr-service.exe" --service-name InsiEDR
   ```
2. **Uninstall From a Lab PC:**
   - Standard clean removal (removes service, `InsiEDR-Broker` task, `insiedr_amsi.dll` registration, `Program Files\InsiEDR`, and `ProgramData\InsiEDR`):
     ```cmd
     uninstall.bat --silent
     ```
   - Preserve spool/config across reinstall/upgrade troubleshooting:
     ```cmd
     uninstall.bat --silent --keep-data
     ```
   - Note: If `insiedr_amsi.dll` is currently mapped into an open PowerShell/script host, `uninstall.bat` unregisters the AMSI COM key immediately and schedules file deletion at next reboot via `MoveFileEx`.
3. **Lost / Compromised Endpoint:**
   - Uninstall or revoke the agent on the server, then **rotate the fleet AES key** (see `docs/KEY_ROTATION_RUNBOOK.md`) since all endpoints share `site.key`.
