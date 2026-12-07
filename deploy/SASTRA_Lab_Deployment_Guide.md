# SASTRA Lab Deployment Guide — InsiEDR Windows Endpoint Sensor

This guide is written for campus lab administrators deploying the InsiEDR Windows Endpoint Sensor to Windows 10/11 lab PCs reporting to the InsiEDR server (`172.16.22.198`).

> **CONFIRMATION & DATA-SAFETY NOTICE**
> - **Owner Confirmation Gate:** Do **not** begin live campus lab installation or server changes until the project owner explicitly confirms the rollout window.
> - **Test-Data-Only Policy:** Until the server's historical AES/database credentials have been rotated and HTTPS (`443`) is enabled on Nginx, install only on test/pilot machines with non-sensitive test activity (no real student data).

---

## 1. Architecture Overview

Each lab PC runs a native Rust Windows service (`InsiEDR`) plus lightweight helper components:

| Component | Path on Lab PC | Purpose |
|---|---|---|
| `insiedr-service.exe` | `C:\Program Files\InsiEDR\insiedr-service.exe` | Core telemetry Windows service (`InsiEDR`, `LocalSystem`, Automatic start, SCM crash recovery `RESTART`) |
| `insiedr-broker.exe` | `C:\Program Files\InsiEDR\insiedr-broker.exe` | Per-session interactive user telemetry helper (`InsiEDR-Broker` scheduled task at logon, Limited privileges) |
| `insiedr-updater.exe` | `C:\Program Files\InsiEDR\insiedr-updater.exe` | Health/IPC checker (`--check-service`), redacted diagnostics (`--export-diagnostics`), and atomic binary updater/rollback |
| `insiedr_amsi.dll` | `C:\Program Files\InsiEDR\insiedr_amsi.dll` | InsiEDR AMSI security provider registered under `HKLM\SOFTWARE\Microsoft\AMSI\Providers\{4D8B41D8-927A-45C6-A6F7-4A47E53B0B2E}` |
| `agent_config.json` | `C:\ProgramData\InsiEDR\agent_config.json` | Protected configuration (SYSTEM & Administrators only; secrets DPAPI-sealed with `dpapi:` prefix 10 minutes after startup) |
| `spool.db` | `C:\ProgramData\InsiEDR\spool.db` | Local SQLite WAL queue storing unsent encrypted telemetry across network outages and reboots |
| `insiedr-service.log` | `C:\ProgramData\InsiEDR\logs\insiedr-service.log` | Rotating service diagnostic log (10 MiB cap) |

> **Note:** Legacy `insiedr-watchdog.exe` has been retired. Windows Service Control Manager (`sc failure InsiEDR`) + `insiedr-updater.exe` handle crash recovery and verification automatically, and `install.bat` cleans up any legacy watchdog or `Program Files\InsiEDR\agent_config.json` copy.

---

## 2. Network & Server Prerequisites

- **Server Address:** `http://172.16.22.198` (Nginx edge on TCP port `80`; `https://...` on TCP port `443` once TLS certificates are deployed). There is **no** direct port `5000` connection from lab PCs.
- **Verify Server Reachability From a Lab PC:**
  ```powershell
  Invoke-WebRequest -UseBasicParsing http://172.16.22.198/api/health/live | Select-Object StatusCode
  Invoke-WebRequest -UseBasicParsing http://172.16.22.198/api/health/ready | Select-Object StatusCode
  ```
  Both commands must return `StatusCode: 200`.

---

## 3. Package Preparation (Signed Binaries + `site.key`)

### 3.1 Verify Package Files

Ensure your deployment folder (for example `C:\InsiEDR-Package`) contains all 10 package files plus `SHA256SUMS.txt`:
- Binaries (signed via `scripts\sign_and_package.ps1`): `insiedr-service.exe`, `insiedr-broker.exe`, `insiedr-updater.exe`, `insiedr_amsi.dll`
- Scripts & Config: `install.bat`, `uninstall.bat`, `status.bat`, `detect.ps1`, `agent_config.json`, `INSTRUCTIONS.txt`
- Integrity Manifest: `SHA256SUMS.txt` (verify checksums and `signtool verify /pa /all` per `docs\SIGNING_AND_APP_CONTROL.md`)

Default packaged `agent_config.json` highlights (do **not** put secrets directly into `agent_config.json` in Git):
- `server_url`: `"http://172.16.22.198"`
- `heartbeat_interval_secs`: `180` (~3 minutes)
- `collection_interval_secs`: `60`
- `window_interval_secs`: `180` (~3 minutes)
- `egress_profile`: `"strict"`
- `use_batch_ingest`: `true`, `serialization_format`: `"protobuf"`

### 3.2 Provision `site.key` Locally (Never Commit Secrets)

Obtain the 64-character hex `INSIEDR_AES_KEY` from the server's `~/InsiEDR_Server/.env` and the enrollment token from `~/insiedr-secrets/enrollment_token` via a secure admin channel. Convert the hex key to a one-line base64 `site.key` file next to `install.bat` without echoing it to screen or command history:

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

> **Never** paste plaintext keys or tokens into Git, CI logs, chat, or documentation.

---

## 4. Installing on a Lab PC

1. If the lab PC uses **Deep Freeze** or disk-restore protection, **thaw** the PC before installation.
2. Open an **elevated Command Prompt** (`Run as administrator`) in `C:\InsiEDR-Package`.
3. Run the installer (reads `site.key` and `agent.token` automatically, and uses default `server_url` from `agent_config.json`):
   ```cmd
   install.bat
   ```
   *(Or pass `--agent-token "<AGENT_BEARER_TOKEN>"` explicitly, or `--enrollment-token "<ENROLLMENT_TOKEN>"` if server-side enrollment is enabled. If overriding the server URL or using HTTPS with an internal CA, pass `--server-url https://172.16.22.198 --tls-ca C:\InsiEDR-Package\ca.pem`.)*
4. `install.bat` automatically:
   - Stops any previous instance, cleans up legacy watchdog artifacts, and copies binaries to `C:\Program Files\InsiEDR`.
   - Applies least-privilege NTFS ACLs to `C:\Program Files\InsiEDR` and `C:\ProgramData\InsiEDR`.
   - Writes `C:\ProgramData\InsiEDR\agent_config.json` (with `agent_id = AGENT-<COMPUTERNAME>`).
   - Registers `insiedr_amsi.dll`, creates the `InsiEDR` service (`Start=auto`, SCM `RESTART` recovery), starts it, reads the installed version dynamically via `insiedr-service.exe --version`, verifies live IPC health via `insiedr-updater.exe --check-service --expected-version ...`, and registers the `InsiEDR-Broker` logon task.

---

## 5. Verification & Monitoring After Install

### 5.1 Local Endpoint Checks

```cmd
status.bat
"C:\Program Files\InsiEDR\insiedr-service.exe" --version
```

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\detect.ps1
Get-Service InsiEDR
```

- Expect `detect.ps1` to exit `0` and print `[Updater] Service 'InsiEDR' running under SCM (health=healthy, etw_active=true, version=..., pid=...)`.
- Expect `C:\ProgramData\InsiEDR\agent_config.json` to show `dpapi:` prefixes on `aes_key_base64`, `agent_token`, and `enrollment_token` starting **10 minutes** after service startup (`CONFIG_SEAL_DELAY = 600s`).
- For pilot sign-off, run the `>= 1 hour` soak verification (`scripts\verify_real_pc_soak.ps1 -DurationMinutes 60 -ServerUrl http://172.16.22.198`) and complete `docs\STEP3_VERIFICATION_CHECKLIST.md`.

### 5.2 Server & Export Verification

Allow **~3 to 5 minutes** (`heartbeat_interval_secs = 180`, `window_interval_secs = 180`) for the PC to appear online and flush its first window summary:

- Sign in to the InsiEDR web dashboard (`http://172.16.22.198`) and confirm `AGENT-<COMPUTERNAME>` appears in **Agents** and **Log Explorer**.
- Authenticated API export endpoints (require dashboard sign-in or `X-API-Key` header):
  - `GET /api/v1/agents`
  - `GET /api/v1/export/logs.json?agent_id=AGENT-<COMPUTERNAME>&include_payload=true` (and `.csv`)
  - `GET /api/v1/export/training-dataset.xlsx`, `.csv`, or `.json`

---

## 6. Troubleshooting & Uninstall

- **Check service log:** `C:\ProgramData\InsiEDR\logs\insiedr-service.log`
- **Export redacted diagnostics (no secrets):**
  ```cmd
  "C:\Program Files\InsiEDR\insiedr-updater.exe" --export-diagnostics --out C:\ProgramData\InsiEDR\diag.json
  ```
- **Uninstall (elevated):**
  - Clean uninstall (removes service, tasks, AMSI registration, binaries, and `C:\ProgramData\InsiEDR`):
    ```cmd
    uninstall.bat --silent
    ```
  - Uninstall while preserving local spool/config:
    ```cmd
    uninstall.bat --silent --keep-data
    ```
  *(If `insiedr_amsi.dll` is locked by an active PowerShell process, `uninstall.bat` unregisters AMSI immediately and schedules file deletion on next reboot.)*

For full staged fleet rollout procedures (`5 -> 25 -> 50 -> 125 -> 250 -> 500` PCs) and rollback commands, see `docs\LAB_ROLLOUT_RUNBOOK.md`.
