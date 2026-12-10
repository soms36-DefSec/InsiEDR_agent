---
name: sastraserver
description: >-
  Baseline configuration, key/token parity, and deployment execution workflow for
  InsiEDR-agent reporting to the SASTRA live server (172.16.22.198), anchored on
  commit 4e6e87f. Activate whenever modifying agent_config.json, install.bat,
  src/transport/sender.rs, or deploying/troubleshooting log delivery to the SASTRA server.
---

# SASTRA Server Baseline (`sastraserver` — Anchored on Commit `4e6e87f`)

This skill preserves the exact working configuration and execution flow from commit `4e6e87f` (`Agent part is done , server is collecting the logs successfully`) so future updates never break endpoint-to-server log delivery.

## 1. Non-Negotiable Log-Delivery Invariants

When updating `deploy/InsiEDR-Package/agent_config.json`, `install.bat`, or `src/transport/sender.rs`, **preserve all of the following**:

1. **Transport & Egress Settings (`deploy/InsiEDR-Package/agent_config.json`):**
   - `"server_url": "http://172.16.22.198:80"`
   - `"crypto_scheme": "aes-256-gcm"`
   - `"key_id": "default"`
   - `"egress_profile": "default"` — **NEVER set to `"strict"`** for normal lab/dashboard visibility:
     - `src/bin/insiedr-service.rs` drops all non-critical collector events from `outbox` when `egress_profile == Strict`.
     - `src/transport/sender.rs` skips `WakeCritical` / `WakeRoutine` and skips `window-summary` packing whenever a critical batch is pending in `Strict` mode.
   - `"use_batch_ingest": true`, `"serialization_format": "protobuf"`, `"compression_level": 3`
   - `"heartbeat_interval_secs": 180`, `"collection_interval_secs": 60`, `"window_interval_secs": 180`
   - `"spool_db_path": "C:\\ProgramData\\InsiEDR\\spool.db"`, `"policy_matrix_path": "C:\\ProgramData\\InsiEDR\\policy_matrix.json"`

2. **Static Key Mode (`src/transport/sender.rs`):**
   - `apply_control_directive` must continue ignoring dynamic `agent_token`, `key_id`, and `aes_key_base64` rotation directives so static AES-256-GCM key parity with `172.16.22.198` is never overwritten at runtime.

3. **Secret Hygiene & Key/Token Parity:**
   - Keep `"aes_key_base64": ""`, `"enrollment_token": ""`, and `"agent_token": ""` empty in Git (`deploy/InsiEDR-Package/agent_config.json`).
   - Ship `site.key` (32-byte Base64 of `INSIEDR_AES_KEY`, raw-bytes SHA-256 prefix `2204e22cf13c`) and `enrollment.token` (`INSIEDR_ENROLLMENT_TOKEN`, SHA-256 prefix `f623ab2a2e4c`) next to `install.bat` (both gitignored in `.gitignore`).
   - Live server (`172.16.22.198`, `~/InsiEDR_Server/.env`) runs:
     - `PORT=80`, `INSIEDR_CRYPTO_SCHEME=aes-256-gcm`, `INSIEDR_ENABLE_PLAINTEXT_CRYPTO=false`, `INSIEDR_REQUIRE_HTTPS=false`, `INSIEDR_REQUIRE_AGENT_TOKEN=false`, `INSIEDR_ENABLE_LOG_INGESTION=true`.

## 2. Deployment & Lifecycle Execution

All lifecycle scripts in `deploy/InsiEDR-Package/` must be run from an **Administrator Command Prompt**:

1. **Install / Upgrade (`install.bat`):**
   ```cmd
   cd /d D:\Projects\AISH\InsiEDR-agent\deploy\InsiEDR-Package
   install.bat
   ```
   - Auto-loads `site.key`, `enrollment.token` (or `agent.token`), merges `server_url`, `crypto_scheme`, and `egress_profile` (`"default"`) into `C:\ProgramData\InsiEDR\agent_config.json` with `agent_id = AGENT-%COMPUTERNAME%`.
   - Applies least-privilege `icacls` on `C:\Program Files\InsiEDR` and `C:\ProgramData\InsiEDR`.
   - Registers `InsiEDR` (`LocalSystem`, `start= auto`, `sc failure` restart recovery).
   - Runs `insiedr-service.exe --self-check` from `%SystemRoot%\System32` **before** `sc start InsiEDR`.
   - Verifies live IPC health & dynamic `--expected-version` via `insiedr-updater.exe --check-service`.
   - Registers `InsiEDR-Broker` scheduled task (`-AtLogOn`, `S-1-5-32-545`, `Limited`, zero UAC prompts).

2. **Lifecycle Commands:**
   - Check health: `status.bat` (or `detect.ps1` for Intune/GPO)
   - Stop / Start: `stop.bat` / `start.bat`
   - Clean Uninstall: `uninstall.bat --silent` (from commit `c7ac34e`, handles `sc delete` `1072`/`1060` and `MoveFileEx` fallback)

## 3. Verification Checklist After Any Change

1. **Diff against baseline `4e6e87f`:**
   ```cmd
   git diff 4e6e87f -- deploy/InsiEDR-Package/agent_config.json deploy/InsiEDR-Package/install.bat src/transport/sender.rs
   ```
   Confirm `server_url`, `crypto_scheme`, `egress_profile: "default"`, `site.key` / `enrollment.token` injection, and static key mode remain intact.

2. **Endpoint Check (`SANDY` / Lab PC):**
   - `"C:\Program Files\InsiEDR\insiedr-updater.exe" --check-service --service-name InsiEDR --timeout-secs 10` -> `health=healthy, etw_active=true`.
   - If upgrading from an older offline run whose `spool.db` has days-old backlog hiding today's logs in Log Explorer, stop the service, clear `C:\ProgramData\InsiEDR\spool.db*`, and re-run `install.bat`.

3. **Server Check (`172.16.22.198`):**
   - `curl -s http://172.16.22.198/api/health/ready` -> `200 {"status":"ready","ok":true,"database":"ok"}`.
   - Verify `docker compose logs --tail=50 backend` shows `POST /api/v1/ingest/batch` `202 Accepted` (watch for `503` `\u0000` errors if any collector emits raw NUL bytes).
   - Verify `agents`, `raw_payloads`, and `collector_results` in Postgres (`insiedr_db`) and `insiedr_analytics.telemetry_events` in ClickHouse show fresh `AGENT-<COMPUTERNAME>` rows.
