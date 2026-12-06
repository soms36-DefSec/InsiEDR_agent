# Step 3 Verification Checklist — InsiEDR Windows Agent

This checklist defines both **Part A (Static & CI-Verified Gate)** and **Part B (Real-PC Physical & Interactive Verification Gate)** required before broad campus lab rollout (Step 4) and before Step 5 dataset collection begins.

---

## Part A — Static & CI-Verified Gate (Automated / Code-Verified)

All items below are verified by static inspection and/or GitHub Actions (`windows` job in `.github/workflows/ci-cd.yml`):

- [ ] **Rust Lint, Unit Tests & Release Build**:
  - `cargo +stable clippy --locked --workspace --all-targets` exits `0`.
  - `cargo +stable test --locked --workspace` exits `0`.
  - `cargo +stable build --release --locked --workspace` exits `0`.
- [ ] **CI Live Collectors Suite**:
  - `cargo +stable test --locked --test live_collectors -- --ignored --nocapture --test-threads=1` passes on the Windows CI runner.
- [ ] **CI Service Lifecycle (`tests/ci/service_lifecycle.ps1`)**:
  - `install.bat` installs `InsiEDR` service (`StartMode == Auto`, `sc.exe qfailure` `RESTART`) and `InsiEDR-Broker` scheduled task.
  - `detect.ps1` exits `0` and reports `insiedr-updater.exe --check-service` healthy.
  - `--seal-config` / `--unseal-config` seal `aes_key_base64`, `agent_token`, and `enrollment_token` with `dpapi:` prefix in `C:\ProgramData\InsiEDR\agent_config.json`.
  - Named pipe `\\.\pipe\InsiEDR-Telemetry-IPC` allows standard user connect (`connect=allowed`) while denying pipe server impersonation (`create=denied`), config reads (`config=denied`), and program folder writes (`bin=denied`).
  - SCM crash recovery restarts killed `insiedr-service.exe` while preserving `C:\ProgramData\InsiEDR\spool.db`.
  - 180s baseline resource use stays under `< 5%` CPU and `< 300 MB` working set.
  - `uninstall.bat --silent` unregisters `insiedr_amsi.dll` and removes service/tasks/files (using `MoveFileEx` `DELAY_UNTIL_REBOOT` if `insiedr_amsi.dll` is held by active PowerShell processes).
- [ ] **Dynamic Version & Package Hygiene (Static Audit Verified)**:
  - `Cargo.toml` root package version is read dynamically via `env!("CARGO_PKG_VERSION")` (`src/bin/insiedr-service.rs`, `src/protocol/payload.rs`, `src/transport/sender.rs`).
  - `deploy/InsiEDR-Package/*` contains **zero** hardcoded version strings (`install.bat` reads `insiedr-service.exe --version` dynamically and passes `--expected-version` to `insiedr-updater.exe --check-service`).
  - `deploy/InsiEDR-Package/agent_config.json` contains **zero** plaintext secrets.
- [ ] **Schema v2 & Session Offset Invariants (Static Audit Verified)**:
  - `RECORD_SCHEMA_VERSION = 2` (`src/protocol/payload.rs:11`).
  - `stamp_record_context` (`src/protocol/payload.rs:87-97`) sets `record_username`, `record_session_id` (integer or `null`), `agent_version`, and `record_schema_version = 2` via `.or_insert()`.
  - `stamp_record_sequence` (`src/protocol/payload.rs:101-106`) stamps `record_seq` and `record_agent_epoch`.
  - `prune_null_fields()` (`src/protocol/payload.rs:70-82`) has zero runtime callers, so `"record_session_id": null` is preserved on unattended endpoints.
  - `WTSINFOW_LOGON_TIME_OFFSET = 200` (`src/core/session.rs:98`) with `bytes_returned >= 208` check feeds `SessionDurationTracker` (`src/collectors/logon.rs:413-448`) for `interactive_duration_seconds`.
  - Append-only wire compatibility: `proto.rs` preserves unknown fields in `extra_json` (`GenericCollectorPayload` for `logon`, `devices`, `email-monitor`); no fields renamed, removed, or reordered in `payload.rs`, `proto.rs`, or `shared/proto/telemetry.proto`.

---

## Part B — Real-PC Physical & Interactive Verification Gate (Required Before Fleet Rollout)

> **Why a Real PC Is Required:** GitHub Actions `windows-2022` VMs lack physical USB host controllers/plug-unplug hardware, real interactive user sessions across hours, physical print queues, and 60+ minute steady-state spool/DPAPI runtime behavior.

### B.1 Code Signing, Checksums & Application Control

- [ ] All four binaries (`insiedr-service.exe`, `insiedr-broker.exe`, `insiedr-updater.exe`, `insiedr_amsi.dll`) pass `signtool verify /pa /all` and `Get-AuthenticodeSignature` (`Status == Valid`).
- [ ] Post-signing `SHA256SUMS.txt` matches every package file (case-insensitive SHA-256).
- [ ] If WDAC or AppLocker is enabled on lab PCs, both `Exe` and `Dll` allow-list rules (including `insiedr_amsi.dll`) are deployed and verified without blocking PowerShell/AMSI hosts.

### B.2 `>= 1 Hour` Real-PC Soak Test (`scripts/verify_real_pc_soak.ps1`)

Run from an **elevated PowerShell** prompt on the pilot PC:

```powershell
# Dynamically checks installed version via insiedr-service.exe --version
.\scripts\verify_real_pc_soak.ps1 -DurationMinutes 60 -ServerUrl http://172.16.22.198
```

Verify all automated soak checks pass (`exit 0`):

- [ ] **Crash-Free Stability**: `InsiEDR` service stays `Running` for the full `>= 60` minutes with zero PID changes (`crash_restarts == 0`).
- [ ] **Dynamic Version Match**: Output of `"C:\Program Files\InsiEDR\insiedr-service.exe" --version` matches `insiedr-updater.exe --check-service --expected-version <ver>` and `agent_version` in telemetry exports.
- [ ] **Resource Governor**: Average CPU `< 3.0%` (governor cap; `< 3.5%` with sampling jitter) and peak working set `< 100 MB` target (`< 150 MB` limit).
- [ ] **Diagnostics & Spool Health**: `insiedr-updater.exe --export-diagnostics` reports:
  - `etw_health.etw_active == true`, `dns_client_etw_active == true`, `kernel_process_etw_active == true`, `kernel_file_etw_active == true`
  - `config_redacted.aes_key_configured == true`
  - `spool_stats.quarantined_count == 0`
  - `spool_stats.queue_depth` drains cleanly to `0` after 180s window cycles when server is reachable.
- [ ] **Automatic DPAPI Sealing (10-Minute Delay)**: After `CONFIG_SEAL_DELAY = 600s`, `C:\ProgramData\InsiEDR\agent_config.json` shows `dpapi:` prefix on `aes_key_base64` (and `agent_token` / `enrollment_token` if non-empty), with zero `.lkg.bak` plaintext backups remaining.
- [ ] **Clean Service Log**: `C:\ProgramData\InsiEDR\logs\insiedr-service.log` confirms `[ETW] Real-time Kernel ETW Session active` and contains zero panics, `[Config] Cannot decrypt`, `[Window] Seal failed`, or `422` quarantine lines.

### B.3 Physical & Interactive Collector Verification (Schema v2)

> **Note on `egress_profile` (`agent_config.json`):**
> The packaged `agent_config.json` defaults to `"egress_profile": "strict"`. Under `strict` mode, routine non-critical collector events are aggregated into 180-second `window-summary` batches while `status == "critical"` events are sent individually. For Step 3 per-collector payload inspection, inspect `/api/v1/export/training-dataset.json` (or temporarily test with `"egress_profile": "default"` on the single pilot PC) and confirm all fields below.

- [ ] **Envelope Fields (All Inspected Records)**:
  - `record_username` present and non-empty
  - `record_session_id` key present: non-negative integer during active interactive session, or `null` when unattended/lock-screen
  - `record_seq` present (monotonic integer per `record_agent_epoch`)
  - `record_schema_version == 2`
  - `agent_version` matches `"C:\Program Files\InsiEDR\insiedr-service.exe" --version`
- [ ] **`usn-monitor`**:
  - Create, modify, and delete a test file on an NTFS fixed drive.
  - Verify `usn_records_captured > 0`, `partial_interval_file_deletes` / `daily_file_deletes_utc` / `file_delete_count` increment, and `journal_gap_detected == false` in steady state.
- [ ] **`dns-monitor`**:
  - Perform DNS lookups (e.g. `Resolve-DnsName example.com`).
  - Verify `etw_realtime_active == true`, `channel` populated, `total_queries_captured` / `recent_queries` reflect lookups, and `etw_dns_events_seen_window` is `null` on sample 1 and numeric (`>= 0`) on sample 2+.
- [ ] **`email-monitor`**:
  - Verify `email_clients_installed`, `coverage_status`, `outbound_monitoring_status`, and `mail_network` are present.
  - Confirm expected optionality: when `C:\ProgramData\InsiEDR\mail_audit.jsonl` is absent, `outbound_monitoring_status == "unavailable"` and `outbound_attachment_count` is omitted cleanly; if testing connector mode with a synthetic JSONL line, `outbound_monitoring_status == "available"` and `outbound_attachment_count` increments.
- [ ] **`network`**:
  - Generate outbound HTTP/TCP traffic.
  - Verify `active_connections_count`, `ending_active_connections`, `connections_opened`, `connections_closed`, `rx_bytes_delta`, `tx_bytes_delta` are populated after the 2nd poll.
- [ ] **`devices` (Physical USB Hardware Test)**:
  - Plug in a physical USB flash drive (ideally multi-partition to verify `canonical_physical_device_id` deduplication), wait one collection interval, then safely eject/unplug it.
  - Verify `usb_devices_count`, `usb_connect_count` (1 per physical insert), `usb_disconnect_count`, `ending_connected`, `present_devices`, and `events` update accurately.
- [ ] **`logon` & `interactive_duration_seconds`**:
  - Remain signed in interactively for `>= 5` minutes (lock/unlock once if testing session transitions).
  - Verify `concurrent_sessions >= 1`, `active_sessions`, `security_log_status == "available"`, and `interactive_duration_seconds > 0` (`WTSINFOW_LOGON_TIME_OFFSET = 200`).
- [ ] **`print-monitor` (Optional / Printer-Equipped PC)**:
  - Ensure `Microsoft-Windows-PrintService/Operational` event log is enabled and submit a test print job (e.g., Microsoft Print to PDF/XPS).
  - Verify `printers_installed`, `print_jobs_status`, `print_jobs_submitted`, and `print_pages_total`.

### B.4 Reboot Persistence & Offline Spool Flush

- [ ] Disconnect network briefly (or block server port), generate file/DNS/USB activity for 5 minutes so batches buffer in `C:\ProgramData\InsiEDR\spool.db`.
- [ ] Reconnect network and **reboot** the PC.
- [ ] After reboot, verify `InsiEDR` service auto-starts (`StartMode == Auto`), `InsiEDR-Broker` runs on interactive logon, buffered batches return HTTP `202`, and `spool_stats.queue_depth` returns to `0`.

### B.5 Server & PostgreSQL Verification

- [ ] `GET http://<server>/api/health/live` -> HTTP `200` (`ok: true`).
- [ ] `GET http://<server>/api/health/ready` -> HTTP `200` (`ok: true`, `database: "ok"`).
- [ ] `GET http://<server>/api/v1/agents` lists the pilot PC as active/online.
- [ ] Dashboard Log Explorer shows live events and `GET /api/v1/export/logs.json` + `/api/v1/export/training-dataset.json` pass `Test-SchemaV2Telemetry`.
- [ ] PostgreSQL on the server shows populated rows in `agents`, `agent_credentials`, `raw_payloads`, `collector_results`, `normalized_features`, and **0 rows** in `batch_quarantine` for the pilot PC.
