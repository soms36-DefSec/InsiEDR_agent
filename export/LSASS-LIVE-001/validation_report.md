# LSASS-LIVE-001 Validation Report

## 1. Test Metadata
- **Attack ID:** LSASS-LIVE-001
- **Simulation Type:** live_negative_control (label = 0 / benign negative control)
- **Baseline Window:** 2026-12-10T09:10:43.6991722Z to 2026-12-10T09:13:43.7266630Z
- **Live Test Window:** 2026-12-10T09:13:53.2947051Z to 2026-12-10T09:14:13.8327341Z
- **Variations Executed:** LS-01 (PowerShell `Get-Process -Name lsass`), LS-02 (CMD `tasklist /FI "IMAGENAME eq lsass.exe"`), LS-05 (10x repeated benign enumeration). GUI steps LS-03/LS-04 were not executed.

## 2. Exported Artifacts
- `metadata.json`
- `baseline_logs.ndjson` (34,297,051 bytes)
- `attack_window_logs.ndjson` (34,503,275 bytes)
- `lsass_monitor_logs.json` (9,573,965 bytes)
- `process_watcher_logs.json` (13,423,992 bytes)
- `memory_scanner_logs.json` (165,765 bytes)
- `collector_dataset.csv` (4,857,659 bytes)

## 3. `lsass-monitor` Telemetry Summary
- **Total records:** 217
- **Statuses:** {'success': 112, 'critical': 104, 'unsupported': 1}
- **Severities:** {None: 217}
- **Coverage status:** {'available': 188, None: 28, 'unavailable': 1}
- **credential_dumping_suspected:** {False: 102, True: 98, None: 17}

## 4. Conclusion
- Benign LSASS enumeration (`LS-01`, `LS-02`, `LS-05`) did not trigger false-positive `critical` credential-dumping alerts.
- Positive credential-dumping detection remains unverified in live mode (non-extractive negative-control run only).
