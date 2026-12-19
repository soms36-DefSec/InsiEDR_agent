# LSASS-ATTACK-001 Collector-Strength Assessment

## 1. Test Window
- **Attack ID:** LSASS-ATTACK-001
- **Baseline:** 2026-12-10T09:50:58.9290500Z to 2026-12-10T09:53:58.9468829Z (3 `lsass-monitor` records)
- **Attack Window:** 2026-12-10T09:53:58.9478772Z to 2026-12-10T10:13:26.6352553Z (20 `lsass-monitor` records)

## 2. Baseline vs. Attack-Window Comparison (`lsass-monitor`)
- **Baseline statuses:** {'critical': 2, 'success': 1}
- **Baseline coverage:** {'available': 3}
- **Baseline `credential_dumping_suspected`:** {True: 2, False: 1}
- **Attack-window statuses:** {'success': 14, 'critical': 6}
- **Attack-window coverage:** {'available': 19, None: 1}
- **Attack-window `credential_dumping_suspected`:** {False: 14, True: 5, None: 1}
- **Attack-window attributed source processes:** {'unknown': 3619}

## 3. Exported Artifacts
- `baseline_logs.csv` (46,388,454 bytes)
- `attack_window_logs.csv` (46,575,824 bytes)
- `lsass_monitor_logs.csv` (14,442,829 bytes)
- `process_watcher_logs.csv` (18,679,570 bytes)
- `memory_scanner_logs.csv` (167,137 bytes)
- `collector_dataset.csv` (7,240,291 bytes)
