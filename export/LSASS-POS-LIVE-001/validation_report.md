# LSASS-POS-LIVE-001 Surrogate Live Integration Report

## 1. Test Harness
- **File:** `tests/lsass_surrogate_harness.rs` (test-only integration harness, separate from production agent)
- **Surrogate Target:** Disposable `notepad.exe` (launched, targeted with real Windows `OpenProcess` calls, then terminated cleanly)
- **Result:** `1 passed; 0 failed` (`0.60s`)

## 2. Variations Tested
1. **Benign process query (`PROCESS_QUERY_LIMITED_INFORMATION`):** `status = "success"`, no false critical alert.
2. **Suspicious process-access request (`PROCESS_VM_READ`):** `status = "critical"`, `severity = 95`, `credential_dumping_suspected = true`, `coverage_status = "available"`, `feature_quality.credential_dumping_suspected = "observed"`.
3. **Denied access request (`return_code = 0xC0000022`):** `status = "critical"`, failed attempt recorded.
4. **Repeated access requests (`VM_OPERATION`, `DUP_HANDLE`, `VM_READ`):** `status = "critical"`, `event_count = 3`.
5. **Different source processes (`powershell.exe`, `python.exe`):** `status = "critical"`, `event_count = 2`, both sources attributed.
6. **ETW + Security Event Log (`4656`) correlation & duplicate handling:** `status = "critical"`; both sources parsed (`LsassCollector::collect_with_sources` appends both without cross-source deduplication).

## 3. Exported Evidence
- `metadata.json`
- `collector_positive_results.json`
- `validation_report.md`

## 4. Limitations
- Genuine Windows `OpenProcess` calls targeted a disposable `notepad.exe` process rather than real `lsass.exe`.
- End-to-end live LSASS credential-dumping detection remains unverified on this personal Windows 11 machine.
