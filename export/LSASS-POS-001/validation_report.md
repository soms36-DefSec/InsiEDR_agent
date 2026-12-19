# LSASS-POS-001 Positive Detection Validation Report

## 1. Synthetic Detection Logic (`LsassCollector::collect_with_sources`)
Executed via `cargo test --lib lsass -- --nocapture` (`9 passed; 0 failed; 0 ignored` in `0.03s`).
Full output saved to `cargo_test_results.txt`.

| ID | Scenario | Status | Verified Behavior |
|---|---|---|---|
| POS-01 | Mimikatz-style (`mimikatz.exe`, `0x1FFFFF`) | **Verified (Synthetic)** | `status="critical"`, `severity=95`, `coverage_status="available"`, `credential_dumping_suspected=true`, `feature_quality.credential_dumping_suspected="observed"`, `source_process` attributed |
| POS-02 | ProcDump-style (`procdump64.exe`, `0x0010`) | **Verified (Synthetic)** | `status="critical"`, `severity=95`, `source_process` attributed |
| POS-03 | comsvcs.dll-style (`rundll32.exe`, `0x0010`) | **Verified (Synthetic)** | `status="critical"`, `severity=95`, `source_process` attributed |
| POS-04 | PowerShell-style (`powershell.exe`, `0x0010`) | **Verified (Synthetic)** | `status="critical"`, `severity=95`, `source_process` attributed |
| POS-05 | Custom C# (`CustomDumper.exe`, `0x0008`) | **Verified (Synthetic)** | `status="critical"`, `severity=95`, `source_process` attributed |
| POS-06 | Python (`python.exe`, `0x0040`) | **Verified (Synthetic)** | `status="critical"`, `severity=95`, `source_process` attributed |
| POS-07 | Blocked access (`return_code=0xC0000022`) | **Verified (Synthetic)** | `status="critical"`, `severity=95`, `suspicious=true` |
| POS-08 | Repeated suspicious events (3x) | **Verified (Synthetic)** | `event_count=3` |
| POS-09 | ETW-only event | **Verified (Synthetic)** | `status="critical"`, `event_count=1` |
| POS-10 | Security 4656-only event | **Verified (Synthetic)** | `status="critical"`, `event_count=1`, `source_process` attributed |
| POS-11 | ETW + Security 4656 dual-source | **Partially Verified (Synthetic)** | Both sources parsed (`event_count=2`); `LsassCollector::collect_with_sources` appends both without cross-source deduplication |

## 2. Live Disposable Process Surrogate Test
- **Target:** `notepad.exe` (PID `23732`)
- **Window:** `2026-12-10T09:30:56.4797786Z` to `2026-12-10T09:30:58.7083661Z`
- **Cleanup:** Process terminated immediately after observation.

## 3. Capability Matrix
- **Verified (Unit/Synthetic):** ETW & Security 4656 parsing, source process attribution, suspicious access mask classification, PPL-blocked attempt classification, severity (`95`) & status (`critical`), `feature_quality` (`observed`), repeated-event counting.
- **Partially Verified:** Dual-source ETW + Security 4656 correlation (both events are preserved, not deduplicated).
- **Unverified:** Live end-to-end LSASS credential-dumping attack detection on this personal Windows 11 machine (non-extractive testing only).
