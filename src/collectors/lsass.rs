use super::logon::{SecurityEventRecord, EVENT_OBJECT_ACCESS, EVENT_OBJECT_HANDLE};
use super::{Collector, CollectorId};
use crate::etw::types::EtwLsassOpenProcess;
use crate::etw::EtwCollectorHub;
use crate::protocol::payload::{CollectorResult, QualityFlags};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use uuid::Uuid;

const BENIGN_LSASS_PROCESSES: &[&str] = &[
    "svchost.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "msmpeng.exe",
    "wmiprvse.exe",
    "insiedr-service.exe",
];

/// PROCESS_VM_OPERATION (0x0008) | PROCESS_VM_READ (0x0010) | PROCESS_DUP_HANDLE (0x0040).
/// Note: PROCESS_ALL_ACCESS (0x1F0FFF / 0x1FFFFF) sets all of these bits.
const LSASS_SUSPICIOUS_ACCESS_MASK: u32 = 0x0008 | 0x0010 | 0x0040;

fn is_lsass_exe_path(path: &str) -> bool {
    path.rsplit(['\\', '/'])
        .next()
        .unwrap_or(path)
        .eq_ignore_ascii_case("lsass.exe")
}

fn is_benign_lsass_accessor(source_process: &str) -> bool {
    let file_name = source_process
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(source_process)
        .to_ascii_lowercase();
    BENIGN_LSASS_PROCESSES.iter().any(|b| file_name == *b)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LsassAccessFinding {
    pub event_id: String,
    pub event_time: String,
    pub incident_id: String,
    pub record_number: u32,
    pub win_event_id: u32,
    pub actor_user: Option<String>,
    pub source_process: String,
    pub target_object: String,
    pub access_mask: Option<String>,
    pub suspicious: bool,
}

pub fn parse_lsass_audit_events(records: &[SecurityEventRecord]) -> Vec<LsassAccessFinding> {
    let mut findings = Vec::new();
    for rec in records {
        if rec.event_id != EVENT_OBJECT_HANDLE && rec.event_id != EVENT_OBJECT_ACCESS {
            continue;
        }
        // In Security 4656/4663: ObjectType (~idx 5), ObjectName (~idx 6), and ProcessName (~idx 11..14).
        let (target_idx, target_obj) = if rec.strings.len() > 6 {
            if let Some(obj_type) = rec.strings.get(5).filter(|s| !s.is_empty()) {
                if !obj_type.eq_ignore_ascii_case("process") {
                    continue;
                }
            }
            let obj_name = &rec.strings[6];
            if !is_lsass_exe_path(obj_name) {
                continue;
            }
            (6usize, obj_name.clone())
        } else {
            let Some((idx, obj_name)) = rec
                .strings
                .iter()
                .enumerate()
                .find(|(_, s)| is_lsass_exe_path(s))
            else {
                continue;
            };
            (idx, obj_name.clone())
        };
        let actor_user = rec.strings.get(1).cloned().filter(|s| !s.is_empty());
        let src_proc = rec
            .strings
            .iter()
            .enumerate()
            .rev()
            .find(|(idx, s)| *idx > target_idx && s.to_ascii_lowercase().ends_with(".exe"))
            .map(|(_, s)| s.clone())
            .unwrap_or_else(|| "unknown".to_string());
        let access_mask = rec
            .strings
            .iter()
            .enumerate()
            .filter(|(idx, s)| {
                if *idx < 9 {
                    return false;
                }
                let lower = s.to_ascii_lowercase();
                lower.starts_with("0x") && lower != "0x0"
            })
            .map(|(_, s)| s.clone())
            .next()
            .or_else(|| {
                rec.strings
                    .iter()
                    .enumerate()
                    .filter(|(idx, s)| *idx >= 8 && s.to_ascii_lowercase().starts_with("0x"))
                    .map(|(_, s)| s.clone())
                    .last()
            });

        let is_benign = is_benign_lsass_accessor(&src_proc);
        let has_vm_read = access_mask.as_deref().is_some_and(|m| {
            let lower = m.to_ascii_lowercase();
            let clean = lower.trim_start_matches("0x");
            u32::from_str_radix(clean, 16)
                .map(|mask| (mask & LSASS_SUSPICIOUS_ACCESS_MASK) != 0)
                .unwrap_or(true)
        });
        let suspicious = !is_benign && has_vm_read;
        findings.push(LsassAccessFinding {
            event_id: Uuid::new_v4().to_string(),
            event_time: chrono::DateTime::from_timestamp(rec.time_generated, 0)
                .unwrap_or_else(chrono::Utc::now)
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            incident_id: format!("lsass-{}-{}", src_proc, rec.record_number),
            record_number: rec.record_number,
            win_event_id: rec.event_id,
            actor_user,
            source_process: src_proc,
            target_object: target_obj,
            access_mask,
            suspicious,
        });
    }
    findings
}

pub fn parse_etw_lsass_events(events: &[EtwLsassOpenProcess]) -> Vec<LsassAccessFinding> {
    events
        .iter()
        .map(|ev| {
            let is_benign = is_benign_lsass_accessor(&ev.source_process);
            let has_dangerous_access = (ev.desired_access & LSASS_SUSPICIOUS_ACCESS_MASK) != 0;
            let suspicious = !is_benign && has_dangerous_access;
            LsassAccessFinding {
                event_id: Uuid::new_v4().to_string(),
                event_time: ev
                    .timestamp
                    .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                incident_id: format!("lsass-{}-{}", ev.source_process, ev.source_pid),
                record_number: ev.source_pid,
                win_event_id: 5,
                actor_user: ev.user_sid.clone(),
                source_process: ev.source_process.clone(),
                target_object: "lsass.exe".to_string(),
                access_mask: Some(format!("0x{:x}", ev.desired_access)),
                suspicious,
            }
        })
        .collect()
}

pub struct LsassCollector;

impl LsassCollector {
    pub fn new() -> Self {
        Self
    }

    pub fn collect_with_hub(
        &self,
        hub: &EtwCollectorHub,
        spooler: Option<&crate::spool::sqlite_spool::SqliteSpooler>,
        _window_id: &str,
    ) -> CollectorResult {
        let sec = super::logon::read_security_events_incremental_with_spool(
            "lsass-monitor",
            &[EVENT_OBJECT_HANDLE, EVENT_OBJECT_ACCESS],
            2000,
            None,
            spooler,
        );

        let audit_policy_active = if sec.available {
            crate::core::privileges::is_object_access_auditing_enabled()
        } else {
            false
        };

        self.collect_with_sources(hub, sec, audit_policy_active)
    }

    pub fn collect_with_sources(
        &self,
        hub: &EtwCollectorHub,
        sec: super::logon::SecurityLogReadResult,
        audit_policy_active: bool,
    ) -> CollectorResult {
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let sacl_opt_in = std::env::var("INSIEDR_LSASS_SACL_AUDITING_ENABLED")
            .ok()
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));

        let etw_active = hub.is_kernel_audit_api_active();
        let etw_events = if etw_active {
            hub.drain_lsass_events()
        } else {
            Vec::new()
        };

        let mut findings = if sec.available {
            parse_lsass_audit_events(&sec.events)
        } else {
            Vec::new()
        };
        findings.extend(parse_etw_lsass_events(&etw_events));

        // Report `unavailable` only when neither ETW Kernel-Audit-API-Calls nor Security 4656/4663
        // (with Object Access auditing / SACL opt-in / observed events) is active on the host.
        let has_coverage = etw_active
            || (sec.available && (audit_policy_active || sacl_opt_in || !findings.is_empty()));

        if !has_coverage {
            let mut feature_quality = BTreeMap::new();
            feature_quality.insert("event_count".to_string(), "unavailable".to_string());
            feature_quality.insert(
                "credential_dumping_suspected".to_string(),
                "unavailable".to_string(),
            );

            return CollectorResult::unsupported(
                self.name(),
                now,
                json!({
                    "target_process": "lsass.exe",
                    "coverage_status": "unavailable",
                    "reason": sec.error.unwrap_or_else(|| {
                        "Object Access Auditing / ETW Kernel-Audit-API-Calls not available on host".to_string()
                    }),
                }),
                "LSASS handle-access coverage unavailable without ETW Kernel-Audit-API-Calls or Security 4656/4663 auditing",
                QualityFlags {
                    exact: false,
                    partial: true,
                    elevated: false,
                    heuristic: false,
                },
            )
            .with_feature_quality(feature_quality);
        }

        let suspected = findings.iter().any(|f| f.suspicious);
        let mut feature_quality = BTreeMap::new();
        feature_quality.insert("event_count".to_string(), "observed".to_string());
        feature_quality.insert(
            "credential_dumping_suspected".to_string(),
            "observed".to_string(),
        );

        let mut res = CollectorResult::success(
            self.name(),
            now,
            json!({
                "target_process": "lsass.exe",
                "coverage_status": "available",
                "event_count": findings.len(),
                "credential_dumping_suspected": suspected,
                "severity": if suspected { 95 } else { 20 },
                "events": findings,
                "security_log_gap_detected": sec.available && sec.gap_detected,
                "etw_kernel_audit_active": etw_active,
                "object_access_audit_active": audit_policy_active,
            }),
            QualityFlags {
                exact: etw_active || (sec.available && !sec.gap_detected),
                partial: !etw_active && sec.gap_detected,
                elevated: true,
                heuristic: false,
            },
        )
        .with_feature_quality(feature_quality);
        if suspected {
            res.status = "critical".to_string();
        }
        res
    }
}

impl Default for LsassCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl Collector for LsassCollector {
    fn id(&self) -> CollectorId {
        CollectorId::LsassMonitor
    }

    fn collect(&self) -> CollectorResult {
        self.collect_with_spool(None, "")
    }

    fn collect_with_spool(
        &self,
        spooler: Option<&crate::spool::sqlite_spool::SqliteSpooler>,
        window_id: &str,
    ) -> CollectorResult {
        self.collect_with_hub(EtwCollectorHub::global(), spooler, window_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lsass_collector_reports_unavailable_without_fake_zero() {
        let collector = LsassCollector::new();
        let res = collector.collect();
        assert_eq!(res.name, "lsass-monitor");
        if res.status == "unsupported" {
            assert!(!res.success);
            assert!(res.metrics.get("event_count").is_none());
            assert!(res.metrics.get("credential_dumping_suspected").is_none());
            assert_eq!(res.metrics["coverage_status"], "unavailable");
        }
    }

    #[test]
    fn lsass_4656_parser_flags_suspicious_handle_access() {
        let rec = SecurityEventRecord {
            record_number: 9911,
            time_generated: 1_764_000_000,
            event_id: EVENT_OBJECT_HANDLE,
            strings: vec![
                "s-1-5-21-1001".into(),
                "alice".into(),
                "corp".into(),
                "0x123".into(),
                "security".into(),
                "process".into(),
                r"\device\harddiskvolume3\windows\system32\lsass.exe".into(),
                "0x1f3a".into(),
                "0x0".into(),
                "0x1010".into(),
                "0x800".into(),
                r"c:\users\alice\appdata\local\temp\procdump64.exe".into(),
            ],
        };
        let findings = parse_lsass_audit_events(&[rec]);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].suspicious);
        assert_eq!(findings[0].event_time, "2025-11-24T16:00:00.000Z");
        assert_eq!(findings[0].actor_user.as_deref(), Some("alice"));
        assert!(findings[0].source_process.contains("procdump64.exe"));
    }

    #[test]
    fn etw_lsass_parser_flags_suspicious_and_allows_benign_processes() {
        let now = chrono::Utc::now();
        let events = vec![
            EtwLsassOpenProcess {
                source_pid: 4242,
                target_pid: 700,
                desired_access: 0x0010, // PROCESS_VM_READ
                return_code: 0,
                source_process: r"c:\temp\procdump64.exe".to_string(),
                user_sid: Some("S-1-5-21-1001".to_string()),
                timestamp: now,
            },
            EtwLsassOpenProcess {
                source_pid: 5151,
                target_pid: 700,
                desired_access: 0x0008, // PROCESS_VM_OPERATION
                return_code: 0,
                source_process: r"c:\temp\injector.exe".to_string(),
                user_sid: None,
                timestamp: now,
            },
            EtwLsassOpenProcess {
                source_pid: 888,
                target_pid: 700,
                desired_access: 0x1f0fff, // PROCESS_ALL_ACCESS from benign svchost
                return_code: 0,
                source_process: r"c:\windows\system32\svchost.exe".to_string(),
                user_sid: Some("S-1-5-18".to_string()),
                timestamp: now,
            },
            EtwLsassOpenProcess {
                source_pid: 999,
                target_pid: 700,
                desired_access: 0x1000, // PROCESS_QUERY_LIMITED_INFORMATION (non-dumping)
                return_code: 0,
                source_process: r"c:\program files\sysinternals\procexp64.exe".to_string(),
                user_sid: None,
                timestamp: now,
            },
            EtwLsassOpenProcess {
                source_pid: 6060,
                target_pid: 700,
                desired_access: 0x0010, // Suffix-spoofed binary name must NOT match svchost.exe
                return_code: 0,
                source_process: r"c:\temp\not_svchost.exe".to_string(),
                user_sid: None,
                timestamp: now,
            },
            EtwLsassOpenProcess {
                source_pid: 6061,
                target_pid: 700,
                desired_access: 0x0010, // Suffix-spoofed binary name must NOT match lsass.exe
                return_code: 0,
                source_process: r"c:\temp\fake_lsass.exe".to_string(),
                user_sid: None,
                timestamp: now,
            },
        ];
        let findings = parse_etw_lsass_events(&events);
        assert_eq!(findings.len(), 6);
        assert!(findings[0].suspicious);
        assert_eq!(
            findings[0].incident_id,
            r"lsass-c:\temp\procdump64.exe-4242"
        );
        assert!(findings[1].suspicious);
        assert!(!findings[2].suspicious);
        assert!(!findings[3].suspicious);
        assert!(findings[4].suspicious);
        assert!(findings[5].suspicious);
    }

    #[test]
    fn is_benign_lsass_accessor_verifies_exact_basename_and_case_insensitivity() {
        let benign_cases = [
            "svchost.exe",
            r"C:\Windows\System32\svchost.exe",
            r"C:\WINDOWS\SYSTEM32\SVCHOST.EXE",
            "c:/windows/system32/SvcHost.Exe",
            "csrss.exe",
            r"C:\Windows\System32\csrss.exe",
            r"C:\WINDOWS\SYSTEM32\CSRSS.EXE",
            "msmpeng.exe",
            r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\MsMpEng.exe",
            r"C:\PROGRAM FILES\WINDOWS DEFENDER\MSMPENG.EXE",
            "insiedr-service.exe",
            r"C:\Program Files\InsiEDR\insiedr-service.exe",
            r"C:\PROGRAM FILES\INSIEDR\InsiEDR-Service.EXE",
        ];
        for path in benign_cases {
            assert!(
                is_benign_lsass_accessor(path),
                "Expected allowlisted benign LSASS accessor for '{path}'"
            );
        }

        let suspicious_cases = [
            "powershell.exe",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "mimikatz.exe",
            r"C:\Users\Public\mimikatz.exe",
            r"C:\Temp\svchost.exe.evil.exe",
            r"C:\Temp\not_svchost.exe",
            r"C:\Temp\csrss.exe.bak.exe",
            r"C:\Temp\msmpeng.exe.evil.exe",
            r"C:\Temp\insiedr-service.exe.evil.exe",
            r"C:\Temp\svchost.exe\evil.exe",
            "",
        ];
        for path in suspicious_cases {
            assert!(
                !is_benign_lsass_accessor(path),
                "Expected non-allowlisted LSASS accessor for '{path}'"
            );
        }
    }

    #[test]
    fn etw_lsass_parser_allowlists_all_r2_benign_paths_and_flags_non_allowlisted() {
        let now = chrono::Utc::now();
        let events = vec![
            EtwLsassOpenProcess {
                source_pid: 1001,
                target_pid: 700,
                desired_access: 0x1f0fff,
                return_code: 0,
                source_process: r"C:\WINDOWS\SYSTEM32\SVCHOST.EXE".to_string(),
                user_sid: Some("S-1-5-18".to_string()),
                timestamp: now,
            },
            EtwLsassOpenProcess {
                source_pid: 1002,
                target_pid: 700,
                desired_access: 0x1f0fff,
                return_code: 0,
                source_process: r"C:\Windows\System32\Csrss.Exe".to_string(),
                user_sid: Some("S-1-5-18".to_string()),
                timestamp: now,
            },
            EtwLsassOpenProcess {
                source_pid: 1003,
                target_pid: 700,
                desired_access: 0x0010,
                return_code: 0,
                source_process: r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\MsMpEng.exe".to_string(),
                user_sid: Some("S-1-5-18".to_string()),
                timestamp: now,
            },
            EtwLsassOpenProcess {
                source_pid: 1004,
                target_pid: 700,
                desired_access: 0x0010,
                return_code: 0,
                source_process: r"C:\Program Files\InsiEDR\InsiEDR-Service.EXE".to_string(),
                user_sid: Some("S-1-5-18".to_string()),
                timestamp: now,
            },
            EtwLsassOpenProcess {
                source_pid: 2001,
                target_pid: 700,
                desired_access: 0x0010,
                return_code: 0,
                source_process: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_string(),
                user_sid: Some("S-1-5-21-1001".to_string()),
                timestamp: now,
            },
            EtwLsassOpenProcess {
                source_pid: 2002,
                target_pid: 700,
                desired_access: 0x1fffff,
                return_code: 0,
                source_process: r"C:\Users\Public\mimikatz.exe".to_string(),
                user_sid: Some("S-1-5-21-1001".to_string()),
                timestamp: now,
            },
            EtwLsassOpenProcess {
                source_pid: 2003,
                target_pid: 700,
                desired_access: 0x0010,
                return_code: 0,
                source_process: r"C:\Temp\svchost.exe.evil.exe".to_string(),
                user_sid: None,
                timestamp: now,
            },
            EtwLsassOpenProcess {
                source_pid: 2004,
                target_pid: 700,
                desired_access: 0x0010,
                return_code: 0,
                source_process: r"C:\Temp\svchost.exe\evil.exe".to_string(),
                user_sid: None,
                timestamp: now,
            },
        ];

        let findings = parse_etw_lsass_events(&events);
        assert_eq!(findings.len(), 8);
        for benign in &findings[0..4] {
            assert!(
                !benign.suspicious,
                "Allowlisted process '{}' must not be flagged suspicious",
                benign.source_process
            );
        }
        for malicious in &findings[4..8] {
            assert!(
                malicious.suspicious,
                "Non-allowlisted process '{}' must be flagged suspicious",
                malicious.source_process
            );
        }
        assert_eq!(findings[4].target_object, "lsass.exe");
        assert_eq!(findings[4].access_mask.as_deref(), Some("0x10"));
        assert_eq!(
            findings[4].incident_id,
            r"lsass-C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe-2001"
        );
        assert_eq!(findings[5].access_mask.as_deref(), Some("0x1fffff"));
        assert_eq!(
            findings[6].incident_id,
            r"lsass-C:\Temp\svchost.exe.evil.exe-2003"
        );
    }

    #[test]
    fn lsass_4656_ignores_non_lsass_objects_and_allows_lsass_self_handles() {
        let non_process_file = SecurityEventRecord {
            record_number: 1001,
            time_generated: 1_764_000_010,
            event_id: EVENT_OBJECT_HANDLE,
            strings: vec![
                "S-1-5-21-1001".into(),
                "alice".into(),
                "CORP".into(),
                "0x123".into(),
                "Security".into(),
                "file".into(),
                r"C:\Users\alice\Documents\lsass_notes.txt".into(),
                "0x100".into(),
                "0x0".into(),
                "0x10".into(),
                "0x0".into(),
                r"C:\Windows\System32\notepad.exe".into(),
            ],
        };
        assert!(
            parse_lsass_audit_events(&[non_process_file]).is_empty(),
            "ObjectType='file' targeting lsass_notes.txt must not produce LSASS findings"
        );

        let non_lsass_process = SecurityEventRecord {
            record_number: 1002,
            time_generated: 1_764_000_020,
            event_id: EVENT_OBJECT_HANDLE,
            strings: vec![
                "S-1-5-21-1001".into(),
                "alice".into(),
                "CORP".into(),
                "0x124".into(),
                "Security".into(),
                "process".into(),
                r"\Device\HarddiskVolume3\Windows\System32\notepad.exe".into(),
                "0x101".into(),
                "0x0".into(),
                "0x10".into(),
                "0x0".into(),
                r"c:\temp\not_lsass.exe".into(),
            ],
        };
        assert!(
            parse_lsass_audit_events(&[non_lsass_process]).is_empty(),
            "ObjectType='process' targeting notepad.exe must not produce LSASS findings even if ProcessName contains 'lsass'"
        );

        let lsass_self_handle = SecurityEventRecord {
            record_number: 1003,
            time_generated: 1_764_000_030,
            event_id: EVENT_OBJECT_HANDLE,
            strings: vec![
                "S-1-5-18".into(),
                "SYSTEM".into(),
                "NT AUTHORITY".into(),
                "0x3e7".into(),
                "Security".into(),
                "process".into(),
                r"\Device\HarddiskVolume3\WINDOWS\System32\lsass.exe".into(),
                "0x200".into(),
                "0x0".into(),
                "0x1478".into(),
                "0x0".into(),
                r"C:\WINDOWS\System32\lsass.exe".into(),
            ],
        };
        let self_findings = parse_lsass_audit_events(&[lsass_self_handle]);
        assert_eq!(self_findings.len(), 1);
        assert!(
            !self_findings[0].suspicious,
            "lsass.exe opening handle to itself must be allowlisted"
        );
        assert_eq!(
            self_findings[0].source_process,
            r"C:\WINDOWS\System32\lsass.exe"
        );
        assert_eq!(
            self_findings[0].target_object,
            r"\Device\HarddiskVolume3\WINDOWS\System32\lsass.exe"
        );
        assert_eq!(self_findings[0].access_mask.as_deref(), Some("0x1478"));

        // Uppercase 0X hex prefix and uppercase ObjectType/ProcessName are handled case-insensitively
        let uppercase_hex_suspicious = SecurityEventRecord {
            record_number: 1004,
            time_generated: 1_764_000_040,
            event_id: EVENT_OBJECT_ACCESS,
            strings: vec![
                "S-1-5-21-1001".into(),
                "alice".into(),
                "CORP".into(),
                "0x125".into(),
                "Security".into(),
                "Process".into(),
                r"\Device\HarddiskVolume3\WINDOWS\System32\LSASS.EXE".into(),
                "0x201".into(),
                "0X0".into(),
                "0X10".into(),
                "0x0".into(),
                r"C:\Users\Public\MIMIKATZ.EXE".into(),
            ],
        };
        let upper_findings = parse_lsass_audit_events(&[uppercase_hex_suspicious]);
        assert_eq!(upper_findings.len(), 1);
        assert!(upper_findings[0].suspicious);
        assert_eq!(
            upper_findings[0].source_process,
            r"C:\Users\Public\MIMIKATZ.EXE"
        );
        assert_eq!(upper_findings[0].access_mask.as_deref(), Some("0X10"));
    }

    #[test]
    fn etw_lsass_parser_alerts_on_ppl_blocked_non_zero_return_code() {
        let now = chrono::Utc::now();
        let events = vec![EtwLsassOpenProcess {
            source_pid: 4444,
            target_pid: 700,
            desired_access: 0x0010,     // PROCESS_VM_READ
            return_code: 0xC0000022u32, // STATUS_ACCESS_DENIED (PPL-blocked)
            source_process: r"C:\Users\Public\dump_attempt.exe".to_string(),
            user_sid: Some("S-1-5-21-1001".to_string()),
            timestamp: now,
        }];
        let findings = parse_etw_lsass_events(&events);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].suspicious);
        assert_eq!(
            findings[0].source_process,
            r"C:\Users\Public\dump_attempt.exe"
        );
        assert_eq!(findings[0].target_object, "lsass.exe");
        assert_eq!(findings[0].access_mask.as_deref(), Some("0x10"));
        assert_eq!(
            findings[0].incident_id,
            r"lsass-C:\Users\Public\dump_attempt.exe-4444"
        );
    }

    #[test]
    fn lsass_collector_reports_available_and_detects_etw_open_process() {
        let (_tx, rx) = tokio::sync::broadcast::channel(16);
        let hub = EtwCollectorHub::new();
        hub.start_consumer(rx);
        hub.set_kernel_audit_api_active(true);

        let isolated_sec = || crate::collectors::logon::SecurityLogReadResult {
            available: false,
            error: Some("isolated test".into()),
            gap_detected: false,
            gap_reason: None,
            events: Vec::new(),
            new_cursor: None,
        };

        let collector = LsassCollector::new();
        // Clean baseline when ETW Kernel-Audit-API-Calls is active
        let clean = collector.collect_with_sources(&hub, isolated_sec(), false);
        assert!(clean.success);
        assert_eq!(clean.status, "success");
        assert_eq!(clean.metrics["coverage_status"], "available");
        assert_eq!(clean.metrics["event_count"], 0);
        assert_eq!(clean.metrics["credential_dumping_suspected"], false);
        assert_eq!(clean.metrics["severity"], 20);
        assert!(clean.metrics["events"].as_array().unwrap().is_empty());

        // Benign-only accesses from all four R2 allowlisted processes remain non-critical
        let now = chrono::Utc::now();
        for (pid, proc_path) in [
            (1101, r"C:\WINDOWS\System32\SVCHOST.EXE"),
            (1102, r"C:\Windows\System32\csrss.exe"),
            (
                1103,
                r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe",
            ),
            (1104, r"C:\Program Files\InsiEDR\insiedr-service.exe"),
        ] {
            hub.push_event(crate::etw::EtwEvent::LsassOpenProcess(
                EtwLsassOpenProcess {
                    source_pid: pid,
                    target_pid: 700,
                    desired_access: 0x1f0fff,
                    return_code: 0,
                    source_process: proc_path.to_string(),
                    user_sid: Some("S-1-5-18".to_string()),
                    timestamp: now,
                },
            ));
        }
        let benign_only = collector.collect_with_sources(&hub, isolated_sec(), false);
        assert!(benign_only.success);
        assert_eq!(benign_only.status, "success");
        assert_eq!(benign_only.metrics["coverage_status"], "available");
        assert_eq!(benign_only.metrics["event_count"], 4);
        assert_eq!(benign_only.metrics["credential_dumping_suspected"], false);
        assert_eq!(benign_only.metrics["severity"], 20);
        let benign_events = benign_only.metrics["events"].as_array().unwrap();
        assert_eq!(benign_events.len(), 4);
        assert!(benign_events.iter().all(|e| e["suspicious"] == false));

        // Suspicious OpenProcess targeting lsass.exe
        hub.push_event(crate::etw::EtwEvent::LsassOpenProcess(
            EtwLsassOpenProcess {
                source_pid: 7777,
                target_pid: 700,
                desired_access: 0x1fffff,
                return_code: 0,
                source_process: r"c:\users\public\mimikatz.exe".to_string(),
                user_sid: Some("S-1-5-21-1001".to_string()),
                timestamp: chrono::Utc::now(),
            },
        ));
        let alert = collector.collect_with_sources(&hub, isolated_sec(), false);
        assert!(alert.success);
        assert_eq!(alert.status, "critical");
        assert_eq!(alert.metrics["coverage_status"], "available");
        assert_eq!(alert.metrics["event_count"], 1);
        assert_eq!(alert.metrics["credential_dumping_suspected"], true);
        assert_eq!(alert.metrics["severity"], 95);
        let alert_events = alert.metrics["events"].as_array().unwrap();
        assert_eq!(alert_events.len(), 1);
        assert_eq!(alert_events[0]["suspicious"], true);
        assert_eq!(
            alert_events[0]["source_process"],
            r"c:\users\public\mimikatz.exe"
        );
        assert_eq!(alert_events[0]["target_object"], "lsass.exe");
        assert_eq!(alert_events[0]["access_mask"], "0x1fffff");
        assert_eq!(
            alert_events[0]["incident_id"],
            r"lsass-c:\users\public\mimikatz.exe-7777"
        );

        // Non-allowlisted powershell.exe and spoofed svchost.exe.evil.exe also trigger critical
        hub.push_event(crate::etw::EtwEvent::LsassOpenProcess(
            EtwLsassOpenProcess {
                source_pid: 8888,
                target_pid: 700,
                desired_access: 0x0010,
                return_code: 0,
                source_process: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
                    .to_string(),
                user_sid: Some("S-1-5-21-1001".to_string()),
                timestamp: chrono::Utc::now(),
            },
        ));
        hub.push_event(crate::etw::EtwEvent::LsassOpenProcess(
            EtwLsassOpenProcess {
                source_pid: 8889,
                target_pid: 700,
                desired_access: 0x0040,
                return_code: 0,
                source_process: r"C:\Temp\svchost.exe.evil.exe".to_string(),
                user_sid: None,
                timestamp: chrono::Utc::now(),
            },
        ));
        let spoof_alert = collector.collect_with_sources(&hub, isolated_sec(), false);
        assert!(spoof_alert.success);
        assert_eq!(spoof_alert.status, "critical");
        assert_eq!(spoof_alert.metrics["coverage_status"], "available");
        assert_eq!(spoof_alert.metrics["event_count"], 2);
        assert_eq!(spoof_alert.metrics["credential_dumping_suspected"], true);
        assert_eq!(spoof_alert.metrics["severity"], 95);
        let spoof_events = spoof_alert.metrics["events"].as_array().unwrap();
        assert_eq!(spoof_events.len(), 2);
        assert_eq!(spoof_events[0]["suspicious"], true);
        assert_eq!(
            spoof_events[0]["source_process"],
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        );
        assert_eq!(spoof_events[0]["target_object"], "lsass.exe");
        assert_eq!(spoof_events[0]["access_mask"], "0x10");
        assert_eq!(
            spoof_events[0]["incident_id"],
            r"lsass-C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe-8888"
        );
        assert_eq!(spoof_events[1]["suspicious"], true);
        assert_eq!(
            spoof_events[1]["source_process"],
            r"C:\Temp\svchost.exe.evil.exe"
        );
        assert_eq!(spoof_events[1]["target_object"], "lsass.exe");
        assert_eq!(spoof_events[1]["access_mask"], "0x40");
        assert_eq!(
            spoof_events[1]["incident_id"],
            r"lsass-C:\Temp\svchost.exe.evil.exe-8889"
        );
    }

    #[test]
    fn pos_01_through_pos_11_validation_matrix() {
        let isolated_sec = || super::super::logon::SecurityLogReadResult {
            available: false,
            events: Vec::new(),
            gap_detected: false,
            gap_reason: None,
            new_cursor: None,
            error: None,
        };
        let collector = LsassCollector::new();
        let hub = EtwCollectorHub::new();
        let (_tx, rx) = tokio::sync::broadcast::channel(64);
        hub.start_consumer(rx);
        hub.set_kernel_audit_api_active(true);

        // POS-01 through POS-06: source process attribution & critical classification
        let etw_cases = [
            (
                "POS-01",
                r"C:\Tools\mimikatz.exe",
                0x1FFFFFu32,
                0u32,
                1001u32,
            ),
            ("POS-02", r"C:\Tools\procdump64.exe", 0x0010, 0, 1002),
            (
                "POS-03",
                r"C:\Windows\System32\rundll32.exe",
                0x0010,
                0,
                1003,
            ),
            (
                "POS-04",
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                0x0010,
                0,
                1004,
            ),
            ("POS-05", r"C:\Temp\CustomDumper.exe", 0x0008, 0, 1005),
            ("POS-06", r"C:\Python312\python.exe", 0x0040, 0, 1006),
            // POS-07: PPL-blocked / access-denied (non-zero return_code)
            (
                "POS-07",
                r"C:\Temp\blocked_dumper.exe",
                0x0010,
                0xC0000022,
                1007,
            ),
        ];

        for (_id, proc_path, mask, ret_code, pid) in etw_cases {
            hub.push_event(crate::etw::EtwEvent::LsassOpenProcess(
                EtwLsassOpenProcess {
                    source_pid: pid,
                    target_pid: 700,
                    desired_access: mask,
                    return_code: ret_code,
                    source_process: proc_path.to_string(),
                    user_sid: Some("S-1-5-21-1001".to_string()),
                    timestamp: chrono::Utc::now(),
                },
            ));
            let res = collector.collect_with_sources(&hub, isolated_sec(), false);
            assert_eq!(res.status, "critical");
            assert_eq!(res.metrics["severity"], 95);
            assert_eq!(res.metrics["coverage_status"], "available");
            assert_eq!(res.metrics["credential_dumping_suspected"], true);
            assert_eq!(
                res.feature_quality
                    .get("credential_dumping_suspected")
                    .map(String::as_str),
                Some("observed")
            );
            let events = res.metrics["events"].as_array().unwrap();
            assert_eq!(events.len(), 1);
            assert_eq!(events[0]["source_process"], proc_path);
            assert_eq!(events[0]["suspicious"], true);
        }

        // POS-08: Repeated suspicious events (event count accuracy)
        for i in 0..3u32 {
            hub.push_event(crate::etw::EtwEvent::LsassOpenProcess(
                EtwLsassOpenProcess {
                    source_pid: 2000 + i,
                    target_pid: 700,
                    desired_access: 0x0010,
                    return_code: 0,
                    source_process: r"C:\Temp\repeat.exe".to_string(),
                    user_sid: Some("S-1-5-21-1001".to_string()),
                    timestamp: chrono::Utc::now(),
                },
            ));
        }
        let repeat_res = collector.collect_with_sources(&hub, isolated_sec(), false);
        assert_eq!(repeat_res.status, "critical");
        assert_eq!(repeat_res.metrics["event_count"], 3);

        // POS-09: ETW-only event (already verified above, confirm with isolated_sec)
        hub.push_event(crate::etw::EtwEvent::LsassOpenProcess(
            EtwLsassOpenProcess {
                source_pid: 3001,
                target_pid: 700,
                desired_access: 0x0010,
                return_code: 0,
                source_process: r"C:\Temp\etw_only.exe".to_string(),
                user_sid: None,
                timestamp: chrono::Utc::now(),
            },
        ));
        let etw_only_res = collector.collect_with_sources(&hub, isolated_sec(), false);
        assert_eq!(etw_only_res.status, "critical");
        assert_eq!(etw_only_res.metrics["event_count"], 1);

        // POS-10: Security 4656-only event
        let sec_4656 = super::super::logon::SecurityLogReadResult {
            available: true,
            events: vec![SecurityEventRecord {
                record_number: 5001,
                event_id: EVENT_OBJECT_HANDLE,
                time_generated: 1_700_000_000,
                strings: vec![
                    "S-1-5-21-1001".to_string(),
                    "SOMS".to_string(),
                    "SANDY".to_string(),
                    "0x1234".to_string(),
                    "Security".to_string(),
                    "Process".to_string(),
                    r"C:\Windows\System32\lsass.exe".to_string(),
                    "0x1".to_string(),
                    "0x0".to_string(),
                    "0x0010".to_string(),
                    "0x0".to_string(),
                    "0x999".to_string(),
                    r"C:\Temp\sec_only.exe".to_string(),
                ],
            }],
            gap_detected: false,
            gap_reason: None,
            new_cursor: None,
            error: None,
        };
        let sec_only_res = collector.collect_with_sources(&hub, sec_4656, true);
        assert_eq!(sec_only_res.status, "critical");
        assert_eq!(sec_only_res.metrics["event_count"], 1);
        assert_eq!(
            sec_only_res.metrics["events"][0]["source_process"],
            r"C:\Temp\sec_only.exe"
        );

        // POS-11: Dual-source ETW + Security 4656 events
        hub.push_event(crate::etw::EtwEvent::LsassOpenProcess(
            EtwLsassOpenProcess {
                source_pid: 5002,
                target_pid: 700,
                desired_access: 0x0010,
                return_code: 0,
                source_process: r"C:\Temp\dual.exe".to_string(),
                user_sid: Some("S-1-5-21-1001".to_string()),
                timestamp: chrono::Utc::now(),
            },
        ));
        let sec_dual = super::super::logon::SecurityLogReadResult {
            available: true,
            events: vec![SecurityEventRecord {
                record_number: 5002,
                event_id: EVENT_OBJECT_HANDLE,
                time_generated: 1_700_000_001,
                strings: vec![
                    "S-1-5-21-1001".to_string(),
                    "SOMS".to_string(),
                    "SANDY".to_string(),
                    "0x1234".to_string(),
                    "Security".to_string(),
                    "Process".to_string(),
                    r"C:\Windows\System32\lsass.exe".to_string(),
                    "0x1".to_string(),
                    "0x0".to_string(),
                    "0x0010".to_string(),
                    "0x0".to_string(),
                    "0x999".to_string(),
                    r"C:\Temp\dual.exe".to_string(),
                ],
            }],
            gap_detected: false,
            gap_reason: None,
            new_cursor: None,
            error: None,
        };
        let dual_res = collector.collect_with_sources(&hub, sec_dual, true);
        assert_eq!(dual_res.status, "critical");
        // Note: LsassCollector::collect_with_sources currently appends both ETW and Security findings without cross-source deduplication.
        assert_eq!(dual_res.metrics["event_count"], 2);
    }
}
