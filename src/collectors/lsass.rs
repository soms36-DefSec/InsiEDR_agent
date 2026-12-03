use super::logon::{
    SecurityEventRecord, EVENT_OBJECT_ACCESS, EVENT_OBJECT_HANDLE,
};
use super::{Collector, CollectorId};
use crate::protocol::payload::{CollectorResult, QualityFlags};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use uuid::Uuid;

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
    let benign_processes = [
        "svchost.exe",
        "csrss.exe",
        "wininit.exe",
        "services.exe",
        "lsass.exe",
        "msmpeng.exe",
        "wmiprvse.exe",
        "insiedr-service.exe",
    ];
    let mut findings = Vec::new();
    for rec in records {
        if rec.event_id != EVENT_OBJECT_HANDLE && rec.event_id != EVENT_OBJECT_ACCESS {
            continue;
        }
        // In Security 4656/4663: ObjectName (~idx 6) and ProcessName (~idx 11..14) contain path names.
        let combined = rec.strings.join("|");
        if !combined.contains("lsass") {
            continue;
        }
        let actor_user = rec.strings.get(1).cloned().filter(|s| !s.is_empty());
        let target_obj = rec
            .strings
            .iter()
            .find(|s| s.contains("lsass"))
            .cloned()
            .unwrap_or_else(|| "lsass.exe".to_string());
        let src_proc = rec
            .strings
            .iter()
            .rev()
            .find(|s| s.ends_with(".exe") && !s.contains("lsass.exe"))
            .cloned()
            .unwrap_or_else(|| "unknown".to_string());
        let access_mask = rec
            .strings
            .iter()
            .enumerate()
            .filter(|(idx, s)| *idx >= 9 && s.starts_with("0x") && s.as_str() != "0x0")
            .map(|(_, s)| s.clone())
            .next()
            .or_else(|| {
                rec.strings
                    .iter()
                    .enumerate()
                    .filter(|(idx, s)| *idx >= 8 && s.starts_with("0x"))
                    .map(|(_, s)| s.clone())
                    .last()
            });

        let is_benign = benign_processes.iter().any(|b| src_proc.ends_with(b));
        let has_vm_read = access_mask.as_deref().is_some_and(|m| {
            let clean = m.trim_start_matches("0x");
            u32::from_str_radix(clean, 16)
                .map(|mask| (mask & (0x0010 | 0x0040)) != 0)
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

pub struct LsassCollector;

impl LsassCollector {
    pub fn new() -> Self {
        Self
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
        _window_id: &str,
    ) -> CollectorResult {
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let sacl_opt_in = std::env::var("INSIEDR_LSASS_SACL_AUDITING_ENABLED")
            .ok()
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));

        let sec = super::logon::read_security_events_incremental_with_spool(
            "lsass-monitor",
            &[EVENT_OBJECT_HANDLE, EVENT_OBJECT_ACCESS],
            2000,
            None,
            spooler,
        );

        let findings = if sec.available {
            parse_lsass_audit_events(&sec.events)
        } else {
            Vec::new()
        };

        // Unless Security 4656/4663 LSASS handle-access events are actually observed or SACL auditing
        // is explicitly enabled while Security log is accessible, report honest `unavailable`!
        if !sec.available || (findings.is_empty() && !sacl_opt_in) {
            let mut feature_quality = BTreeMap::new();
            feature_quality.insert("event_count".to_string(), "unavailable".to_string());
            feature_quality.insert("credential_dumping_suspected".to_string(), "unavailable".to_string());

            return CollectorResult::unsupported(
                self.name(),
                now,
                json!({
                    "target_process": "lsass.exe",
                    "coverage_status": "unavailable",
                    "reason": sec.error.unwrap_or_else(|| {
                        "Object Access Auditing / LSASS SACL not configured on host".to_string()
                    }),
                }),
                "LSASS handle-access coverage unavailable without Security 4656/4663 SACL auditing",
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
        feature_quality.insert("credential_dumping_suspected".to_string(), "observed".to_string());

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
                "security_log_gap_detected": sec.gap_detected,
            }),
            QualityFlags {
                exact: !sec.gap_detected,
                partial: sec.gap_detected,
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
}
