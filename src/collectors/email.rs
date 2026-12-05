use super::browser_history::classify_account_tenant;
use super::{Collector, CollectorId};
use crate::core::config::AgentConfig;
use crate::protocol::payload::{CollectorResult, QualityFlags};
use serde_json::json;
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

const MAIL_AUDIT_LOG_PATH: &str = r"C:\ProgramData\InsiEDR\mail_audit.jsonl";

#[derive(Debug, Default)]
struct MailAuditCursor {
    byte_offset: u64,
}

static MAIL_AUDIT_CURSOR: OnceLock<Mutex<MailAuditCursor>> = OnceLock::new();

fn mail_cursor() -> &'static Mutex<MailAuditCursor> {
    MAIL_AUDIT_CURSOR.get_or_init(|| Mutex::new(MailAuditCursor::default()))
}

static DEFAULT_EMAIL_CORP_DOMAINS: OnceLock<Vec<String>> = OnceLock::new();

#[derive(Clone)]
pub struct EmailCollector {
    corporate_domains: Option<Vec<String>>,
}

impl EmailCollector {
    pub fn new() -> Self {
        Self {
            corporate_domains: None,
        }
    }

    pub fn with_corporate_domains(domains: Vec<String>) -> Self {
        Self {
            corporate_domains: Some(domains),
        }
    }

    fn effective_corporate_domains(&self) -> &[String] {
        if let Some(ref domains) = self.corporate_domains {
            return domains;
        }
        DEFAULT_EMAIL_CORP_DOMAINS.get_or_init(|| {
            AgentConfig::load()
                .map(|c| c.corporate_domains)
                .unwrap_or_default()
        })
    }

    fn discover_email_clients() -> Vec<String> {
        let mut found = HashSet::new();
        let check_profile = |app_roaming: &PathBuf, app_local: &PathBuf, set: &mut HashSet<String>| {
            if app_roaming.join("Thunderbird").exists() {
                set.insert("Thunderbird".to_string());
            }
            if app_local.join("Microsoft").join("Outlook").exists() {
                set.insert("Outlook".to_string());
            }
            if app_roaming.join("eM Client").exists() {
                set.insert("eM Client".to_string());
            }
            let packages = app_local.join("Packages");
            if let Ok(ents) = fs::read_dir(&packages) {
                for ent in ents.flatten() {
                    let n = ent.file_name().to_string_lossy().to_ascii_lowercase();
                    if n.starts_with("microsoft.outlookforwindows") {
                        set.insert("New Outlook".to_string());
                        break;
                    }
                }
            }
        };

        if let (Ok(roam), Ok(loc)) = (std::env::var("APPDATA"), std::env::var("LOCALAPPDATA")) {
            check_profile(&PathBuf::from(roam), &PathBuf::from(loc), &mut found);
        }
        if let Ok(entries) = fs::read_dir(r"C:\Users") {
            for ent in entries.flatten() {
                let p = ent.path();
                if p.is_dir() {
                    check_profile(
                        &p.join(r"AppData\Roaming"),
                        &p.join(r"AppData\Local"),
                        &mut found,
                    );
                }
            }
        }
        let mut list: Vec<String> = found.into_iter().collect();
        list.sort();
        list
    }

    fn poll_connector_audit(
        path: &str,
        corporate_domains: &[String],
    ) -> Option<(u64, u64, Vec<serde_json::Value>)> {
        let meta = fs::metadata(path).ok()?;
        let file = File::open(path).ok()?;
        let mut reader = BufReader::new(file);
        if let Ok(mut cur) = mail_cursor().lock() {
            if meta.len() < cur.byte_offset {
                cur.byte_offset = 0; // log truncated/rotated
            }
            let _ = reader.seek(SeekFrom::Start(cur.byte_offset));
            let mut confirmed_sends = 0u64;
            let mut attachment_sends = 0u64;
            let mut events = Vec::new();
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap_or(0) > 0 {
                if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(line.trim()) {
                    confirmed_sends += 1;
                    let att = val
                        .get("attachment_count")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0);
                    attachment_sends += att;
                    let recipient = val
                        .get("recipient_domain")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let tc = classify_account_tenant(recipient, None, corporate_domains);
                    if let Some(obj) = val.as_object_mut() {
                        obj.insert("tenant_class".to_string(), json!(tc));
                    }
                    if events.len() < 200 {
                        events.push(val);
                    }
                }
                line.clear();
            }
            cur.byte_offset = reader.stream_position().unwrap_or(meta.len());
            return Some((confirmed_sends, attachment_sends, events));
        }
        None
    }
}

impl Default for EmailCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl Collector for EmailCollector {
    fn id(&self) -> CollectorId {
        CollectorId::EmailMonitor
    }

    fn collect(&self) -> CollectorResult {
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let clients_detected = Self::discover_email_clients();
        let corporate_domains = self.effective_corporate_domains();

        let mut feature_quality = BTreeMap::new();
        feature_quality.insert("email_clients_installed".to_string(), "observed".to_string());

        if let Some((confirmed_sends, att_sends, events)) =
            Self::poll_connector_audit(MAIL_AUDIT_LOG_PATH, corporate_domains)
        {
            feature_quality.insert("outbound_attachment_count".to_string(), "observed".to_string());
            feature_quality.insert("confirmed_sends".to_string(), "observed".to_string());
            CollectorResult::success(
                self.name(),
                now,
                json!({
                    "email_clients_installed": clients_detected,
                    "coverage_status": "available",
                    "outbound_monitoring_status": "available",
                    "confirmed_sends": confirmed_sends,
                    "outbound_attachment_count": att_sends,
                    "events": events,
                }),
                QualityFlags {
                    exact: true,
                    partial: false,
                    elevated: false,
                    heuristic: false,
                },
            )
            .with_feature_quality(feature_quality)
        } else {
            feature_quality.insert("outbound_attachment_count".to_string(), "unavailable".to_string());
            feature_quality.insert("external_recipient_ratio".to_string(), "unavailable".to_string());

            CollectorResult::success(
                self.name(),
                now,
                json!({
                    "email_clients_installed": clients_detected,
                    "coverage_status": "partial",
                    "outbound_monitoring_status": "unavailable",
                    "reason": "Outbound mail attachment and recipient telemetry unavailable without approved mail connector"
                }),
                QualityFlags {
                    exact: true,
                    partial: true,
                    elevated: false,
                    heuristic: false,
                },
            )
            .with_feature_quality(feature_quality)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_email_collector_reports_inventory_and_unavailable_outbound() {
        let collector = EmailCollector::new();
        let res = collector.collect();
        assert_eq!(res.name, "email-monitor");
        assert!(res.success);
        assert!(res.metrics.get("email_clients_installed").is_some());
        if res.metrics["outbound_monitoring_status"] == "unavailable" {
            assert!(res.metrics.get("outbound_attachment_count").is_none());
            assert!(res.metrics.get("external_recipient_ratio").is_none());
            assert_eq!(
                res.feature_quality
                    .get("outbound_attachment_count")
                    .map(String::as_str),
                Some("unavailable")
            );
        }
    }
}
