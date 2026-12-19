use super::browser_history::classify_account_tenant;
use super::{Collector, CollectorId};
use crate::core::config::AgentConfig;
use crate::protocol::payload::{CollectorResult, QualityFlags};
use crate::spool::sqlite_spool::{CursorUpdate, ObservationInput, SqliteSpooler};
use serde_json::json;
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

const MAIL_AUDIT_LOG_PATH: &str = r"C:\ProgramData\InsiEDR\mail_audit.jsonl";

const MAIL_CURSOR_SOURCE: &str = "mail-audit";
/// Mail client programs whose outbound connections are counted as e-mail activity.
const MAIL_CLIENT_PROCESSES: &[&str] = &[
    "outlook.exe",
    "olk.exe",
    "thunderbird.exe",
    "mailclient.exe",
    "hxoutlook.exe",
];
/// SMTP submission ports: a connection here means mail is being sent directly, by any program.
const SMTP_PORTS: &[u16] = &[25, 465, 587, 2525];
const MIB_TCP_STATE_ESTABLISHED: u32 = 5;

/// E-mail activity the SYSTEM service can observe without a mail connector: established connections
/// from mail client programs and connections to SMTP submission ports. Without these the sensor sent
/// only constant zeros, so e-mail exfiltration was invisible to the detection models.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct MailNetworkActivity {
    pub mail_client_connections: u64,
    pub mail_client_external_connections: u64,
    pub smtp_connections: u64,
    pub smtp_external_connections: u64,
    pub smtp_processes: Vec<String>,
}

fn remote_ip_and_port(remote: &str) -> Option<(std::net::IpAddr, u16)> {
    remote
        .parse::<std::net::SocketAddr>()
        .ok()
        .map(|a| (a.ip(), a.port()))
}

fn is_external(ip: &std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            !(v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified())
        }
        std::net::IpAddr::V6(v6) => {
            let seg = v6.segments()[0];
            !(v6.is_loopback()
                || v6.is_unspecified()
                || (seg & 0xffc0) == 0xfe80
                || (seg & 0xfe00) == 0xfc00)
        }
    }
}

/// Classifies established TCP connections. `process_name` resolves a PID to its image name.
pub fn classify_mail_connections<F>(
    rows: &[super::network::TcpFlowRow],
    process_name: F,
) -> MailNetworkActivity
where
    F: Fn(u32) -> Option<String>,
{
    let mut out = MailNetworkActivity::default();
    let mut smtp_procs = std::collections::BTreeSet::new();
    for row in rows {
        if row.state != MIB_TCP_STATE_ESTABLISHED {
            continue;
        }
        let Some((ip, port)) = remote_ip_and_port(&row.remote_addr) else {
            continue;
        };
        let external = is_external(&ip);
        let name = process_name(row.pid).map(|n| n.to_ascii_lowercase());
        if name
            .as_deref()
            .is_some_and(|n| MAIL_CLIENT_PROCESSES.contains(&n))
        {
            out.mail_client_connections += 1;
            if external {
                out.mail_client_external_connections += 1;
            }
        }
        if SMTP_PORTS.contains(&port) {
            out.smtp_connections += 1;
            if external {
                out.smtp_external_connections += 1;
            }
            smtp_procs.insert(name.unwrap_or_else(|| format!("pid:{}", row.pid)));
        }
    }
    out.smtp_processes = smtp_procs.into_iter().collect();
    out
}

fn observe_mail_network() -> Option<MailNetworkActivity> {
    let snap = super::network::NetworkCollector::query_all_tcp_sockets().ok()?;
    let now_ms = chrono::Utc::now().timestamp_millis();
    let registry = crate::core::session::ProcessRegistry::global().lock().ok();
    Some(classify_mail_connections(&snap.rows, |pid| {
        registry
            .as_deref()
            .and_then(|r| r.resolve_at(pid, now_ms))
            .map(|p| p.process_name)
    }))
}

#[derive(Debug, Default)]
struct MailAuditCursor {
    byte_offset: u64,
    loaded: bool,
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
            AgentConfig::shared()
                .map(|c| c.corporate_domains.clone())
                .unwrap_or_default()
        })
    }

    fn discover_email_clients() -> Vec<String> {
        let mut found = HashSet::new();
        let check_profile =
            |app_roaming: &PathBuf, app_local: &PathBuf, set: &mut HashSet<String>| {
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

    fn poll_connector_audit_from(
        path: &str,
        start_offset: u64,
        corporate_domains: &[String],
    ) -> Option<(u64, u64, u64, Option<String>, Vec<serde_json::Value>)> {
        let meta = fs::metadata(path).ok()?;
        let file = File::open(path).ok()?;
        let mut reader = BufReader::new(file);
        let mut offset = if meta.len() < start_offset {
            0 // log truncated/rotated
        } else {
            start_offset
        };
        let _ = reader.seek(SeekFrom::Start(offset));
        let mut confirmed_sends = 0u64;
        let mut attachment_sends = 0u64;
        let mut last_event_time: Option<String> = None;
        let mut events = Vec::new();
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            if !line.ends_with('\n') {
                break; // still being written; read it next time
            }
            let line_offset = offset;
            offset += line.len() as u64;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                line.clear();
                continue;
            }
            if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(trimmed) {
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
                if let Some(ev_ts) = val
                    .get("event_time")
                    .or_else(|| val.get("timestamp"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                {
                    last_event_time = Some(ev_ts);
                }
                if let Some(obj) = val.as_object_mut() {
                    obj.insert("tenant_class".to_string(), json!(tc));
                    if !obj.contains_key("event_id") {
                        obj.insert(
                            "event_id".to_string(),
                            json!(format!("mail-audit:{}:{}", line_offset, trimmed.len())),
                        );
                    }
                }
                if events.len() < 200 {
                    events.push(val);
                }
            }
            line.clear();
        }
        Some((offset, confirmed_sends, attachment_sends, last_event_time, events))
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
        self.collect_with_spool(None, "")
    }

    fn collect_with_spool(
        &self,
        spooler: Option<&SqliteSpooler>,
        _window_id: &str,
    ) -> CollectorResult {
        let start_offset = mail_cursor()
            .lock()
            .map(|mut cur| {
                if !cur.loaded {
                    cur.loaded = true;
                    if let Some(Ok(Some(saved))) =
                        spooler.map(|s| s.load_cursor(MAIL_CURSOR_SOURCE, "default"))
                    {
                        cur.byte_offset = saved.cursor_value.parse().unwrap_or(0);
                    }
                }
                cur.byte_offset
            })
            .unwrap_or(0);
        let (result, next_offset, last_event_time) =
            self.collect_mail_from(start_offset, spooler, _window_id);
        if next_offset != start_offset {
            let committed = if let Some(spool) = spooler {
                let offset_str = next_offset.to_string();
                let payload_bytes = serde_json::to_vec(&result.metrics).unwrap_or_default();
                let source_record_id = result
                    .metrics
                    .get("events")
                    .and_then(|v| v.as_array())
                    .and_then(|arr| arr.last())
                    .and_then(|e| e.get("event_id"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| format!("mail-audit-offset:{next_offset}"));
                let occurred_at = last_event_time
                    .as_deref()
                    .unwrap_or(result.collected_at.as_str());
                let obs = ObservationInput {
                    source_id: MAIL_CURSOR_SOURCE,
                    partition_key: "default",
                    source_record_id: &source_record_id,
                    occurred_at,
                    observed_at: &result.collected_at,
                    window_id: _window_id,
                    coverage_status: "available",
                    payload_bytes: &payload_bytes,
                };
                let update = CursorUpdate {
                    source_id: MAIL_CURSOR_SOURCE,
                    partition_key: "default",
                    generation: "default",
                    cursor_value: &offset_str,
                    last_event_time: last_event_time.as_deref(),
                };
                spool
                    .commit_observation_with_cursor(Some(&obs), &update, None)
                    .is_ok()
            } else {
                true
            };
            if committed {
                if let Ok(mut cur) = mail_cursor().lock() {
                    cur.byte_offset = next_offset;
                }
            }
        }
        result
    }
}

impl EmailCollector {
    pub fn collect_audit_file_with_spool(
        &self,
        path: &str,
        spooler: &SqliteSpooler,
        window_id: &str,
    ) -> rusqlite::Result<(usize, u64)> {
        let start_offset = spooler
            .load_cursor(MAIL_CURSOR_SOURCE, path)?
            .and_then(|c| c.cursor_value.parse::<u64>().ok())
            .unwrap_or(0);
        let corporate_domains = self.effective_corporate_domains();
        let Some((next_offset, _confirmed, _atts, last_event_time, events)) =
            Self::poll_connector_audit_from(path, start_offset, corporate_domains)
        else {
            return Ok((0, start_offset));
        };
        if next_offset == start_offset && events.is_empty() {
            return Ok((0, start_offset));
        }
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let mut committed = 0usize;
        for (idx, ev) in events.iter().enumerate() {
            let record_id = ev
                .get("event_id")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("mail-audit:{start_offset}:{idx}"));
            let occurred_at = ev
                .get("event_time")
                .or_else(|| ev.get("timestamp"))
                .and_then(|v| v.as_str())
                .unwrap_or(&now);
            let payload_bytes = serde_json::to_vec(ev).unwrap_or_default();
            let cursor_val = if idx + 1 == events.len() {
                next_offset.to_string()
            } else {
                start_offset.to_string()
            };
            let obs = ObservationInput {
                source_id: MAIL_CURSOR_SOURCE,
                partition_key: path,
                source_record_id: &record_id,
                occurred_at,
                observed_at: &now,
                window_id,
                coverage_status: "available",
                payload_bytes: &payload_bytes,
            };
            let update = CursorUpdate {
                source_id: MAIL_CURSOR_SOURCE,
                partition_key: path,
                generation: "default",
                cursor_value: &cursor_val,
                last_event_time: last_event_time.as_deref().or(Some(occurred_at)),
            };
            if matches!(
                spooler.commit_observation_with_cursor(Some(&obs), &update, None)?,
                crate::spool::sqlite_spool::ObservationCommitOutcome::Committed { .. }
            ) {
                committed += 1;
            }
        }
        Ok((committed, next_offset))
    }

    fn collect_mail_from(
        &self,
        start_offset: u64,
        _spooler: Option<&SqliteSpooler>,
        _window_id: &str,
    ) -> (CollectorResult, u64, Option<String>) {
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let clients_detected = Self::discover_email_clients();
        let corporate_domains = self.effective_corporate_domains();

        let mut feature_quality = BTreeMap::new();
        feature_quality.insert(
            "email_clients_installed".to_string(),
            "observed".to_string(),
        );
        let network = observe_mail_network();
        let network_status = if network.is_some() {
            "observed"
        } else {
            "unavailable"
        };
        feature_quality.insert(
            "mail_client_connections".to_string(),
            network_status.to_string(),
        );
        feature_quality.insert("smtp_connections".to_string(), network_status.to_string());
        let net = network.unwrap_or_default();
        let net_json = json!({
            "mail_client_connections": net.mail_client_connections,
            "mail_client_external_connections": net.mail_client_external_connections,
            "smtp_connections": net.smtp_connections,
            "smtp_external_connections": net.smtp_external_connections,
            "smtp_processes": net.smtp_processes,
            "network_observation_status": network_status,
        });

        if let Some((next_offset, confirmed_sends, att_sends, last_event_time, events)) =
            Self::poll_connector_audit_from(MAIL_AUDIT_LOG_PATH, start_offset, corporate_domains)
        {
            feature_quality.insert(
                "outbound_attachment_count".to_string(),
                "observed".to_string(),
            );
            feature_quality.insert("confirmed_sends".to_string(), "observed".to_string());
            let res = CollectorResult::success(
                self.name(),
                now,
                json!({
                    "email_clients_installed": clients_detected,
                    "coverage_status": "available",
                    "outbound_monitoring_status": "available",
                    "confirmed_sends": confirmed_sends,
                    "outbound_attachment_count": att_sends,
                    "events": events,
                    "mail_network": net_json,
                }),
                QualityFlags {
                    exact: true,
                    partial: false,
                    elevated: false,
                    heuristic: false,
                },
            )
            .with_feature_quality(feature_quality);
            (res, next_offset, last_event_time)
        } else {
            feature_quality.insert(
                "outbound_attachment_count".to_string(),
                "unavailable".to_string(),
            );
            feature_quality.insert(
                "external_recipient_ratio".to_string(),
                "unavailable".to_string(),
            );

            let res = CollectorResult::success(
                self.name(),
                now,
                json!({
                    "email_clients_installed": clients_detected,
                    "coverage_status": "partial",
                    "outbound_monitoring_status": "unavailable",
                    "reason": "Outbound mail attachment and recipient telemetry unavailable without approved mail connector",
                    "mail_network": net_json,
                }),
                QualityFlags {
                    exact: true,
                    partial: true,
                    elevated: false,
                    heuristic: false,
                },
            )
            .with_feature_quality(feature_quality);
            (res, start_offset, None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collectors::network::TcpFlowRow;

    fn row(remote: &str, pid: u32, state: u32) -> TcpFlowRow {
        TcpFlowRow {
            family: "ipv4",
            local_addr: "10.0.0.5:50000".into(),
            remote_addr: remote.into(),
            pid,
            state,
        }
    }

    #[test]
    fn mail_connections_count_clients_and_smtp_by_destination() {
        let rows = vec![
            row("52.97.1.10:443", 10, 5),   // Outlook to Exchange Online
            row("10.1.1.20:443", 10, 5),    // Outlook to an internal server
            row("198.51.100.7:587", 20, 5), // a script sending mail directly
            row("198.51.100.7:587", 20, 2), // not established: ignored
            row("172.16.0.9:25", 30, 5),    // internal relay
            row("142.250.1.1:443", 40, 5),  // a browser: not mail
        ];
        let names = |pid| match pid {
            10 => Some("OUTLOOK.EXE".to_string()),
            20 => Some("powershell.exe".to_string()),
            40 => Some("chrome.exe".to_string()),
            _ => None,
        };
        let got = classify_mail_connections(&rows, names);
        assert_eq!(got.mail_client_connections, 2);
        assert_eq!(got.mail_client_external_connections, 1);
        assert_eq!(got.smtp_connections, 2);
        assert_eq!(got.smtp_external_connections, 1);
        assert_eq!(
            got.smtp_processes,
            vec!["pid:30".to_string(), "powershell.exe".to_string()]
        );
    }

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

    #[test]
    fn poll_connector_audit_is_incremental_and_handles_partial_lines() {
        let tmp = std::env::temp_dir().join(format!(
            "insiedr_mail_audit_test_{}.jsonl",
            uuid::Uuid::new_v4()
        ));
        let line1 = r#"{"recipient_domain":"acme.com","attachment_count":2,"timestamp":"2026-12-19T10:00:00Z"}"#;
        let partial = r#"{"recipient_domain":"gmail.com","attachment_count":1"#;
        fs::write(&tmp, format!("{line1}\n{partial}")).unwrap();

        let corp = vec!["acme.com".to_string()];
        let (off1, sends1, atts1, ts1, evs1) =
            EmailCollector::poll_connector_audit_from(tmp.to_str().unwrap(), 0, &corp).unwrap();
        assert_eq!(sends1, 1);
        assert_eq!(atts1, 2);
        assert_eq!(ts1.as_deref(), Some("2026-12-19T10:00:00Z"));
        assert_eq!(evs1.len(), 1);
        assert_eq!(evs1[0]["tenant_class"], "corporate");
        assert_eq!(evs1[0]["event_id"], format!("mail-audit:0:{}", line1.len()));

        // Complete the partial line and confirm only the new line is read.
        let line2 = format!("{partial},\"timestamp\":\"2026-12-19T10:05:00Z\"}}\n");
        fs::write(&tmp, format!("{line1}\n{line2}")).unwrap();
        let (off2, sends2, atts2, ts2, evs2) =
            EmailCollector::poll_connector_audit_from(tmp.to_str().unwrap(), off1, &corp).unwrap();
        assert!(off2 > off1);
        assert_eq!(sends2, 1);
        assert_eq!(atts2, 1);
        assert_eq!(ts2.as_deref(), Some("2026-12-19T10:05:00Z"));
        assert_eq!(evs2[0]["tenant_class"], "personal");

        let _ = fs::remove_file(&tmp);
    }
}
