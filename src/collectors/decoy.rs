use super::Collector;
use crate::protocol::payload::{CollectorResult, QualityFlags};
use serde_json::json;
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use uuid::Uuid;

const DECOY_CONTENT_V1: &[u8] = b"PK\x03\x04DummyExcelFileContentDoNotDelete";
const DECOY_CONTENT_V2: &[u8] = b"PK\x03\x04DummyEncryptedAdminPasswordStore";

#[derive(Debug, Default)]
struct DecoyIncidentState {
    baseline_established: bool,
    active_incident_id: Option<String>,
    first_seen_at: Option<String>,
    last_seen_at: Option<String>,
    occurrence_count: u64,
}

static DECOY_STATE: OnceLock<Mutex<HashMap<PathBuf, DecoyIncidentState>>> = OnceLock::new();

fn decoy_state() -> &'static Mutex<HashMap<PathBuf, DecoyIncidentState>> {
    DECOY_STATE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub struct DecoyCollector {
    decoy_path: PathBuf,
}

impl DecoyCollector {
    pub fn new() -> Self {
        Self::with_path("C:\\Users\\Public\\Admin_Passwords.xlsx")
    }

    pub fn with_path(decoy_path: impl Into<PathBuf>) -> Self {
        Self {
            decoy_path: decoy_path.into(),
        }
    }

    fn ensure_decoy_exists(&self) {
        let p = &self.decoy_path;
        if !p.exists() {
            if let Some(parent) = p.parent() {
                if !parent.as_os_str().is_empty() {
                    let _ = fs::create_dir_all(parent);
                }
            }
            let _ = fs::write(p, DECOY_CONTENT_V2);
        }
    }
}

impl Default for DecoyCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl Collector for DecoyCollector {
    fn id(&self) -> crate::collectors::CollectorId {
        crate::collectors::CollectorId::DecoyMonitor
    }

    fn collect(&self) -> CollectorResult {
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let path = &self.decoy_path;
        let existed_before = path.exists();
        let baseline_was_established = decoy_state()
            .lock()
            .ok()
            .and_then(|map| map.get(path).map(|st| st.baseline_established))
            .unwrap_or(false);

        let mut triggered = false;
        let mut trigger_reason = "intact";
        let mut size = 0u64;

        if baseline_was_established && !existed_before {
            triggered = true;
            trigger_reason = "deleted_tamper";
        }

        self.ensure_decoy_exists();

        if path.exists() {
            if let Ok(meta) = path.metadata() {
                size = meta.len();
                if !triggered {
                    if size > 64 * 1024 {
                        triggered = true;
                        trigger_reason = "oversized_tamper";
                    } else if let Ok(content) = fs::read(path) {
                        if content != DECOY_CONTENT_V1 && content != DECOY_CONTENT_V2 {
                            triggered = true;
                            trigger_reason = "content_modified";
                        }
                    } else {
                        triggered = true;
                        trigger_reason = "exclusive_lock_tamper";
                    }
                }
            } else {
                triggered = true;
                trigger_reason = "metadata_inaccessible";
            }
        } else if !triggered {
            triggered = true;
            trigger_reason = "creation_blocked_or_missing";
        }

        // Persistent incident lifecycle across windows (unresolved stays open until restored/remediated)
        let (incident_id, incident_state, first_seen, last_seen, occ_count) = {
            if let Ok(mut map) = decoy_state().lock() {
                let st = map.entry(path.clone()).or_default();
                if path.exists() || triggered {
                    st.baseline_established = true;
                }
                if triggered {
                    let iid = st
                        .active_incident_id
                        .get_or_insert_with(|| format!("decoy-{}", Uuid::new_v4()))
                        .clone();
                    if st.first_seen_at.is_none() {
                        st.first_seen_at = Some(now.clone());
                    }
                    st.last_seen_at = Some(now.clone());
                    st.occurrence_count = st.occurrence_count.saturating_add(1);
                    (
                        Some(iid),
                        "open",
                        st.first_seen_at.clone(),
                        st.last_seen_at.clone(),
                        st.occurrence_count,
                    )
                } else {
                    let prev_id = st.active_incident_id.clone();
                    let first = st.first_seen_at.clone();
                    let last = st.last_seen_at.clone();
                    let occ = st.occurrence_count;
                    if prev_id.is_some() {
                        st.active_incident_id = None;
                        st.first_seen_at = None;
                        st.last_seen_at = None;
                        st.occurrence_count = 0;
                        (prev_id, "resolved", first, last, occ)
                    } else {
                        (None, "none", None, None, 0)
                    }
                }
            } else {
                (None, "unknown", None, None, 0)
            }
        };

        let event_id = if triggered {
            Some(Uuid::new_v4().to_string())
        } else {
            None
        };

        // The file records when it was changed; the scan only notices it later.
        let event_time = path
            .metadata()
            .and_then(|m| m.modified())
            .map(|t| {
                chrono::DateTime::<chrono::Utc>::from(t)
                    .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
            })
            .unwrap_or_else(|_| now.clone());
        let decoy_path_str = self.decoy_path.to_string_lossy().into_owned();
        let mut res = CollectorResult::success(
            self.name(),
            now.clone(),
            json!({
                "event_id": event_id,
                "event_time": if triggered { Some(event_time) } else { None },
                "monitored_decoys": [decoy_path_str],
                "threat_triggered": triggered,
                "decoy_access_count": if triggered { 1 } else { 0 },
                "trigger_reason": trigger_reason,
                "events_recorded": if triggered { 1 } else { 0 },
                "occurrence_count": occ_count,
                "first_seen_at": first_seen,
                "last_seen_at": last_seen,
                "incident_id": incident_id,
                "incident_state": incident_state,
                "severity": if triggered { 90 } else { 0 },
                "affected_object": decoy_path_str,
                "current_size": size,
            }),
            QualityFlags {
                exact: true,
                partial: false,
                elevated: false,
                heuristic: false,
            },
        );
        if triggered {
            res.status = "critical".to_string();
        }
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decoy_content_length_consistency() {
        assert_eq!(DECOY_CONTENT_V1.len(), 36);
        assert_eq!(DECOY_CONTENT_V2.len(), 36);
    }

    #[test]
    fn test_decoy_collector_runs() {
        let collector = DecoyCollector::new();
        let res = collector.collect();
        assert_eq!(res.name, "decoy-monitor");
        assert!(res.success);
        assert!(res.metrics.get("incident_state").is_some());
    }

    #[test]
    fn decoy_post_baseline_deletion_triggers_critical_before_recreation() {
        let tmp_decoy =
            std::env::temp_dir().join(format!("insiedr_decoy_test_{}.xlsx", Uuid::new_v4()));
        let _ = fs::remove_file(&tmp_decoy);
        let collector = DecoyCollector::with_path(&tmp_decoy);

        let r1 = collector.collect();
        assert_eq!(r1.status, "success");
        assert_eq!(r1.metrics["threat_triggered"], false);
        assert_eq!(r1.metrics["decoy_access_count"], 0);
        assert!(tmp_decoy.exists());

        fs::remove_file(&tmp_decoy).expect("delete decoy");
        let r2 = collector.collect();
        assert_eq!(r2.status, "critical");
        assert_eq!(r2.metrics["threat_triggered"], true);
        assert_eq!(r2.metrics["trigger_reason"], "deleted_tamper");
        assert_eq!(r2.metrics["decoy_access_count"], 1);
        assert_eq!(r2.metrics["incident_state"], "open");
        assert!(
            tmp_decoy.exists(),
            "decoy must be recreated cleanly after triggering"
        );

        let r3 = collector.collect();
        assert_eq!(r3.status, "success");
        assert_eq!(r3.metrics["threat_triggered"], false);
        assert_eq!(r3.metrics["incident_state"], "resolved");

        let _ = fs::remove_file(&tmp_decoy);
    }
}
